// Single-thread C++17 Apache Parquet page-indexed scan with Cost-Based Adaptive Execution (PACE-Adapt).
// Extends r75_pages.cpp with Plan::ADAPT (plan == 3), combining:
//   (1) O(1) row-group certification when a single-key group lies inside [mn, mx] with zero interior cuts;
//   (2) closed-form batch page-decode & visit-survival estimation from projection change density,
//       mixed-key page fraction, and cross-probe page sharing; and
//   (3) direct range-decode fallback when predicted savings fall below test overhead.
#include <arrow/io/file.h>
#include <arrow/io/memory.h>
#include <arrow/result.h>
#include <parquet/page_index.h>
#include <parquet/column_reader.h>
#include <parquet/file_reader.h>
#include <parquet/metadata.h>
#include <parquet/statistics.h>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <exception>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace {
using I = int64_t;
using S = std::string;
using HP = std::pair<S,S>;
using Clock = std::chrono::steady_clock;
constexpr I NO_ID = -1;
enum Plan { FULL=0, ACTIVE=1, PROJ=2, ADAPT=3 };
struct AlertInput { const char *h,*p; I aid,t; };
struct LogInput { const char *h,*p; I port,s,d,lid,n; };
struct Answer { I aid,id,value; };
struct Metrics {
    I candidate_visits, certified_visits, decoded_visits, candidate_rows, certified_rows,
      pages_touched, pages_read, rows_read, compressed_touched, compressed_read,
      indexed_pages, mixed_pages_read, key_bytes_read, read_calls, requested_bytes, decoder_pages,
      adapt_group_certs, adapt_fallbacks, ns_scan, ns_query;
};
struct Header {
    int gid;
    I n,b,c,port,compressed,uncompressed,keys;
    S hl,hu,pl,pu;
    bool one_key;
};
void require(bool ok, const char *what) { if(!ok) throw std::runtime_error(what); }
double occ_survive(size_t m_cuts, size_t n_pages) {
    if(n_pages<=1) return m_cuts==0 ? 1.0 : 0.0;
    double base=1.0-1.0/static_cast<double>(n_pages), acc=1.0;
    size_t e=m_cuts;
    while(e>0){if(e&1)acc*=base;base*=base;e>>=1;}
    return acc;
}

template<class T> auto statistics(const parquet::RowGroupMetaData &m, int j) {
    auto col=m.ColumnChunk(j);
    require(col->num_values()==m.num_rows() && col->is_stats_set(), "missing stats or non-flat input");
    auto st=std::dynamic_pointer_cast<T>(col->statistics());
    require(st && st->HasNullCount() && st->null_count()==0 && st->HasMinMax(), "type, null or extrema");
    return st;
}
S copy_bytes(const parquet::ByteArray &x) {
    return S(reinterpret_cast<const char *>(x.ptr),x.len);
}
template<class R, class V, class T, class Convert>
void read_col(const std::shared_ptr<parquet::RowGroupReader>& rg, int j, I n,
              std::vector<T>& out, Convert convert) {
    auto c=std::dynamic_pointer_cast<R>(rg->Column(j));
    require(bool(c),"invalid column type");
    out.resize(n);
    V batch[512];
    int16_t def[512];
    I off=0;
    while(off<n) {
        I got=0;
        auto levels=c->ReadBatch(std::min<I>(512,n-off),def,nullptr,batch,&got);
        require(levels==got && got>0,"missing rows or nulls in column");
        for(I i=0;i<got;++i) out[off+i]=convert(batch[i]);
        off+=got;
    }
    require(!c->HasNext(),"extra values");
}

struct Alert { S h,p; I aid,t,z=0; std::map<I,I> counts; };
struct Log { I port,s,d,id,n; };
struct Window { I l,r,s,id,n,port; };
struct Schedule {
    std::vector<I> cuts,vals;
    I mn=0,mx=0;
    bool ready=false;
    bool hits(I b,I c) const { return !cuts.empty() && mn<=c && b<=mx; }
    size_t run(I t) const { return std::upper_bound(cuts.begin(),cuts.end(),t)-cuts.begin(); }
    void build(const std::vector<Window>& all, I port, bool top, int plan) {
        ready=true;
        const bool collapse = (plan==PROJ || plan==ADAPT);
        struct Edge { I t,s,id,n; };
        std::vector<Edge> edges;
        for(auto &w:all) if(wildcard(w,port)) {
            edges.push_back({w.l,w.s,w.id,w.n});
            edges.push_back({w.r+1,w.s,w.id,-w.n});
        }
        if(edges.empty()) return;
        std::sort(edges.begin(),edges.end(),[](auto &a,auto &b){return a.t<b.t;});
        mn=edges.front().t; mx=edges.back().t-1;
        vals.push_back(top?NO_ID:0);
        I count=0;
        std::set<std::pair<I,I>> owners;
        for(size_t i=0;i<edges.size();) {
            I t=edges[i].t;
            while(i<edges.size() && edges[i].t==t) {
                auto &e=edges[i++];
                if(!top) count+=e.n;
                else if(e.n>0) owners.emplace(e.s,e.id);
                else owners.erase({e.s,e.id});
            }
            I v=top?(owners.empty()?NO_ID:owners.begin()->second):count;
            if(!collapse || v!=vals.back()){cuts.push_back(t);vals.push_back(v);}
        }
    }
    static bool wildcard(const Window &w,I p){return w.port==-1 || w.port==p;}
};
struct Probe {
    Alert *alert;
    const HP *hp;
    I lo=std::numeric_limits<I>::max(),hi=std::numeric_limits<I>::min();
    std::vector<Window> win;
    std::map<I,Schedule> by_port;
    Probe(Alert* a,const HP* k):alert(a),hp(k){}
    Schedule &get(I port, bool top,int plan) {
        auto &s=by_port[port];
        if(!s.ready) s.build(win,port,top,plan);
        return s;
    }
};
void contribute(Alert &a,bool top,I value,I n) {
    if(!top) a.z+=value*n;
    else if(value!=NO_ID) a.counts[value]+=n;
}
void emit(Alert &a,const Schedule &s,bool top,const std::vector<I> &ts,I l,I r) {
    size_t u=s.run(ts[l]);
    for(I j=l;j<r;++j){
        while(u<s.cuts.size() && s.cuts[u]<=ts[j]) ++u;
        contribute(a,top,s.vals[u],1);
    }
}

struct Page {
    I offset,bytes,l,r,b,c;
};
struct GroupInfo {
    std::vector<Page> pages;
    parquet::Compression::type codec;
};
struct Reader {
    std::shared_ptr<arrow::io::ReadableFile> file;
    std::unique_ptr<parquet::ParquetFileReader> pq;
    std::vector<GroupInfo> directory;
    I width,width_event,slack;
    std::vector<Header> groups;
    std::vector<Alert> alerts;
    std::map<HP,std::vector<Log>> logs;
    Reader(const char *path,const AlertInput *aa,I na,const LogInput *ll,I nl,I w,I we,I d):
        width(w),width_event(we),slack(d) {
        auto opened=arrow::io::ReadableFile::Open(path);
        require(opened.ok(),"cannot open file");
        file=*opened;
        pq=parquet::ParquetFileReader::Open(file);
        auto meta=pq->metadata();
        auto indices=pq->GetPageIndexReader();
        require(meta->num_columns()==5 && indices,"expected five columns and a page index");
        for(int i=0;i<meta->num_row_groups();++i){
            auto m=meta->RowGroup(i);
            auto h=statistics<parquet::ByteArrayStatistics>(*m,0);
            auto p=statistics<parquet::ByteArrayStatistics>(*m,1);
            auto port=statistics<parquet::Int32Statistics>(*m,2);
            auto t=statistics<parquet::Int64Statistics>(*m,3);
            statistics<parquet::Int64Statistics>(*m,4);
            auto tc=m->ColumnChunk(3);
            Header g{i,m->num_rows(),t->min(),t->max(),port->min(),tc->total_compressed_size(),
                     tc->total_uncompressed_size(),0,copy_bytes(h->min()),copy_bytes(h->max()),
                     copy_bytes(p->min()),copy_bytes(p->max()),false};
            for(int col=0;col<3;++col)g.keys+=m->ColumnChunk(col)->total_compressed_size();
            g.one_key=g.hl==g.hu && g.pl==g.pu && port->min()==port->max();
            require(g.n && g.c>=g.b && !tc->has_dictionary_page(),"invalid timestamp column");
            auto idx=indices->RowGroup(i);
            require(bool(idx),"missing row group page indexes");
            auto oi=idx->GetOffsetIndex(3);
            auto ci=std::dynamic_pointer_cast<parquet::Int64ColumnIndex>(idx->GetColumnIndex(3));
            require(oi && ci,"missing offset or typed column index");
            const auto &loc=oi->page_locations();
            require(loc.size() && !loc[0].first_row_index && loc.size()==ci->min_values().size()
                    && loc.size()==ci->max_values().size() && loc.size()==ci->null_pages().size(),"inconsistent page indexes");
            directory.emplace_back();
            auto &di=directory.back();
            di.codec=tc->compression();
            require(di.codec==parquet::Compression::ZSTD,"expected ZSTD timestamps");
            I total=0;
            for(size_t j=0;j<loc.size();++j){
                auto &x=loc[j];
                I l=x.first_row_index,r=j+1<loc.size()?loc[j+1].first_row_index:g.n;
                require(!ci->null_pages()[j] && r>l && r<=g.n && x.compressed_page_size>0,"bad page");
                require(x.offset==tc->data_page_offset()+total,"page gap or overlap");
                di.pages.push_back({x.offset,x.compressed_page_size,l,r,ci->min_values()[j],ci->max_values()[j]});
                total+=x.compressed_page_size;
            }
            require(total==g.compressed,"timestamp page bytes differ from column size");
            groups.push_back(g);
        }
        for(I i=0;i<na;++i) alerts.push_back({aa[i].h,aa[i].p,aa[i].aid,aa[i].t,0,{}});
        for(I i=0;i<nl;++i){
            auto &x=ll[i]; require(x.n>0 && x.lid>=0 && x.d>=0,"bad bucket");
            logs[{x.h,x.p}].push_back({x.port,x.s,x.d,x.lid,x.n});
        }
    }
    I validate(){
        I n=0;
        for(auto &g:groups){
            auto rg=pq->RowGroup(g.gid);
            std::vector<I> t;
            read_col<parquet::Int64Reader,I>(rg,3,g.n,t,[](I v){return v;});
            for(const auto &pg:directory[g.gid].pages){
                auto mm=std::minmax_element(t.begin()+pg.l,t.begin()+pg.r);
                require(pg.b==*mm.first && pg.c==*mm.second,"page extrema mismatch");
                ++n;
            }
        }
        return n;
    }
    void read_range(const GroupInfo &di,size_t first,size_t last,std::vector<I>& times,Metrics &m){
        const auto &start=di.pages[first], &end=di.pages[last-1];
        I left=start.l, right=end.r, offset=start.offset;
        I bytes=end.offset+end.bytes-offset;
        auto buf=file->ReadAt(offset,bytes);
        require(buf.ok() && (*buf)->size()==bytes,"short page read");
        auto source=std::make_shared<arrow::io::BufferReader>(*buf);
        auto pager=parquet::PageReader::Open(source,right-left,di.codec);
        size_t callback=first;
        pager->set_data_page_filter([&](const parquet::DataPageStats& pg){
            require(callback<last && pg.num_values==di.pages[callback].r-di.pages[callback].l,"unexpected data page");
            ++callback;
            return false;
        });
        auto column=parquet::ColumnReader::Make(pq->metadata()->schema()->Column(3),std::move(pager));
        auto reader=std::dynamic_pointer_cast<parquet::Int64Reader>(column);
        require(bool(reader),"missing Int64 reader");
        I off=left;
        while(off<right){
            I got=0;
            auto n=reader->ReadBatch(right-off,nullptr,nullptr,times.data()+off,&got);
            require(n==got && got>0,"wrong page row count");
            off+=got;
        }
        require(!reader->HasNext() && callback==last,"range did not return exactly the requested pages");
        ++m.read_calls;
        m.pages_read+=last-first;
        m.decoder_pages+=callback-first;
        m.rows_read+=right-left;
        m.compressed_read+=bytes;
    }
    I query(int plan,bool top,Answer *out,I cap,Metrics &m) {
        using Nanos=std::chrono::nanoseconds;
        auto start=Clock::now();
        m={};
        std::map<HP,std::vector<Probe>> probes;
        for(auto &a:alerts){
            a.z=0; a.counts.clear();
            if(a.h.empty()) continue;
            auto idx=logs.lower_bound({a.h,a.p});
            for(;idx!=logs.end() && idx->first.first==a.h;++idx) {
                if(!a.p.empty() && idx->first.second!=a.p)break;
                Probe pr(&a,&idx->first);
                for(auto &x:idx->second){
                    I al=std::max(x.s,a.t-width), om=std::min(x.s+x.d,a.t+slack);
                    if(al>om)continue;
                    I l=al-width_event,r=om+slack;
                    pr.lo=std::min(pr.lo,l); pr.hi=std::max(pr.hi,r);
                    pr.win.push_back({l,r,x.s,x.id,x.n,x.port});
                }
                if(!pr.win.empty())probes[idx->first].push_back(std::move(pr));
            }
        }
        auto scan=Clock::now();

        struct Task { Probe *pr; Schedule *sc; };
        struct Work { std::vector<Task> need; bool mixed=false; };
        std::vector<Work> work;
        std::vector<I> times;
        std::vector<S> h,p; std::vector<int32_t> port;
        std::vector<uint8_t> page_touched;
        for(const auto &g:groups){
            bool possible=false;
            for(auto it=probes.lower_bound({g.hl,""});it!=probes.end() && it->first.first<=g.hu;++it){
                if(it->first.second<g.pl || it->first.second>g.pu)continue;
                for(auto &pr:it->second)if(pr.hi>=g.b && pr.lo<=g.c){possible=true;break;}
                if(possible)break;
            }
            if(!possible)continue;
            if(!g.one_key){
                auto rg=pq->RowGroup(g.gid);
                read_col<parquet::ByteArrayReader,parquet::ByteArray>(rg,0,g.n,h,copy_bytes);
                read_col<parquet::ByteArrayReader,parquet::ByteArray>(rg,1,g.n,p,copy_bytes);
                read_col<parquet::Int32Reader,int32_t>(rg,2,g.n,port,[](int32_t v){return v;});
                m.key_bytes_read+=g.keys;
            }
            const auto &di=directory[g.gid];
            const auto &pages=di.pages;
            const size_t np=pages.size();
            m.indexed_pages+=np;
            work.resize(np);
            for(size_t j=0;j<np;++j){work[j].need.clear();work[j].mixed=false;}
            times.resize(g.n);

            if(plan==ADAPT){
                page_touched.assign(np,0);
                // Case 1: Single-key row group -> O(1) whole-group certification when fully covered with 0 cuts;
                // otherwise estimate batch page-read ratio from cut count & cross-probe sharing.
                if(g.one_key){
                    auto it=probes.find({g.hl,g.pl});
                    if(it!=probes.end()){
                        std::vector<std::pair<Probe*,Schedule*>> split_probes;
                        size_t total_cuts=0;
                        for(auto &pr:it->second){
                            if(pr.hi<g.b || pr.lo>g.c)continue;
                            auto &sc=pr.get(g.port,top,ADAPT);
                            if(!sc.hits(g.b,g.c))continue;
                            size_t u_lo=sc.run(g.b), u_hi=sc.run(g.c);
                            if(sc.mn<=g.b && g.c<=sc.mx && u_lo==u_hi){
                                // O(1) whole-group certification across all np pages!
                                m.candidate_visits+=np;
                                m.certified_visits+=np;
                                m.candidate_rows+=g.n;
                                m.certified_rows+=g.n;
                                ++m.adapt_group_certs;
                                contribute(*pr.alert,top,sc.vals[u_lo],g.n);
                                std::fill(page_touched.begin(),page_touched.end(),uint8_t(1));
                            }else{
                                split_probes.emplace_back(&pr,&sc);
                                total_cuts+=(u_hi-u_lo);
                            }
                        }
                        if(!split_probes.empty()){
                            size_t v_g=split_probes.size();
                            double s_batch=occ_survive(total_cuts,np);
                            double s_visit=occ_survive(total_cuts/v_g,np);
                            double theta_read=1.0-s_batch;
                            bool use_cert=!((theta_read>0.95) && (s_visit<=0.15));
                            if(!use_cert)++m.adapt_fallbacks;
                            for(size_t j=0;j<np;++j){
                                const auto &pg=pages[j];
                                I k=pg.r-pg.l;
                                for(auto &sp:split_probes){
                                    auto *pr=sp.first; auto *sc=sp.second;
                                    if(pr->hi<pg.b || pr->lo>pg.c || !sc->hits(pg.b,pg.c))continue;
                                    ++m.candidate_visits; m.candidate_rows+=k; page_touched[j]=1;
                                    if(use_cert){
                                        auto u=sc->run(pg.b);
                                        if(k<=2 || pg.b==pg.c || u==sc->cuts.size() || sc->cuts[u]>pg.c){
                                            ++m.certified_visits; m.certified_rows+=k;
                                            if(k==2){
                                                contribute(*pr->alert,top,sc->vals[u],1);
                                                contribute(*pr->alert,top,sc->vals[sc->run(pg.c)],1);
                                            }else contribute(*pr->alert,top,sc->vals[u],k);
                                            continue;
                                        }
                                    }
                                    work[j].need.push_back({pr,sc});
                                }
                            }
                        }
                    }
                    for(size_t j=0;j<np;++j){
                        if(page_touched[j]){++m.pages_touched;m.compressed_touched+=pages[j].bytes;}
                        m.decoded_visits+=work[j].need.size();
                        if(!work[j].need.empty())m.requested_bytes+=pages[j].bytes;
                    }
                }else{
                    // Case 2: Multi-key row group -> measure homogeneous page fraction & cut density.
                    size_t n_hom=0;
                    for(size_t j=0;j<np;++j){
                        I l=pages[j].l,r=pages[j].r-1;
                        bool mix=(h[l]!=h[r] || p[l]!=p[r] || port[l]!=port[r]);
                        work[j].mixed=mix;
                        if(!mix)++n_hom;
                    }
                    bool use_cert=(n_hom>0);
                    if(use_cert){
                        size_t v_cnt=0,cut_sum=0;
                        for(size_t j=0;j<np;++j){
                            if(work[j].mixed)continue;
                            I l=pages[j].l;
                            auto it=probes.find({h[l],p[l]});
                            if(it==probes.end())continue;
                            for(auto &pr:it->second){
                                if(pr.hi<g.b || pr.lo>g.c)continue;
                                auto &sc=pr.get(port[l],top,ADAPT);
                                if(sc.hits(g.b,g.c)){
                                    ++v_cnt;
                                    cut_sum+=(sc.run(g.c)-sc.run(g.b));
                                }
                            }
                            if(v_cnt>=8)break; // small constant-time sample of active schedules on this group
                        }
                        if(v_cnt>0){
                            size_t adj_cuts=(cut_sum*n_hom+np-1)/np;
                            double s_batch=occ_survive(adj_cuts,np);
                            double s_visit=occ_survive(cut_sum/v_cnt,np);
                            double f_hom=static_cast<double>(n_hom)/static_cast<double>(np);
                            double theta_read=1.0-f_hom*s_batch;
                            if((theta_read>0.95) && (s_visit<=0.15)) use_cert=false;
                        }
                    }
                    if(!use_cert)++m.adapt_fallbacks;
                    for(size_t j=0;j<np;++j){
                        auto &pg=pages[j]; auto &job=work[j];
                        I l=pg.l,r=pg.r-1,k=pg.r-pg.l;
                        HP a(h[l],p[l]), b(h[r],p[r]);
                        bool touched=false;
                        for(auto it=probes.lower_bound(a);it!=probes.end() && it->first<=b;++it){
                            for(auto &pr:it->second){
                                if(pr.hi<pg.b || pr.lo>pg.c)continue;
                                auto *sc=job.mixed?nullptr:&pr.get(port[l],top,ADAPT);
                                if(sc && !sc->hits(pg.b,pg.c))continue;
                                ++m.candidate_visits; m.candidate_rows+=k; touched=true;
                                if(use_cert && sc){
                                    auto u=sc->run(pg.b);
                                    if(k<=2 || pg.b==pg.c || u==sc->cuts.size() || sc->cuts[u]>pg.c){
                                        ++m.certified_visits; m.certified_rows+=k;
                                        if(k==2){
                                            contribute(*pr.alert,top,sc->vals[u],1);
                                            contribute(*pr.alert,top,sc->vals[sc->run(pg.c)],1);
                                        }else contribute(*pr.alert,top,sc->vals[u],k);
                                        continue;
                                    }
                                }
                                job.need.push_back({&pr,sc});
                            }
                        }
                        if(touched){++m.pages_touched;m.compressed_touched+=pg.bytes;}
                        m.decoded_visits+=job.need.size();
                        if(!job.need.empty())m.requested_bytes+=pg.bytes;
                    }
                }
            }else{
                for(size_t j=0;j<np;++j){
                    auto &pg=pages[j]; auto &job=work[j];
                    I l=pg.l,r=pg.r-1,k=pg.r-pg.l;
                    HP a=g.one_key?HP(g.hl,g.pl):HP(h[l],p[l]);
                    HP b=g.one_key?a:HP(h[r],p[r]);
                    job.mixed=!g.one_key && (a!=b || port[l]!=port[r]);
                    bool touched=false;
                    for(auto it=probes.lower_bound(a);it!=probes.end() && it->first<=b;++it){
                        for(auto &pr:it->second){
                            if(pr.hi<pg.b || pr.lo>pg.c)continue;
                            auto *sc=job.mixed?nullptr:&pr.get(g.one_key?g.port:port[l],top,plan);
                            if(sc && !sc->hits(pg.b,pg.c))continue;
                            ++m.candidate_visits; m.candidate_rows+=k; touched=true;
                            if(plan!=FULL && sc){
                                auto u=sc->run(pg.b);
                                if(k<=2 || pg.b==pg.c || u==sc->cuts.size() || sc->cuts[u]>pg.c){
                                    ++m.certified_visits; m.certified_rows+=k;
                                    if(k==2){
                                        contribute(*pr.alert,top,sc->vals[u],1);
                                        contribute(*pr.alert,top,sc->vals[sc->run(pg.c)],1);
                                    }else contribute(*pr.alert,top,sc->vals[u],k);
                                    continue;
                                }
                            }
                            job.need.push_back({&pr,sc});
                        }
                    }
                    if(touched){++m.pages_touched;m.compressed_touched+=pg.bytes;}
                    m.decoded_visits+=job.need.size();
                    if(!job.need.empty())m.requested_bytes+=pg.bytes;
                }
            }

            for(size_t j=0;j<work.size();){
                if(work[j].need.empty()){++j;continue;}
                size_t last=j+1;
                while(last<work.size() && !work[last].need.empty())++last;
                read_range(di,j,last,times,m);
                for(;j<last;++j){
                    const auto &pg=pages[j];
                    auto &job=work[j];
                    if(!job.mixed){
                        for(auto &v:job.need)emit(*v.pr->alert,*v.sc,top,times,pg.l,pg.r);
                        continue;
                    }
                    ++m.mixed_pages_read;
                    for(I l=pg.l,r;l<pg.r;l=r){
                        for(r=l+1;r<pg.r && h[l]==h[r] && p[l]==p[r] && port[l]==port[r];++r){}
                        auto it=probes.find({h[l],p[l]});
                        if(it==probes.end())continue;
                        for(auto &pr:it->second){
                            if(times[r-1]<pr.lo || times[l]>pr.hi)continue;
                            auto &sc=pr.get(port[l],top,plan==ADAPT?ADAPT:plan);
                            if(sc.hits(times[l],times[r-1]))emit(*pr.alert,sc,top,times,l,r);
                        }
                    }
                }
            }
        }
        require(m.requested_bytes==m.compressed_read && m.decoder_pages==m.pages_read,"decoder differs from plan");
        m.ns_scan=std::chrono::duration_cast<Nanos>(Clock::now()-scan).count();
        I k=0;
        for(auto &a:alerts){
            if(!top){
                require(k<cap,"count capacity");out[k++]={a.aid,0,a.z};continue;
            }
            std::vector<std::pair<I,I>> ranking;
            for(auto &e:a.counts)ranking.emplace_back(-e.second,e.first);
            auto take=std::min<size_t>(ranking.size(),10);
            std::partial_sort(ranking.begin(),ranking.begin()+take,ranking.end());
            for(size_t j=0;j<take;++j){
                require(k<cap,"ranking capacity");out[k++]={a.aid,ranking[j].second,-ranking[j].first};
            }
        }
        m.ns_query=std::chrono::duration_cast<Nanos>(Clock::now()-start).count();
        return k;
    }
};
thread_local S err;
}
extern "C" const char *r76_error(){return err.c_str();}
extern "C" void *r76_open(const char *path,AlertInput *aa,I na,LogInput *ll,I nl,I width,I width_event,I slack) {
    try {return new Reader(path,aa,na,ll,nl,width,width_event,slack);}
    catch(const std::exception &e){err=e.what();return nullptr;}
}
extern "C" void r76_close(void *r){delete static_cast<Reader*>(r);}
extern "C" I r76_query(void *r,int plan,int top,Answer *out,I n,Metrics *m) {
    try {return static_cast<Reader*>(r)->query(plan,top,out,n,*m);}
    catch(const std::exception &e){err=e.what();return -1;}
}
extern "C" I r76_validate(void *r) {
    try {return static_cast<Reader*>(r)->validate();}
    catch(const std::exception &e){err=e.what();return -1;}
}
