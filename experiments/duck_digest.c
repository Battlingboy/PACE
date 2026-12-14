/* DuckDB public C API, dynamically bound to the same library as the Python wheel.
 * Prepared SQL returns ID-ordered metadata and payloads. Consume vector slots in C.
 * No packet/log/alert body is copied into a Python object or encoded as hex. */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

typedef uint64_t idx;
typedef void *handle;
typedef struct { idx count, rows, changed; void *columns; char *message; void *internal; } result;
typedef union { struct {uint32_t length; char rest[12];} inline_value; uint64_t words[2]; } dbstring;
_Static_assert(sizeof(dbstring)==16,"DuckDB string_t width");

#define DUCK_FUNCS(X) \
 X(int,create_config,(handle*)) X(int,set_config,(handle,const char*,const char*)) X(void,destroy_config,(handle*)) \
 X(int,open_ext,(const char*,handle*,handle,char**)) X(void,close,(handle*)) \
 X(int,connect,(handle,handle*)) X(void,disconnect,(handle*)) X(void,free,(void*)) \
 X(idx,data_chunk_get_size,(handle)) X(handle,data_chunk_get_vector,(handle,idx)) \
 X(void*,vector_get_data,(handle)) X(uint64_t*,vector_get_validity,(handle)) \
 X(const char*,string_t_data,(dbstring*)) X(uint32_t,string_t_length,(dbstring)) \
 X(int,prepare,(handle,const char*,handle*)) X(const char*,prepare_error,(handle)) X(void,destroy_prepare,(handle*)) \
 X(int,bind_int64,(handle,idx,int64_t)) X(int,execute_prepared,(handle,result*)) \
 X(const char*,result_error,(result*)) X(void,destroy_result,(result*)) \
 X(idx,result_chunk_count,(result)) X(handle,result_get_chunk,(result,idx)) X(void,destroy_data_chunk,(handle*)) \
 X(int,query,(handle,const char*,result*)) X(char*,value_varchar,(result*,idx,idx))
#define DECL(r,n,a) static r (*db_##n) a;
DUCK_FUNCS(DECL)

static int invalid(uint64_t *valid, idx i) {
    return valid && !(valid[i/64] & ((uint64_t)1 << (i%64)));
}

typedef struct { handle db,conn,stmt; } reader;
typedef struct { int64_t id, parent, lo, hi; } interval;
typedef struct { int64_t parent, lo, hi; } group;
typedef struct {
    int64_t *logs;
    interval *edges;
    group *groups;
    idx nlogs, nedges, ngroups;
    uint64_t bytes;
    char sha[65];
} answer;
static handle lib;
static char error_text[1536];
const char *wd_error(void) { return error_text; }
static int fail(const char *details) {
    snprintf(error_text,sizeof(error_text),"%s",details? details:"Unknown DuckDB error");
    return -1;
}
static int bind_api(const char *path) {
    if(lib) return 0;
    lib=dlopen(path,RTLD_NOW|RTLD_LOCAL);
    if(!lib) return fail(dlerror());
#define LOAD(r,n,a) db_##n=dlsym(lib,"duckdb_"#n); if(!db_##n) { fail("Missing duckdb_"#n); dlclose(lib); lib=NULL; return -1; }
    DUCK_FUNCS(LOAD)
    return 0;
}
void wd_close(reader *r) {
    if(!r) return;
    if(r->stmt) db_destroy_prepare(&r->stmt);
    if(r->conn) db_disconnect(&r->conn);
    if(r->db) db_close(&r->db);
    free(r);
}
reader *wd_open(const char *so, const char *path, const char *sql) {
    if(bind_api(so)) return NULL;
    reader *r=calloc(1,sizeof(*r));
    handle cfg=NULL;
    char *err=NULL;
    if(!r) { fail("Cannot allocate reader"); return NULL; }
    if(db_create_config(&cfg)||db_set_config(cfg,"access_mode","READ_ONLY")||
       db_set_config(cfg,"threads","1")||db_set_config(cfg,"memory_limit","67108864B")) {
        fail("Cannot configure single-thread 64 MiB reader"); goto failed;
    }
    if(db_open_ext(path,&r->db,cfg,&err)) { fail(err); if(err) db_free(err); goto failed; }
    db_destroy_config(&cfg);
    if(db_connect(r->db,&r->conn)) { fail("Cannot connect"); goto failed; }
    if(db_prepare(r->conn,sql,&r->stmt)) { fail(db_prepare_error(r->stmt)); goto failed; }
    return r;
failed:
    if(cfg) db_destroy_config(&cfg);
    wd_close(r); return NULL;
}
/* Small metadata queries only (settings and EXPLAIN JSON). */
char *wd_text(reader *r,const char *sql,idx col) {
    result res={0};
    if(db_query(r->conn,sql,&res)) { fail(db_result_error(&res)); db_destroy_result(&res); return NULL; }
    char *value=db_value_varchar(&res,col,0);
    db_destroy_result(&res); return value;
}
void wd_free_text(char *s) { db_free(s); }
void wd_free_answer(answer *a) {
    if(a) { free(a->logs); free(a->edges); free(a->groups); free(a); }
}
static int by_parent(const void *left, const void *right) {
    const group *a=left,*b=right;
    return (a->parent>b->parent)-(a->parent<b->parent);
}
static int hash_row(EVP_MD_CTX *ctx,int64_t id,dbstring *raw,uint32_t n) {
    uint8_t head[12];
    for(int k=0;k<8;k++) head[k]=(uint8_t)((uint64_t)id>>(8*k));
    for(int k=0;k<4;k++) head[8+k]=(uint8_t)(n>>(8*k));
    return EVP_DigestUpdate(ctx,head,12)==1 &&
           (!n || EVP_DigestUpdate(ctx,db_string_t_data(raw),n)==1);
}
static void reduce_groups(answer *a) {
    if(!a->nedges) return;
    qsort(a->groups,a->nedges,sizeof(group),by_parent);
    for(idx i=0;i<a->nedges;i++) {
        const group current=a->groups[i];
        if(a->ngroups && a->groups[a->ngroups-1].parent==current.parent) {
            group *last=&a->groups[a->ngroups-1];
            if(current.lo>last->lo) last->lo=current.lo;
            if(current.hi<last->hi) last->hi=current.hi;
        } else {
            a->groups[a->ngroups++]=current;
        }
    }
}
answer *wd_query(reader *r,int64_t aid) {
    result res={0};
    handle chunk=NULL;
    answer *a=calloc(1,sizeof(*a));
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    idx seen=0, cap=0;
    int root_seen=0;
    int64_t prev=0;
    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned n_digest=0;
    const char hex[]="0123456789abcdef";
    if(!a || !ctx || EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)!=1) { fail("SHA-256 initialization"); goto failed; }
    if(db_bind_int64(r->stmt,1,aid) || db_execute_prepared(r->stmt,&res)) { fail(db_result_error(&res)); goto failed; }
    for(idx ci=0;ci<db_result_chunk_count(res);ci++) {
        chunk=db_result_get_chunk(res,ci);
        if(!chunk) { fail("Cannot retrieve result chunk"); goto failed; }
        idx n=db_data_chunk_get_size(chunk);
        if(seen+n>cap) {
            cap=(seen+n)*2;
            void *p=realloc(a->logs,sizeof(int64_t)*cap);
            if(!p) { fail("Growing logs"); goto failed; } a->logs=p;
            p=realloc(a->edges,sizeof(interval)*cap);
            if(!p) { fail("Growing intervals"); goto failed; } a->edges=p;
            p=realloc(a->groups,sizeof(group)*cap);
            if(!p) { fail("Growing groups"); goto failed; } a->groups=p;
        }
        const int64_t *cols[4];
        uint64_t *valid[5];
        for(int k=0;k<4;k++) {
            handle v=db_data_chunk_get_vector(chunk,k);
            cols[k]=db_vector_get_data(v); valid[k]=db_vector_get_validity(v);
        }
        handle bodies=db_data_chunk_get_vector(chunk,4);
        dbstring *raw=db_vector_get_data(bodies);
        valid[4]=db_vector_get_validity(bodies);
        for(idx i=0;i<n;i++) {
            int64_t id=cols[0][i];
            if(invalid(valid[0],i) || invalid(valid[4],i) || (seen && id<=prev)) {
                fail("NULL or out-of-order raw record"); goto failed;
            }
            prev=id; seen++;
            uint32_t size=db_string_t_length(raw[i]);
            if(!hash_row(ctx,id,raw+i,size)) { fail("Hash update failed"); goto failed; }
            a->bytes+=size;
            if(invalid(valid[1],i)) {
                if(id==aid) root_seen=1;
                else a->logs[a->nlogs++]=id;
            } else {
                if(invalid(valid[2],i)||invalid(valid[3],i)) { fail("NULL interval"); goto failed; }
                int64_t parent=cols[1][i], lo=cols[2][i], hi=cols[3][i];
                a->edges[a->nedges]=(interval){id,parent,lo,hi};
                a->groups[a->nedges++]=(group){parent,lo,hi};
            }
        }
        db_destroy_data_chunk(&chunk);
    }
    if(!root_seen || EVP_DigestFinal_ex(ctx,digest,&n_digest)!=1 || n_digest!=32) { fail("Missing root or digest"); goto failed; }
    for(unsigned i=0;i<32;i++) { a->sha[2*i]=hex[digest[i]>>4]; a->sha[2*i+1]=hex[digest[i]&15]; }
    reduce_groups(a);
    EVP_MD_CTX_free(ctx); db_destroy_result(&res); return a;
failed:
    if(chunk) db_destroy_data_chunk(&chunk);
    if(ctx) EVP_MD_CTX_free(ctx);
    db_destroy_result(&res); wd_free_answer(a); return NULL;
}
