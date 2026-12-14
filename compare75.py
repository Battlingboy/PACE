"""Check the replay against the paper run and export paired comparisons. Run from package root."""
import json,csv,sys
from pathlib import Path
root=Path(__file__).resolve().parent
ref=root/'results' if (root/'results').exists() else root
rr=Path(sys.argv[1]) if len(sys.argv)>1 else root/'repeat'
out=Path(sys.argv[2]) if len(sys.argv)>2 else root
out.mkdir(exist_ok=True,parents=True)
def pair(name):
    return [json.loads((p/('r75_'+name+'.json')).read_bytes()) for p in (ref,rr)]
def write(name,rows):
    with (out/('R75-'+name+'.csv')).open('w',newline='',encoding='utf8') as fp:
        f=csv.writer(fp)
        for row in rows:f.writerow([round(v,7) if type(v)==float else v for v in row])
def ci(item):
    return [item['ratio']]+(item['ci95'] if 'ci95' in item else [item['lo'],item['hi']])
dr=[['dataset','plan','matched_alerts','first_pass_decodes','extra_decodes','total_decodes','first_pass_bytes','extra_bytes','nav_bytes','inline_bytes','batch_ms','replay_ms']]
pr=[['layout','dataset','query','plan','alerts','unresolved_visits','distinct_units','compressed_bytes','batch_ms','replay_ms']]
checks=[['test','dataset','codec','query','control','test_arm','first_ratio','first_low95','first_high95','replay_ratio','replay_low95','replay_high95']]
a,b=pair('disk')
for n,d in a['cases'].items():
    e=b['cases'][n]
    for key in ['sha256','counts','roots']:assert d[key]==e[key]
    for plan,v in d['counts'].items():
        k,g=v['exact_blocks'],v['fallback_blocks']
        dr.append([n,plan,d['info']['matched'],k,g,k+g,v['exact_bytes'],v['fallback_exact_bytes'],v['nav_bytes'],v['directory_id_bytes'],d['median_ms'][plan],e['median_ms'][plan]])
    for tag in d['ratios']:
        checks.append(['sqlite',n,'LEB128','groups',*tag.split('/'),*ci(d['ratios'][tag]),*ci(e['ratios'][tag])])
for name in ['duck','asym','parquet','pages']:
    a,b=pair(name)
    for n,d in a['cohorts'].items():
        e=b['cohorts'][n]
        if name in ('duck','asym'):
            assert d['outputs_sha256']==e['outputs_sha256']
            for codec,tests in d['codecs'].items():
                for test,report in tests.items():
                    other=e['codecs'][codec][test]
                    assert report['counts']==other['counts']
                    for arm,v in report['baseline_over_pace'].items():
                        checks.append([name,n,codec,test,arm,'pace',*ci(v['wall_ms']),*ci(other['baseline_over_pace'][arm]['wall_ms'])])
        else:
            assert d['parquet_sha256']==e['parquet_sha256']
            for test,t in d['queries'].items():
                v=e['queries'][test]
                for k in ['reference_sha256','diagnostics']:assert t[k]==v[k]
                for arm,ms in t['median_ms'].items():
                    counts=t['diagnostics'].get(arm,{})
                    pr.append([name,n,test,arm,d['alerts'],counts.get('decoded_visits',''),counts.get('pages_read',counts.get('chunks_read','')),counts.get('compressed_read',''),ms['wall_ms'],v['median_ms'][arm]['wall_ms']])
                for tag,ratio in t['ratios'].items():
                    checks.append([name,n,'zstd' if name=='pages' else 'snappy',test,*tag.split('_over_'),*ci(ratio['wall_ms']),*ci(v['ratios'][tag]['wall_ms'])])
for row in checks:
    if row[1]=='nezha' and row[4] in ['membership','active','active_nav'] and row[3] in ['top','groups'] and row[5]!='active_inline':print(*row[:6],*[round(n,5) for n in row[6:]])
print('Passed both runs.',len(checks)-1,'comparisons')
write('disk',dr)
write('parquet',pr)
write('recheck',checks)
