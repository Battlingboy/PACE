"""Exhaustive finite checks for the window-width criterion in Section 3.2.3.
Run with Python 3.10+, without -O. No data or dependencies are needed.
"""
from itertools import combinations_with_replacement
def outcome(h,w,d,logs):
    # Translate the alert interval to [0,h]. Each log carries a positive weight.
    runs=[(max(0,s)-w,min(e,h)+d) for s,e,weight in logs]
    ticks=sorted(set([a for a,b in runs]+[b+1 for a,b in runs]))
    def active(t):
        return [i for i,(a,b) in enumerate(runs) if a<=t<=b]
    def weight(active):
        return sum(logs[i][2] for i in active)
    def owner(active):
        return min(active,key=lambda i:(logs[i][0],i),default=None)
    n_own=0
    cancel=False
    for t in ticks:
        l,r=active(t-1),active(t)
        assert l!=r
        cancel |= weight(l)==weight(r)
        n_own += int(owner(l)!=owner(r))
    if h<=w+d:
        assert not cancel and n_own<=len(logs)+1
        assert all(x<=h-w<=d<=y for x,y in runs)
    return cancel,n_own
def main():
    assert __debug__
    cases=geometries=0
    for h in range(1,7):
        pool=[(s,e,m) for s in range(-1,h+1) for e in range(max(0,s),h+2) for m in (1,2)]
        for w in range(1,5):
            for d in range(3):
                geometries+=1
                exists=False
                for k in (1,2,3):
                    for logs in combinations_with_replacement(pool,k):
                        cases+=1
                        exists |= outcome(h,w,d,logs)[0]
                assert exists==(h>w+d)
                if h>w+d:
                    nxt=w+d+1
                    assert outcome(h,w,d,[(0,0,1),(nxt,nxt,1)])[0]
    print(f"PASS {geometries} width settings, {cases} bucket families. Integer possible windows, including clipped logs.")
if __name__=='__main__':main()
