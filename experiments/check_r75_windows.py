"""Finite, independent checks of the shared-tick and cancellation criteria."""
from itertools import combinations,product
from collections import Counter
import json

def check():
    stats=Counter()
    # Translation allows A=[0,span]. Event width is W+D. Include intervals
    # clipped at either end and point logs exactly on the alert boundaries.
    for span,W,D in product(range(1,7),range(1,6),range(5)):
        Q,P=span-W,D
        logs=[(s,e) for s in range(-1,span+1) for e in range(max(0,s),span+2)]
        for cert in (False,True):
            def window(se):
                s,e=se
                if cert:
                    if s<0 or e>span or e-W>s+D: return None
                    return e-W,s+D
                return max(0,s)-W,min(e,span)+D
            windows={x:window(x) for x in logs if window(x) is not None}
            if Q<=P:
                assert all(l<=Q<=P<=r for l,r in windows.values())
            else:
                # Arrival at P+1 cancels a same-weight departure at P+1.
                pair=[windows[x,x] for x in (0,W+D+1)]
                assert pair[0][1]+1==pair[1][0]==P+1
                assert [sum(l<=t<=r for l,r in pair) for t in (P,P+1)]==[1,1]
                stats['counterexamples']+=1
            saw_cancel=False
            for K in (1,2,3):
                for group in combinations(windows,K):
                    # Invert ID order for logs with the same lower endpoint.
                    atoms=[(s,-i,*windows[x]) for i,x in enumerate(group) for s in [x[0]]]
                    old,owner=(),None
                    owner_changes=0
                    has_cancel=False
                    for t in range(-W,span+D+2):
                        alive=tuple((s,i) for s,i,l,r in atoms if l<=t<=r)
                        if alive!=old and len(alive)==len(old): has_cancel=True
                        nxt=min(alive,default=None)
                        owner_changes+=int(nxt!=owner)
                        old,owner=alive,nxt
                    if Q<=P:
                        assert not has_cancel
                        if not cert:
                            assert owner_changes<=K+1
                            stats['owner_bound_cases']+=1
                    saw_cancel |= has_cancel
                    stats['families']+=1
            assert saw_cancel==(Q>P)
            stats['settings']+=1
    return dict(stats)

if __name__=="__main__":
    if not __debug__:raise RuntimeError('Run Python with assertions enabled')
    print(json.dumps(check(),sort_keys=True))
