"""Independent finite-domain checks for asymmetric integer windows and skew probes."""
from itertools import combinations
import json


def subsets(values, max_count):
    return (group for count in range(1,min(len(values),max_count)+1)
            for group in combinations(values,count))


def clipped(t,h,w,d):
    return (max(0,t-d),min(h,t+w))


def group_checks():
    bounds = groups = 0
    for h in range(9):
        ticks = tuple(range(h+1))
        for w in range(4):
            for d in range(4):
                times = tuple(range(-w,h+d+1))
                intervals = [clipped(t,h,w,d) for t in times]
                minimum = next(len(points) for points in subsets(ticks,len(ticks))
                    if all(any(lo<=x<=hi for x in points) for lo,hi in intervals))
                expected = 1 if h==0 else 2+(h-1)//(w+d+1)
                assert minimum==expected,(h,w,d,minimum,expected)
                bounds += 1
                for group in subsets(times,3):
                    common = any(all(t-d<=x<=t+w for t in group) for x in ticks)
                    assert common == (max(group)-min(group)<=w+d)
                    if h<=w+d:
                        assert all(any(t-d<=x<=t+w for x in (0,h)) for t in group)
                    groups += 1
    return {"branch_bound_families":bounds,"joint_groups":groups}


def skew_checks():
    cases = 0
    for h in range(6):
        for w in range(3):
            for d in range(3):
                p,q = d,h-w
                times = tuple(range(-w,h+d+1))
                for group in subsets(times,len(times)):
                    left = [t for t in group if t<min(p,q)]
                    right = [t for t in group if t>max(p,q)]
                    middle = [t for t in group if min(p,q)<=t<=max(p,q)]
                    if p>=q and middle:
                        reps = [middle[0]]
                    else:
                        reps = list(middle)
                        if left and p not in middle:
                            reps.append(max(left))
                        if right and q not in middle:
                            reps.append(min(right))
                    spans = {clipped(t,h,w,d) for t in group}
                    maximal = {(lo,hi) for lo,hi in spans
                               if not any((b,c)!=(lo,hi) and b<=lo and c>=hi for b,c in spans)}
                    assert {clipped(t,h,w,d) for t in reps}==maximal,(group,reps,maximal)
                    cases += 1
    return {"skew_families":cases}


if __name__ == "__main__":
    print(json.dumps(group_checks() | skew_checks() | {"status":"pass"},sort_keys=True))
