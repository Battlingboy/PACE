"""Generate the BOTS evaluation subsection exclusively from its measured receipts."""
import argparse
import json
from pathlib import Path


def triplet(stats, prefix=None):
    if prefix:
        fields = [prefix+"_"+state for state in ("correct","wrong","abstain")]
    else:
        fields = ["correct","wrong","abstained"]
    return tuple(stats.get(key,0) for key in fields)


def render(parents,payload):
    source = parents["datasets"]["primary"]
    rank = payload["datasets"]["primary"]
    if source["input_sha256"] != rank["input_sha256"]:
        raise ValueError("the parent and ranking experiments used different primary inputs")
    iis = source["iis"]
    eve = source["eve"]
    for case in (iis,eve):
        if case["sql_native_differences"] or case["verified_roots"] != len(case["root_receipts"]):
            raise ValueError("parent differential or receipt counts disagree")
    if rank["ordinary_sql_mismatches"]:
        raise ValueError("SQL and compact ranking disagree")
    anchored = [r for r in iis["root_receipts"] if r["stream_label"] is not None]
    nr = len(anchored)
    cases = iis["groups"]["all"]
    groups = rank["groups"]["repeated"]
    scored = groups["per_alert"]
    unique = groups["first_alert_per_native_tx"]
    ev = eve["groups"]["repeated"]["strict_inner"]
    if scored["roots"] != ev["parent_earliest_labeled"]:
        raise ValueError("repeated EVE cohorts disagree")
    rows = []
    def section(label):
        rows.append(r"\multicolumn{4}{@{}l}{\emph{"+label+r"}}\\")
    def line(label,values,size):
        if sum(values)!=size:
            raise ValueError(f"{label} counts {values} do not sum to {size}")
        rows.append(label+" & "+" & ".join(map(str,values))+r"\\")
    section("Stream label, real IIS ("+str(nr)+" alerts)")
    for label,policy in (("Inner, ignore status","loose_inner"),
                         ("Inner, match status","strict_inner"),
                         ("Direct Stream, optional IIS","strict_left")):
        line(label,triplet(cases[policy],"stream_top1"),nr)
    rows.append(r"\midrule")
    section("Native EVE parent, repeated keys ("+str(scored["roots"])+" alerts)")
    for label,key in (("Feasible, earliest","time_earliest"),("Feasible, midpoint","time_midpoint"),
                      ("Key, length, singleton","key_length_singleton"),
                      ("Feasible, length, singleton","time_length_singleton"),
                      ("Key, length, midpoint","key_length_midpoint"),
                      ("Feasible, length, midpoint","time_length_midpoint")):
        line(label,triplet(scored["methods"][key]),scored["roots"])
    transition = iis["strict_loose_transition_on_stream_labels"]
    orphan = sum(r["strict_left"]["top_stream"] is not None and
                 r["strict_left"]["top_parent_count"]==0 for r in anchored)
    compact_inner = ev["parent_earliest_correct"]
    controlled = ev["true_pair_in_set"]
    joints = ev["joint_labeled"]
    pairs = ev["candidate_pairs"]
    comparison = next(c for c in unique["contrasts"] if c["a"]=="time_length_midpoint"
                      and c["b"]=="key_length_midpoint")
    singleton = next(c for c in unique["contrasts"] if c["a"]=="time_length_singleton"
                     and c["b"]=="key_length_singleton")
    with_time, key_only = comparison["a_only"], comparison["b_only"]
    u = unique["roots"]
    paired_sentence = (
        f"For length-plus-midpoint, applying the time restriction changed no correctness outcomes across {u} distinct native transactions. "
        if with_time==key_only==0 else
        f"For length-plus-midpoint across {u} distinct native transactions, feasibility changed {with_time} incorrect or unanswered lookups "
        f"to correct and {key_only} correct lookups to incorrect or unanswered. ")
    s_only = transition.get("anchor_has_only_status_incompatible_parents",0)
    left = cases["strict_left"]["stream_top1_correct"]
    later = parents["datasets"].get("later")
    transfer = ""
    if later:
        count = later["iis"]["verified_roots"]
        transfer = (f" The later date contributes {count} eligible IDS "
                    + ("alert." if count==1 else "alerts."))
    lines = [
        r"\section{Feasible parents and identity on BOTS}\label{sec:r5parents}",
        r"Can an analyst preserve a matching network record when its server log cannot be identified? "
        r"We consider BOTS HTTP alerts, Stream completion records, and second-resolution IIS logs. "
        r"All policies use a 300\,s lookback, 1\,s response slack, and a closed 999,999\,$\mu$s log width. "
        r"Stream ranking minimizes distance to the alert and breaks ties by source locator. "
        r"The inner query requires a common-time parent. The optional-parent query first matches Streams "
        r"directly within the alert window and returns every feasible server record for each Stream.",
        r"\begin{table}[t]\centering\small",
        r"\caption{BOTS top-ranked results. The upper panel scores Stream identity by a unique response fingerprint. "
        r"The lower panel scores EVE parents by native transaction identity. Each row covers its entire labeled cohort.}"
        r"\label{tab:r5parents}",
        r"\setlength{\tabcolsep}{3pt}\begin{tabular}{@{}lrrr@{}}\toprule",
        r"Lookup and selection & Correct & Wrong & Abstain\\\midrule",
        *rows, r"\bottomrule\end{tabular}\end{table}",
        (r"Among "+str(nr)+r" alerts with a Stream label, "+str(s_only)+
         r" had a feasible IIS row for that Stream only when the status equality was omitted. "
         r"Direct matching returned "+str(left)+r" correctly. The first-ranked Stream had an empty parent set in "+
         str(orphan)+r" labeled lookups. IIS provides no shared request identifier with which to score those parents."),
        (r"For a parent-identity control we mask the EVE HTTP identifiers and client port, and coarsen its log clock to seconds. "
         r"The scorer links alerts and HTTP records by native transaction and flow identity with matching transport endpoints. "
         r"In the repeated-key/status cohort, the inner query "
         r"retained the reference Stream--parent pair in "+str(controlled)+"/"+str(joints)+r" jointly labeled lookups and emitted "+
         f"{pairs:,}"+r" candidate pairs across "+str(scored["roots"])+r" alerts. Its earliest-parent projection "
         r"ranked the native parent first for "+str(compact_inner)+r" alerts. Ordinary SQL reproduced all feasible intervals."),
        (r"Table~\ref{tab:r5parents} also fixes the same first-ranked direct Stream for all six parent selectors. "
         r"Length uses an exact, positive response length observed independently on each side. Singleton emits a parent "
         r"only for a unique match. Midpoint breaks length ties by distance to Stream completion, then locator. "
         r"The key control searches the entire HTTP key/status group. The feasible variant restricts that group to the common-time "
         r"set. "+paired_sentence+
         f"For length-plus-singleton on these transactions, {singleton['a_only']} were correct only with the time restriction "
         f"and {singleton['b_only']} only without it (exploratory paired exact $p={singleton['paired_exact_p_unadjusted']:.4f}$). "
         r"SQL reproduced every prediction. "
         r"The real IIS projection lacks response length."+transfer),
    ]
    # TeX is generated from numeric outcomes so rebuilding never copies table
    # entries or denominators by hand.
    return "\n\n".join(lines[:2])+"\n\n"+"\n".join(lines[2:-3])+"\n\n"+"\n\n".join(lines[-3:])+"\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--parents",type=Path,required=True)
    ap.add_argument("--payload",type=Path,required=True)
    ap.add_argument("--out",type=Path,required=True)
    ap.add_argument("--check",action="store_true")
    args = ap.parse_args()
    read = lambda p: json.loads(p.read_text(encoding="utf-8"))
    tex = render(read(args.parents),read(args.payload))
    if args.check:
        if args.out.read_text(encoding="utf-8") != tex:
            raise ValueError("generated parent results differ from the measured JSON")
    else:
        args.out.parent.mkdir(parents=True,exist_ok=True)
        args.out.write_text(tex,encoding="utf-8")


if __name__ == "__main__":
    main()
