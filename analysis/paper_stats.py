#!/usr/bin/env python3
"""Numbers for the paper's tables: medians with bootstrap 95% CIs, counts as k/n.

  python analysis/paper_stats.py <signature sessions.csv> <capture sessions.csv> [<live ml sessions.csv>]
"""
import csv
import random
import statistics
import sys


def f(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def ci(xs, reps=5000, seed=7):
    if len(xs) < 2:
        return None
    rng = random.Random(seed)
    meds = sorted(statistics.median(rng.choices(xs, k=len(xs))) for _ in range(reps))
    return meds[int(0.025 * reps)], meds[int(0.975 * reps) - 1]


def group(r):
    sc, v = r["scenario"], r.get("variant", "")
    if sc in ("slow_scan", "slow_scan_alt") or (sc == "port_scan" and "T2" in v):
        return "slow scan (T2)" if sc != "slow_scan_alt" else "slow connect scan (alt)"
    if sc == "syn_flood_alt":
        return "SYN flood (alt tools)"
    if sc == "port_scan_alt":
        return "fast connect scan (alt)"
    return {"icmp_flood": "ICMP flood", "syn_flood": "SYN flood", "port_scan": "fast scan",
            "benign": "benign"}.get(sc, sc)


def table(path, title):
    rows = list(csv.DictReader(open(path)))
    print(f"\n## {title} ({path})")
    groups = {}
    for r in rows:
        groups.setdefault(group(r), []).append(r)
    for g, rs in groups.items():
        if g == "benign":
            fi = sum(1 for r in rs if r.get("false_isolations"))
            print(f"{g:15s} sessions={len(rs)} with false isolation={fi}")
            continue
        det = [r for r in rs if r["detected"] == "True"]
        t = [f(r["t_decision_from_first_pkt_s"]) for r in det if f(r.get("t_decision_from_first_pkt_s")) is not None]
        v = [f(r["decision_to_verified_ms"]) for r in det if f(r.get("decision_to_verified_ms")) is not None]
        res = [f(r["residual_pkts_after_verified"]) for r in det if f(r.get("residual_pkts_after_verified")) is not None]
        span = [f(r["attack_span_s"]) for r in rs if f(r.get("attack_span_s")) is not None]
        pk = [f(r["attack_pkts_at_victim"]) for r in rs if f(r.get("attack_pkts_at_victim")) is not None]
        fi = sum(1 for r in rs if r.get("false_isolations"))
        c = ci(t)
        print(f"{g:15s} detected {len(det)}/{len(rs)}"
              + (f" | t median {statistics.median(t):.2f} s (95% CI {c[0]:.2f}-{c[1]:.2f}; range {min(t):.2f}-{max(t):.2f})" if t and c else (f" | t {t}" if t else ""))
              + (f" | verified median {statistics.median(v):.1f} ms (max {max(v):.1f})" if v else "")
              + (f" | residual pkts total {sum(res):.0f}" if res else "")
              + (f" | attack pkts at victim total {sum(pk):.0f}" if pk else "")
              + (f" | span median {statistics.median(span):.2f} s" if span else "")
              + f" | sessions with false isolation {fi}")


if __name__ == "__main__":
    table(sys.argv[1], "Signature enforcement (live)")
    table(sys.argv[2], "No enforcement (capture run)")
    if len(sys.argv) > 3:
        table(sys.argv[3], "Flow RF (live)")
