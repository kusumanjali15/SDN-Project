#!/usr/bin/env python3
"""
Sensitivity of the ML decision rule to r (positives), W (window) and theta (threshold).

  python ml/live/sensitivity.py --train <capture flows.csv> --heldout <flows.csv> --out <dir>

Flow scores come from the same models as evaluate.py (5-fold by session on the
capture run; a model trained on the whole capture run for the held-out runs);
only the decision rule changes. Reports, per setting: attacks blocked, median
time to decision, and sessions with a benign host isolated.
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupKFold

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.live.evaluate import load, X, session_level, p_att   # noqa: E402
from ml.evaluation import crossdataset as cd                  # noqa: E402


def scores(tr, ho):
    Xm = X(tr)
    p_tr = np.zeros(len(tr))
    for a, b in GroupKFold(n_splits=5).split(Xm, tr["cls"], tr["session_id"]):
        det = cd.Detector().fit(Xm[a], tr["cls"].values[a])
        p_tr[b] = p_att(det, Xm[b])
    det = cd.Detector().fit(Xm, tr["cls"].values)
    return p_tr, p_att(det, X(ho))


def summarize(rows):
    d = pd.DataFrame(rows)
    att = d[d["detected"].notna()]
    det = att[att["detected"] == True]                   # noqa: E712
    slow = att[att["variant"].str.contains("T2|slow")]
    return {"blocked": int(len(det)), "attacks": int(len(att)),
            "slow_blocked": int((slow["detected"] == True).sum()), "slow": int(len(slow)),  # noqa: E712
            "median_t_s": round(float(det["t_detect_s"].median()), 2) if len(det) else None,
            "fi_sessions": int((d["n_false"] > 0).sum()), "sessions": int(len(d))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", required=True); ap.add_argument("--heldout", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--gen", help="flows of the new-tools / bursty-benign run (optional)")
    a = ap.parse_args()
    tr, ho = load(a.train), load(a.heldout)
    p_tr, p_ho = scores(tr, ho)
    grid = [(r, v, w, th) for th in (0.5, 0.6, 0.7, 0.8) for r in (1, 2, 3, 5)
            for v in (5, 10, 20) for w in (5.0, 10.0, 20.0)]
    gen = load(a.gen) if a.gen else None
    p_gen = None
    if gen is not None:
        base = pd.concat([tr, ho], ignore_index=True)
        det = cd.Detector().fit(X(base), base["cls"].values)
        p_gen = p_att(det, X(gen))
    out = []
    for r, v, w, th in grid:
        A = summarize(session_level(tr, p_tr >= th, r_hits=r, window=w, r_volume=v))
        B = summarize(session_level(ho, p_ho >= th, r_hits=r, window=w, r_volume=v))
        G = summarize(session_level(gen, p_gen >= th, r_hits=r, window=w, r_volume=v)) \
            if gen is not None else None
        out.append({"r_ports": r, "r_volume": v, "W": w, "theta": th, "in_domain": A,
                    "held_out": B, "new_tools_bursty": G})
        print(r, v, w, th, A, B, G, flush=True)
    for r in (1, 2, 3, 5):    # the original per-source rule, for comparison
        A = summarize(session_level(tr, p_tr >= 0.6, r_hits=r, rule="source"))
        B = summarize(session_level(ho, p_ho >= 0.6, r_hits=r, rule="source"))
        G = summarize(session_level(gen, p_gen >= 0.6, r_hits=r, rule="source")) \
            if gen is not None else None
        out.append({"rule": "source", "r": r, "W": 10.0, "theta": 0.6, "in_domain": A,
                    "held_out": B, "new_tools_bursty": G})
        print("source", r, A, B, G, flush=True)
    Path(a.out).mkdir(parents=True, exist_ok=True)
    (Path(a.out) / "sensitivity.json").write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
