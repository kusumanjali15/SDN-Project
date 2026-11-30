#!/usr/bin/env python3
"""
Does a little local benign traffic fix false isolation under a new traffic profile?

  python ml/live/adaptation.py --base <live_train_flows.csv> --new <gen flows.csv> --out <dir>

Base model: trained on the original training set (the model used live).
Adapted:    base set + k benign sessions of the new (bursty) profile, k = 1, 2, 4;
            tested on the remaining sessions of the new run, 10 random draws each.
Decisions use the controller's rule (Eqs. (1)-(3)) on the flows replayed from
the run's mirror pcaps.
"""
import argparse
import json
import random
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.live.evaluate import load, X, session_level, CONF   # noqa: E402
from ml.live import flow_model as fm                         # noqa: E402


def score(rf, df):
    proba = rf.predict_proba(X(df))
    return 1.0 - proba[:, list(rf.classes_).index("benign")]


def summary(rows):
    d = pd.DataFrame(rows)
    att = d[d["detected"].notna()]
    out = {"sessions": int(len(d)), "fi_sessions": int((d["n_false"] > 0).sum()),
           "fi_benign_only": int(((d["n_false"] > 0) & (d["scenario"] == "benign")).sum()),
           "n_benign": int((d["scenario"] == "benign").sum())}
    for sc, g in att.groupby("scenario"):
        out[f"{sc}_detected"] = f"{int((g['detected'] == True).sum())}/{len(g)}"   # noqa: E712
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True); ap.add_argument("--new", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    base, new = load(a.base), load(a.new)
    res = {}
    rf = fm.new_forest(-1).fit(X(base), base["cls"].values)
    res["base_model"] = summary(session_level(new, score(rf, new) >= CONF))
    print("base", res["base_model"], flush=True)
    benign_ids = sorted(new.loc[new["scenario"] == "benign", "session_id"].unique())
    for k in (1, 2, 4):
        reps = []
        for rep in range(10):
            pick = set(random.Random(100 * k + rep).sample(benign_ids, k))
            tr = pd.concat([base, new[new["session_id"].isin(pick)]], ignore_index=True)
            te = new[~new["session_id"].isin(pick)]
            rf = fm.new_forest(-1).fit(X(tr), tr["cls"].values)
            reps.append(summary(session_level(te, score(rf, te) >= CONF)))
        res[f"adapted_k{k}"] = reps
        print(k, [(r["fi_sessions"], r["sessions"], r.get("port_scan_alt_detected"),
                   r.get("slow_scan_alt_detected"), r.get("syn_flood_alt_detected")) for r in reps],
              flush=True)
    Path(a.out).mkdir(parents=True, exist_ok=True)
    (Path(a.out) / "adaptation.json").write_text(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
