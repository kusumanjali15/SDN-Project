#!/usr/bin/env python3
"""
Evaluate the live ML path (sensor flows -> random forest -> persistence) offline.

  python ml/live/evaluate.py --train <capture flows.csv> --heldout <flows.csv> \
      [--insdn <InSDN csv dir>] --out ml/results/live

Flows come from ml/live/build_training_set.py (the live sensor's own code).
Decisions replay the controller's rule exactly:
  positive   P(attack) = 1 - P(benign) >= 0.60
  trigger    3 positives from one source whose flows start within 10 s,
             available when the 3rd positive is emitted by the sensor (emit_ts)
  detection  trigger time - start of the first attack flow

Experiments
  A  in-domain, GroupKFold(5) by session over the capture run (flow + session level)
     with the autoencoder ablation (AE alone, AE AND RF)
  B  held out: train on the whole capture run, test on runs recorded on another
     day (signature experiment, 8/32/64-host sweep) - false isolations at scale
  C  learning curve: train on k random capture sessions, test on B
  D  cross-dataset: train on InSDN, test on all testbed flows (if --insdn)
"""
import argparse
import json
import random
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupKFold

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.live import flow_model as fm                      # noqa: E402
from ml.evaluation import crossdataset as cd              # noqa: E402

R_HITS, WINDOW, CONF, R_VOLUME = 3, 10.0, 0.60, 10
CLS = {"benign": "benign", "syn_flood": "flood", "syn_lowrate": "flood",
       "port_scan": "scan", "slow_scan": "scan", "syn_flood_alt": "flood",
       "port_scan_alt": "scan", "slow_scan_alt": "scan"}


def load(path):
    df = pd.read_csv(path)
    df = df[df["label"].isin(CLS)].reset_index(drop=True)
    df["cls"] = df["label"].map(CLS)
    df["is_att"] = df["cls"] != "benign"
    return df


def X(df):
    return fm.matrix(df.to_dict("records"))


def session_level(df, pos, r_hits=None, window=None, r_volume=None, rule="pair"):
    """Replay the controller's decision rule per session; one row per session.

    Positives are processed in the order the sensor emits them. A positive flow
    V->A is not counted against V when A produced at least as many positives
    towards V within the window, or A is blocked towards V (reply-direction suppression:
    the victim's SYN-ACK backscatter and its unanswered requests to a blocked
    attacker must not make the victim look like the attacker). For runs recorded
    with signature enforcement on, the attacker->victim block is taken to exist
    from the attack start.
    """
    R_HITS_, WINDOW_, R_VOL_ = (r_hits or R_HITS), (window or WINDOW), (r_volume or R_VOLUME)
    df = df.assign(pos=pos)
    rows = []
    for sid, s in df.groupby("session_id", sort=False):
        att = s["attacker_ip"].iloc[0] if isinstance(s["attacker_ip"].iloc[0], str) else None
        att_flows = s[s["is_att"]]
        a0 = float(att_flows["start_ts"].min()) if len(att_flows) else np.nan
        enforced_run = str(s["run_dir"].iloc[0]).startswith("experiment")
        victim = att_flows["dst_ip"].mode().iloc[0] if len(att_flows) else None
        blocked = {}                        # src -> (dst, from_ts)
        if enforced_run and att and victim and not np.isnan(a0):
            blocked[att] = (victim, a0)
        pair, hits, trig, suppressed = {}, {}, {}, 0
        for r in s[s["pos"]].sort_values("emit_ts").itertuples():
            src, dst, st, em = r.src_ip, r.dst_ip, r.start_ts, r.emit_ts
            if src in trig:
                continue
            fwd = [t for t in pair.get((src, dst), []) if st - t <= WINDOW_] + [st]
            pair[(src, dst)] = fwd
            rev = [t for t in pair.get((dst, src), []) if st - t <= WINDOW_]
            b = blocked.get(dst)
            if len(rev) >= len(fwd) or (b and b[0] == src and st >= b[1]):
                suppressed += 1
                continue
            key = (src, dst) if rule == "pair" else src
            q = [e for e in hits.get(key, []) if st - e[0] <= WINDOW_] + [(st, r.dst_port)]
            hits[key] = q
            if rule == "pair":    # destination-aware: distinct ports or volume
                fire = len({e[1] for e in q}) >= R_HITS_ or len(q) >= R_VOL_
            else:                 # per source, any destination (original rule)
                fire = len(q) >= R_HITS_
            if fire:
                trig[src] = em
                blocked[src] = (dst, st)
        false = sorted(h for h in trig if h != att)
        rows.append({"session_id": sid, "run_dir": s["run_dir"].iloc[0],
                     "scenario": s["scenario"].iloc[0], "variant": s["variant"].iloc[0],
                     "attack_flows": int(len(att_flows)),
                     "detected": (att in trig) if att and len(att_flows) else None,
                     "t_detect_s": (round(float(trig[att] - a0), 3)
                                    if att in trig and not np.isnan(a0) else None),
                     "false_isolations": " ".join(false), "n_false": len(false),
                     "suppressed_reverse": suppressed})
    return rows


def summarize(rows):
    out = {}
    df = pd.DataFrame(rows)
    for key, g in df.groupby(["scenario", "variant"]):
        att = g[g["detected"].notna()]
        det = att[att["detected"] == True]                 # noqa: E712
        out[" / ".join(key)] = {
            "sessions": int(len(g)),
            "with_attack_flows": int(len(att)),
            "detected": int(len(det)),
            "median_t_detect_s": (round(float(det["t_detect_s"].median()), 3)
                                  if len(det) else None),
            "max_t_detect_s": (round(float(det["t_detect_s"].max()), 3) if len(det) else None),
            "sessions_with_false_isolation": int((g["n_false"] > 0).sum()),
        }
    out["_total"] = {"sessions": int(len(df)),
                     "sessions_with_false_isolation": int((df["n_false"] > 0).sum()),
                     "false_isolated_hosts": int(df["n_false"].sum())}
    return out


def flow_metrics(df, pred):
    m = cd.binary_metrics(df["is_att"].values, np.asarray(pred, bool))
    for c in ("flood", "scan"):
        k = (df["cls"] == c).values
        m[f"recall_{c}"] = round(float(np.asarray(pred)[k].mean()), 4) if k.any() else None
    return m


def p_att(det, Xm):
    proba = det.rf.predict_proba(det.scaler.transform(Xm))
    return 1.0 - proba[:, list(det.rf.classes_).index("benign")]


def exp_a(tr):
    gkf = GroupKFold(n_splits=5)
    p = np.zeros(len(tr)); ae = np.zeros(len(tr), bool)
    Xm = X(tr)
    for a, b in gkf.split(Xm, tr["cls"], tr["session_id"]):
        det = cd.Detector().fit(Xm[a], tr["cls"].values[a])
        p[b] = p_att(det, Xm[b])
        ae[b] = det.ae_score_scaled(det.scaler.transform(Xm[b])) > det.threshold
    rf_pos = p >= CONF
    res = {"flow_rf": flow_metrics(tr, rf_pos), "flow_ae": flow_metrics(tr, ae),
           "flow_ae_and_rf": flow_metrics(tr, ae & rf_pos)}
    rows = session_level(tr, rf_pos)
    res["session_rf"] = summarize(rows)
    res["session_ae_and_rf"] = summarize(session_level(tr, ae & rf_pos))
    return res, rows


def exp_b(tr, ho):
    det = cd.Detector().fit(X(tr), tr["cls"].values)
    p = p_att(det, X(ho))
    rows = session_level(ho, p >= CONF)
    by_run = {}
    for run, g in pd.DataFrame(rows).groupby("run_dir"):
        by_run[run] = summarize(g.to_dict("records"))
    return {"flow_rf": flow_metrics(ho, p >= CONF), "session_rf": summarize(rows),
            "by_run": by_run}, rows


def exp_c(tr, ho, ks=(1, 2, 4, 8, 16, 32), reps=10):
    sessions = sorted(tr["session_id"].unique())
    Xho = X(ho)
    out = []
    for k in ks:
        for rep in range(reps):
            rng = random.Random(1000 * k + rep)
            pick = set(rng.sample(sessions, k))
            sub = tr[tr["session_id"].isin(pick)]
            if sub["cls"].nunique() < 2:
                out.append({"k": k, "rep": rep, "skipped": "one class only"})
                continue
            rf = fm.new_forest(n_jobs=-1).fit(X(sub), sub["cls"].values)
            proba = rf.predict_proba(Xho)
            p = 1.0 - proba[:, list(rf.classes_).index("benign")]
            rows = pd.DataFrame(session_level(ho, p >= CONF))
            att = rows[rows["detected"].notna()]
            out.append({"k": k, "rep": rep,
                        "classes": sorted(sub["cls"].unique()),
                        "flow_recall": round(float((p >= CONF)[ho["is_att"].values].mean()), 4),
                        "flow_fpr": round(float((p >= CONF)[~ho["is_att"].values].mean()), 4),
                        "attack_sessions_detected": f"{int((att['detected'] == True).sum())}/{len(att)}",  # noqa: E712
                        "sessions_with_false_isolation": int((rows["n_false"] > 0).sum()),
                        "n_sessions": int(len(rows))})
    return out


def exp_d(insdn_dir, tb):
    ins, _ = cd.load_insdn(insdn_dir)
    Xi = ins[cd.FEATURES].astype(float).copy()
    for f in cd.LOG_FEATURES:
        Xi[f] = np.log1p(Xi[f].clip(lower=0))
    rf = fm.new_forest(n_jobs=-1).fit(Xi.values, ins["label"].values)
    proba = rf.predict_proba(X(tb))
    p = 1.0 - proba[:, list(rf.classes_).index("benign")]
    rows = session_level(tb, p >= CONF)
    return {"flow_rf": flow_metrics(tb, p >= CONF), "session_rf": summarize(rows)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", required=True)
    ap.add_argument("--heldout", required=True)
    ap.add_argument("--insdn")
    ap.add_argument("--out", default=str(ROOT / "ml" / "results" / "live"))
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    tr, ho = load(a.train), load(a.heldout)
    R = {"rule": {"confidence": CONF, "r": R_HITS, "window_s": WINDOW},
         "train_counts": tr["cls"].value_counts().to_dict(),
         "heldout_counts": ho["cls"].value_counts().to_dict(),
         "train_sessions": int(tr["session_id"].nunique()),
         "heldout_sessions": int(ho["session_id"].nunique())}
    print("A: in-domain CV ...", flush=True)
    R["A_in_domain_cv"], rows_a = exp_a(tr)
    print("B: held-out runs ...", flush=True)
    R["B_heldout"], rows_b = exp_b(tr, ho)
    print("C: learning curve ...", flush=True)
    R["C_learning_curve"] = exp_c(tr, ho)
    if a.insdn:
        print("D: cross-dataset ...", flush=True)
        R["D_cross_dataset"] = exp_d(a.insdn, pd.concat([tr, ho], ignore_index=True))
    pd.DataFrame(rows_a).to_csv(out / "sessions_A_in_domain.csv", index=False)
    pd.DataFrame(rows_b).to_csv(out / "sessions_B_heldout.csv", index=False)
    (out / "live_ml_results.json").write_text(json.dumps(R, indent=2, default=str))
    print(json.dumps({k: v for k, v in R.items() if k != "C_learning_curve"}, indent=1,
                     default=str)[:6000])


if __name__ == "__main__":
    main()
