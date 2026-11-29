#!/usr/bin/env python3
"""
ML evaluation for the revision: train on InSDN, test on our testbed captures.

  python ml/evaluation/crossdataset.py --insdn <dir with InSDN CSVs> \
      --testbed <testbed_flows.csv> --schedule <capture schedule.csv> --out ml/results

Experiments (all written to <out>/ml_results.json and <out>/ml_results.md):
  E1  within-InSDN: stratified 70/30 split
  E2  cross-dataset: models trained on InSDN, tested on testbed flows
  E3  ablation: autoencoder (AE) only, random forest (RF) only, AE AND RF
  E4  session-level: apply the controller's persistence rule (r positives from
      one source within T s) to the flow predictions -> would the attacker be
      blocked, how fast after the first attack packet, would any benign host be blocked
  E5  in-domain reference (clearly separate): session-disjoint 5-fold
      cross-validation on the testbed flows only (GroupKFold by session_id)

Feature harmonisation (InSDN = Java CICFlowMeter, testbed = Python CICFlowMeter):
  - durations and inter-arrival times: Python version reports seconds, Java
    microseconds -> testbed values x 1e6
  - TCP flag features: Java reports presence (0/1), Python counts per packet
    -> both converted to presence
  - packet-length and byte features are excluded: Java counts payload bytes,
    Python whole frames, and aggregated statistics cannot be converted
  - only TCP/UDP flows (protocol 6/17) are used: the Python version emits no
    other protocols, so InSDN's ICMP/other flows have no testbed counterpart
Class mapping: Normal -> benign; DoS, DDoS -> flood; Probe -> scan; other
InSDN classes dropped. Testbed: syn_flood -> flood, port_scan -> scan.
"""
import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import GroupKFold, train_test_split
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler

SEED = 42
FEATURES = ["flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "flow_pkts_s",
            "fwd_pkts_s", "bwd_pkts_s", "flow_iat_mean", "flow_iat_std", "flow_iat_max",
            "flow_iat_min", "syn_flag", "ack_flag", "rst_flag", "fin_flag", "psh_flag",
            "protocol"]
LOG_FEATURES = ["flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "flow_pkts_s", "fwd_pkts_s",
                "bwd_pkts_s", "flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min"]
CLASSES = ["benign", "flood", "scan"]

INSDN_COLS = {
    "Flow Duration": "flow_duration", "Tot Fwd Pkts": "tot_fwd_pkts",
    "Tot Bwd Pkts": "tot_bwd_pkts", "Flow Pkts/s": "flow_pkts_s",
    "Fwd Pkts/s": "fwd_pkts_s", "Bwd Pkts/s": "bwd_pkts_s",
    "Flow IAT Mean": "flow_iat_mean", "Flow IAT Std": "flow_iat_std",
    "Flow IAT Max": "flow_iat_max", "Flow IAT Min": "flow_iat_min",
    "SYN Flag Cnt": "syn_flag", "ACK Flag Cnt": "ack_flag", "RST Flag Cnt": "rst_flag",
    "FIN Flag Cnt": "fin_flag", "PSH Flag Cnt": "psh_flag", "Protocol": "protocol",
}
INSDN_LABELS = {"Normal": "benign", "DoS": "flood", "DDoS": "flood", "Probe": "scan"}


# ------------------------------------------------------------------ data
def load_insdn(d):
    frames = [pd.read_csv(Path(d) / f, low_memory=False)
              for f in ("Normal_data.csv", "OVS.csv", "metasploitable-2.csv")]
    raw = pd.concat(frames, ignore_index=True)
    counts_raw = raw["Label"].str.strip().value_counts().to_dict()
    raw["label"] = raw["Label"].str.strip().map(INSDN_LABELS)
    df = raw.rename(columns=INSDN_COLS)
    df = df[df["label"].notna() & df["protocol"].isin([6, 17])].copy()
    for f in ("syn_flag", "ack_flag", "rst_flag", "fin_flag", "psh_flag"):
        df[f] = (df[f] > 0).astype(int)
    return clean(df), counts_raw


def load_testbed(path, schedule):
    df = pd.read_csv(path)
    df["label"] = df["label"].map({"benign": "benign", "syn_flood": "flood", "port_scan": "scan"})
    df = df[df["protocol"].isin([6, 17])].copy()
    for f in ("flow_duration", "flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min"):
        df[f] = df[f] * 1e6                       # seconds -> microseconds
    for src, dst in (("syn_flag_cnt", "syn_flag"), ("ack_flag_cnt", "ack_flag"),
                     ("rst_flag_cnt", "rst_flag"), ("fin_flag_cnt", "fin_flag"),
                     ("psh_flag_cnt", "psh_flag")):
        df[dst] = (df[src] > 0).astype(int)
    sched = pd.read_csv(schedule)
    df = df.merge(sched[["run_id", "variant", "attacker_ip", "attack_start", "attack_end"]]
                  .rename(columns={"run_id": "session_id", "variant": "session_variant"}),
                  on="session_id", how="left")
    return clean(df)


def clean(df):
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=FEATURES + ["label"])
    df = df[(df[LOG_FEATURES] >= 0).all(axis=1)]
    return df.reset_index(drop=True)


def matrix(df):
    X = df[FEATURES].astype(float).copy()
    X[LOG_FEATURES] = np.log1p(X[LOG_FEATURES])
    return X.values


# ------------------------------------------------------------------ models
class Detector:
    """Autoencoder on benign traffic + random forest on all classes."""

    def __init__(self, ae_quantile=0.99):
        self.scaler = StandardScaler()
        self.rf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=SEED,
                                         class_weight="balanced_subsample", min_samples_leaf=2)
        self.ae = MLPRegressor(hidden_layer_sizes=(12, 6, 12), activation="relu", max_iter=200,
                               early_stopping=True, random_state=SEED)
        self.q = ae_quantile
        self.threshold = None

    def fit(self, X, y):
        Xs = self.scaler.fit_transform(X)
        self.rf.fit(Xs, y)
        ben = Xs[y == "benign"]
        tr, va = train_test_split(ben, test_size=0.2, random_state=SEED)
        self.ae.fit(tr, tr)
        self.threshold = float(np.quantile(self.ae_score_scaled(va), self.q))
        return self

    def ae_score_scaled(self, Xs):
        return np.mean((self.ae.predict(Xs) - Xs) ** 2, axis=1)

    def calibrate_threshold(self, X_benign):
        self.threshold = float(np.quantile(self.ae_score_scaled(self.scaler.transform(X_benign)), self.q))

    def predict(self, X):
        Xs = self.scaler.transform(X)
        rf = self.rf.predict(Xs)
        ae_anom = self.ae_score_scaled(Xs) > self.threshold
        rf_att = rf != "benign"
        return {"rf_class": rf, "ae": ae_anom, "rf": rf_att, "and": ae_anom & rf_att}


# ------------------------------------------------------------------ metrics
def binary_metrics(y_attack, pred):
    tp = int(np.sum(pred & y_attack)); fp = int(np.sum(pred & ~y_attack))
    fn = int(np.sum(~pred & y_attack)); tn = int(np.sum(~pred & ~y_attack))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
            "benign_fpr": round(fpr, 4), "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def per_class_recall(df, pred):
    out = {}
    for c in ("flood", "scan"):
        m = (df["label"] == c).values
        out[c] = round(float(pred[m].mean()), 4) if m.any() else None
    return out


def evaluate(det, df):
    X = matrix(df)
    y_att = (df["label"] != "benign").values
    p = det.predict(X)
    res = {name: dict(binary_metrics(y_att, p[name]), recall_by_class=per_class_recall(df, p[name]))
           for name in ("ae", "rf", "and")}
    res["rf_multiclass"] = classification_report(df["label"], p["rf_class"], labels=CLASSES,
                                                 output_dict=True, zero_division=0)
    res["rf_confusion"] = {"labels": CLASSES,
                           "matrix": confusion_matrix(df["label"], p["rf_class"], labels=CLASSES).tolist()}
    return res, p


# ------------------------------------------------------------------ session level (E4)
def session_level(df, positive, r=3, window=10.0):
    """Apply the controller's persistence rule to flow-level positives."""
    df = df.assign(pos=positive)
    rows = []
    for sid, s in df.groupby("session_id"):
        att = s["attacker_ip"].iloc[0] if isinstance(s["attacker_ip"].iloc[0], str) else None
        # reference time = first attack flow (the attack tool may wait before its first
        # packet, e.g. nmap's ~13 s reverse-DNS timeout in Mininet)
        att_flows = s[(s["src_ip"] == att) & (s["label"] != "benign")] if att else s.iloc[0:0]
        a0 = float(att_flows["start_ts"].min()) if len(att_flows) else np.nan
        blocked_at, false_hosts = {}, set()
        for src, g in s[s["pos"]].sort_values("start_ts").groupby("src_ip"):
            ts = g["start_ts"].values
            for i in range(r - 1, len(ts)):
                if ts[i] - ts[i - r + 1] <= window:
                    blocked_at[src] = ts[i]
                    break
        for src in blocked_at:
            if src != att:
                false_hosts.add(src)
        det = att in blocked_at if att else None
        rows.append({"session_id": sid, "variant": s["session_variant"].iloc[0],
                     "scenario": s["scenario"].iloc[0], "attacker_detected": det,
                     "t_detect_s": round(float(blocked_at[att] - a0), 3) if det and not np.isnan(a0) else None,
                     "false_isolations": sorted(false_hosts)})
    return rows


def summarize_sessions(rows):
    by = {}
    for r in rows:
        k = r["variant"] if r["scenario"] != "benign" else "benign"
        by.setdefault(k, []).append(r)
    out = {}
    for k, rs in sorted(by.items()):
        det = [r for r in rs if r["attacker_detected"]]
        ts = [r["t_detect_s"] for r in det if r["t_detect_s"] is not None]
        out[k] = {"sessions": len(rs),
                  "detected": len(det) if k != "benign" else None,
                  "median_t_detect_s": round(float(np.median(ts)), 3) if ts else None,
                  "sessions_with_false_isolation": sum(1 for r in rs if r["false_isolations"])}
    return out


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--insdn", required=True)
    ap.add_argument("--testbed", required=True)
    ap.add_argument("--schedule", required=True)
    ap.add_argument("--out", default="ml/results")
    args = ap.parse_args()
    out = Path(args.out); out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    R = {"features": FEATURES, "notes": __doc__.split("Feature harmonisation")[1].strip()}

    ins, counts_raw = load_insdn(args.insdn)
    tb = load_testbed(args.testbed, args.schedule)
    R["data"] = {"insdn_raw_label_counts": counts_raw,
                 "insdn_used_counts": ins["label"].value_counts().to_dict(),
                 "testbed_counts": tb["label"].value_counts().to_dict(),
                 "testbed_sessions": int(tb["session_id"].nunique())}
    print("data:", json.dumps(R["data"]))

    # E1 within InSDN
    tr, te = train_test_split(ins, test_size=0.3, random_state=SEED, stratify=ins["label"])
    det = Detector().fit(matrix(tr), tr["label"].values)
    R["E1_within_insdn"], _ = evaluate(det, te)
    R["ae_threshold_insdn"] = det.threshold
    print("E1 done", {k: R["E1_within_insdn"][k]["f1"] for k in ("ae", "rf", "and")})

    # E2/E3 cross-dataset (model trained on all usable InSDN)
    det_full = Detector().fit(matrix(ins), ins["label"].values)
    R["E2_cross_dataset"], p2 = evaluate(det_full, tb)
    print("E2 done", {k: R["E2_cross_dataset"][k]["f1"] for k in ("ae", "rf", "and")})
    R["E4_session_level_cross"] = {k: summarize_sessions(session_level(tb, p2[k]))
                                   for k in ("ae", "rf", "and")}

    # E2b: AE threshold recalibrated on 3 benign testbed sessions, tested on the rest
    ben_sessions = sorted(tb.loc[tb["scenario"] == "benign", "session_id"].unique())
    cal = ben_sessions[:3]
    det_full.calibrate_threshold(matrix(tb[tb["session_id"].isin(cal)]))
    rest = tb[~tb["session_id"].isin(cal)].reset_index(drop=True)
    R["E2b_cross_dataset_ae_recalibrated"], p2b = evaluate(det_full, rest)
    R["E2b_cross_dataset_ae_recalibrated"]["calibration_sessions"] = cal
    R["E4b_session_level_recalibrated"] = {k: summarize_sessions(session_level(rest, p2b[k]))
                                           for k in ("ae", "rf", "and")}
    print("E2b done", {k: R["E2b_cross_dataset_ae_recalibrated"][k]["f1"] for k in ("ae", "rf", "and")})

    # E5 in-domain reference: session-disjoint CV on testbed
    gkf = GroupKFold(n_splits=5)
    preds = {k: np.zeros(len(tb), dtype=bool) for k in ("ae", "rf", "and")}
    rf_cls = np.empty(len(tb), dtype=object)
    for trn, tst in gkf.split(tb, tb["label"], tb["session_id"]):
        d = Detector().fit(matrix(tb.iloc[trn]), tb["label"].values[trn])
        p = d.predict(matrix(tb.iloc[tst]))
        for k in preds:
            preds[k][tst] = p[k]
        rf_cls[tst] = p["rf_class"]
    y_att = (tb["label"] != "benign").values
    R["E5_in_domain_cv"] = {k: dict(binary_metrics(y_att, preds[k]),
                                    recall_by_class=per_class_recall(tb, preds[k])) for k in preds}
    R["E5_in_domain_cv"]["rf_multiclass"] = classification_report(tb["label"], rf_cls, labels=CLASSES,
                                                                   output_dict=True, zero_division=0)
    R["E5_session_level"] = {k: summarize_sessions(session_level(tb, preds[k])) for k in preds}
    print("E5 done", {k: R["E5_in_domain_cv"][k]["f1"] for k in ("ae", "rf", "and")})

    R["runtime_s"] = round(time.time() - t0, 1)
    (out / "ml_results.json").write_text(json.dumps(R, indent=2, default=str))
    (out / "ml_results.md").write_text(render(R))
    print(render(R))


def render(R):
    L = ["# ML results (InSDN -> testbed)\n", "## Data\n"]
    d = R["data"]
    L.append(f"- InSDN used (TCP/UDP, mapped classes): {d['insdn_used_counts']}")
    L.append(f"- Testbed flows (TCP/UDP): {d['testbed_counts']} from {d['testbed_sessions']} sessions")
    L.append(f"- Features ({len(R['features'])}): {', '.join(R['features'])}\n")

    def table(title, res):
        L.append(f"## {title}\n")
        L.append("| Model | Precision | Recall | F1 | Benign FPR | Recall flood | Recall scan |")
        L.append("| --- | --- | --- | --- | --- | --- | --- |")
        for k, name in (("ae", "Autoencoder only"), ("rf", "Random forest only"), ("and", "AE AND RF")):
            m = res[k]
            L.append(f"| {name} | {m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
                     f"{m['benign_fpr']:.3f} | {m['recall_by_class']['flood']} | {m['recall_by_class']['scan']} |")
        L.append("")

    def sess(title, s):
        L.append(f"## {title}\n")
        L.append("Persistence rule r = 3 positives from one source within 10 s, applied to flow predictions.\n")
        L.append("| Variant | Model | Sessions | Attacker blocked | Median time from first attack packet to block (s) | Sessions with a benign host blocked |")
        L.append("| --- | --- | --- | --- | --- | --- |")
        for k, name in (("rf", "RF"), ("and", "AE AND RF")):
            for v, m in s[k].items():
                L.append(f"| {v} | {name} | {m['sessions']} | {m['detected'] if m['detected'] is not None else '-'} | "
                         f"{m['median_t_detect_s'] if m['median_t_detect_s'] is not None else '-'} | "
                         f"{m['sessions_with_false_isolation']} |")
        L.append("")

    table("E1 Within InSDN (70/30 stratified split)", R["E1_within_insdn"])
    table("E2 Cross-dataset: trained on InSDN, tested on testbed", R["E2_cross_dataset"])
    table("E2b Cross-dataset, AE threshold recalibrated on 3 benign testbed sessions", R["E2b_cross_dataset_ae_recalibrated"])
    sess("E4 Session level, cross-dataset (E2 models)", R["E4_session_level_cross"])
    sess("E4b Session level, cross-dataset with recalibrated AE (E2b)", R["E4b_session_level_recalibrated"])
    table("E5 In-domain reference: session-disjoint 5-fold CV on testbed only", R["E5_in_domain_cv"])
    sess("E5 Session level, in-domain reference", R["E5_session_level"])
    return "\n".join(L)


if __name__ == "__main__":
    main()
