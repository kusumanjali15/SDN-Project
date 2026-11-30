#!/usr/bin/env python3
"""
Window-level autoencoder for the live ML path.

A per-flow autoencoder cannot separate two- or three-packet attack flows from
short benign flows: both reconstruct equally well. Attacks are anomalous in
aggregate - many short, unanswered or reset flows from one source to one
destination, often to many ports. This module therefore scores the traffic of a
(source, destination) pair over the evidence window W instead of single flows.

For every emitted flow f from s to d, the window features summarise all flows
s -> d emitted up to f's emission whose start lies within W of f's start:

  log #flows, log #distinct dst ports, ports per flow, rate (flows/s),
  fraction of flows with no reply packets, with RST, with FIN, with PSH,
  with SYN but no ACK, mean log fwd / bwd packets, mean log duration (us)

The autoencoder (12-6-3-6-12, tanh; z-scores with scale floor 0.1) is trained on benign windows only and
flags a window whose reconstruction error exceeds the 99th percentile of
benign training error. A flow is then a positive under the gate when the
forest and the window autoencoder agree (AE AND RF), and the controller's
destination-aware persistence rule (2) decides as before.

  python ml/live/window_ae.py --train capture.csv --test name=flows.csv ... --out DIR
"""
import argparse
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.live import flow_model as fm                       # noqa: E402

WINDOW = 10.0
QUANTILE = 99.0
SCALE_FLOOR = 0.1
WFEATURES = ["log_flows", "log_ports", "ports_per_flow", "log_rate", "no_reply",
             "rst", "fin", "psh", "syn_only", "fwd_pkts", "bwd_pkts", "duration"]


def _f(rec, k):
    try:
        x = float(rec.get(k) or 0.0)
    except (TypeError, ValueError):
        return 0.0
    return x if math.isfinite(x) else 0.0


class PairWindow:
    """Incremental pair-window features; the controller and the evaluation share it.

    update(rec) adds an emitted flow to its (source, destination) window and
    returns that window's feature vector (WFEATURES order).
    """

    def __init__(self, window=WINDOW):
        self.window = window
        self.hist = defaultdict(list)

    def update(self, rec, key=None):
        key = key or (rec.get("src_ip"), rec.get("dst_ip"))
        st = _f(rec, "start_ts")
        fwd, bwd = _f(rec, "tot_fwd_pkts"), _f(rec, "tot_bwd_pkts")
        e = (st, int(_f(rec, "dst_port")), bwd <= 0, _f(rec, "rst_flag_cnt") > 0,
             _f(rec, "fin_flag_cnt") > 0, _f(rec, "psh_flag_cnt") > 0,
             _f(rec, "syn_flag_cnt") > 0 and _f(rec, "ack_flag_cnt") <= 0,
             math.log1p(max(fwd, 0.0)), math.log1p(max(bwd, 0.0)),
             math.log1p(max(_f(rec, "flow_duration"), 0.0) * 1e6))
        q = [x for x in self.hist[key] if st - x[0] <= self.window] + [e]
        self.hist[key] = q
        n = len(q)
        ports = len({x[1] for x in q})
        span = max(max(x[0] for x in q) - min(x[0] for x in q), 1.0)
        m = np.array([x[2:] for x in q], dtype=float).mean(axis=0)
        return [math.log1p(n), math.log1p(ports), ports / n, math.log1p(n / span), *m]

    def prune(self, now):
        for k in [k for k, q in self.hist.items() if not q or now - q[-1][0] > self.window]:
            del self.hist[k]

    def clear(self):
        self.hist.clear()


def window_features(df, window=WINDOW):
    """One row of pair-window features per flow (same order as df)."""
    out = np.zeros((len(df), len(WFEATURES)))
    pw = PairWindow(window)
    recs = df.to_dict("records")
    for i in np.argsort(df["emit_ts"].values, kind="stable"):
        r = recs[i]
        out[i] = pw.update(r, key=(r["session_id"], r["src_ip"], r["dst_ip"]))
    return out


def load_or_train(csv_path, cache_path):
    """Train the window autoencoder on the benign rows of the training CSV (cached)."""
    import pickle
    import sklearn
    csv_path, cache = Path(csv_path), Path(str(cache_path) + f".sk{sklearn.__version__}")
    if cache.exists() and cache.stat().st_mtime >= csv_path.stat().st_mtime:
        with open(cache, "rb") as f:
            return pickle.load(f), cache, False
    df = pd.read_csv(csv_path)
    df = df[df["label"].isin(fm.CLASS_OF)].reset_index(drop=True)
    if "session_id" not in df:
        df["session_id"] = "s"
    W = window_features(df)
    ae = WindowAE().fit(W[(df["label"] == "benign").values])
    try:
        with open(cache, "wb") as f:
            pickle.dump(ae, f)
    except OSError:
        pass
    return ae, cache, True


class WindowAE:
    def __init__(self, seed=fm.SEED, quantile=QUANTILE, floor=SCALE_FLOOR):
        self.seed, self.quantile, self.floor = seed, quantile, floor

    def fit(self, W):
        self.scaler = StandardScaler().fit(W)
        # a feature that barely varies in benign windows (e.g. distinct ports) would
        # otherwise turn any change into an extreme z-score: floor its scale
        self.scaler.scale_ = np.maximum(self.scaler.scale_, getattr(self, "floor", 0.0))
        Z = self.scaler.transform(W)
        self.net = MLPRegressor(hidden_layer_sizes=(6, 3, 6), activation="tanh",
                                max_iter=600, early_stopping=True,
                                random_state=self.seed).fit(Z, Z)
        self.threshold = float(np.percentile(self.score(W), self.quantile))
        return self

    def score(self, W):
        Z = self.scaler.transform(W)
        return ((self.net.predict(Z) - Z) ** 2).mean(axis=1)

    def flag(self, W):
        return self.score(W) > self.threshold


def fit_both(tr, Wtr):
    from ml.live import evaluate as ev
    rf = fm.new_forest(n_jobs=-1).fit(ev.X(tr), tr["cls"].values)
    ae = WindowAE().fit(Wtr[~tr["is_att"].values])
    return rf, ae


def rf_pos(rf, df):
    from ml.live import evaluate as ev
    proba = rf.predict_proba(ev.X(df))
    return 1.0 - proba[:, list(rf.classes_).index("benign")] >= ev.CONF


def report(df, rf_p, ae_p):
    from ml.live import evaluate as ev
    res = {}
    for name, pos in (("rf", rf_p), ("ae", ae_p), ("ae_and_rf", rf_p & ae_p)):
        rows = ev.session_level(df, pos)
        res[name] = {"flow": ev.flow_metrics(df, pos), "session": ev.summarize(rows)}
    return res


def main():
    from sklearn.model_selection import GroupKFold
    from ml.live import evaluate as ev
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", required=True)
    ap.add_argument("--test", action="append", default=[], help="name=path")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)

    tr = ev.load(a.train)
    Wtr = window_features(tr)
    results = {}

    # A: in-domain, GroupKFold by session
    rp, ap_ = np.zeros(len(tr), bool), np.zeros(len(tr), bool)
    for i, j in GroupKFold(n_splits=5).split(Wtr, tr["cls"], tr["session_id"]):
        rf, ae = fit_both(tr.iloc[i], Wtr[i])
        rp[j] = rf_pos(rf, tr.iloc[j]); ap_[j] = ae.flag(Wtr[j])
    results["in_domain_cv"] = report(tr, rp, ap_)

    rf, ae = fit_both(tr, Wtr)
    results["threshold"] = ae.threshold
    for spec in a.test:
        name, path = spec.split("=", 1)
        te = ev.load(path)
        results[name] = report(te, rf_pos(rf, te), ae.flag(window_features(te)))
        print(name, "done", flush=True)

    (out / "window_ae.json").write_text(json.dumps(results, indent=1, default=float))
    # compact table
    lines = []
    for name, r in results.items():
        if not isinstance(r, dict):
            continue
        for m in ("rf", "ae", "ae_and_rf"):
            s = r[m]["session"]
            det = sum(v["detected"] for k, v in s.items() if k != "_total")
            tot = sum(v["with_attack_flows"] for k, v in s.items() if k != "_total")
            f = r[m]["flow"]
            lines.append(f"{name:14s} {m:10s} attacks {det}/{tot}  false-iso sessions "
                         f"{s['_total']['sessions_with_false_isolation']}/{s['_total']['sessions']}"
                         f"  flow recall {f.get('recall')}  fpr {f.get('benign_fpr')}")
    (out / "summary.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
