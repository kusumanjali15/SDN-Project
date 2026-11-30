"""
Flow classifier used by the controller (and by the offline evaluation).

One random forest over 16 CICFlowMeter flow features, trained on labelled
testbed flows built with the live sensor's own code (build_training_set.py).
A flow is an ML positive when P(attack) = 1 - P(benign) >= ML_CONFIDENCE
(0.60); the controller blocks a source after PERSISTENCE_R positives whose
flows start within PERSISTENCE_WINDOW seconds.

Feature conversion (identical for training and live use):
  times (duration, inter-arrival) seconds -> microseconds, as in InSDN
  TCP flag counts -> presence (0/1), as in InSDN's flag columns
  negative times from mirror reordering -> 0
  log1p on counts, rates and times
"""
import csv
import math
import os
import pickle
from pathlib import Path

import numpy as np

FEATURES = ["flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "flow_pkts_s",
            "fwd_pkts_s", "bwd_pkts_s", "flow_iat_mean", "flow_iat_std", "flow_iat_max",
            "flow_iat_min", "syn_flag", "ack_flag", "rst_flag", "fin_flag", "psh_flag",
            "protocol"]
TIME_FIELDS = ("flow_duration", "flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min")
LOG_FIELDS = ("flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "flow_pkts_s", "fwd_pkts_s",
              "bwd_pkts_s", "flow_iat_mean", "flow_iat_std", "flow_iat_max", "flow_iat_min")
FLAGS = {"syn_flag": "syn_flag_cnt", "ack_flag": "ack_flag_cnt", "rst_flag": "rst_flag_cnt",
         "fin_flag": "fin_flag_cnt", "psh_flag": "psh_flag_cnt"}
CLASS_OF = {"benign": "benign", "syn_flood": "flood", "syn_lowrate": "flood",
            "port_scan": "scan", "slow_scan": "scan", "syn_flood_alt": "flood",
            "port_scan_alt": "scan", "slow_scan_alt": "scan"}
SEED = 42


def _num(v):
    try:
        x = float(v)
    except (TypeError, ValueError):
        return 0.0
    return x if math.isfinite(x) else 0.0


def vector(rec):
    """Raw sensor record (dict of CICFlowMeter fields) -> model feature vector."""
    out = []
    for f in FEATURES:
        if f in FLAGS:
            x = 1.0 if _num(rec.get(FLAGS[f])) > 0 else 0.0
        else:
            x = _num(rec.get(f))
            if f in TIME_FIELDS:
                x *= 1e6
            if f in LOG_FIELDS:
                x = math.log1p(max(x, 0.0))
        out.append(x)
    return out


def matrix(records):
    return np.array([vector(r) for r in records], dtype=float)


def new_forest(n_jobs=1):
    from sklearn.ensemble import RandomForestClassifier
    return RandomForestClassifier(n_estimators=200, class_weight="balanced_subsample",
                                  min_samples_leaf=2, random_state=SEED, n_jobs=n_jobs)


def load_rows(csv_path):
    with open(csv_path, newline="") as f:
        return [r for r in csv.DictReader(f) if r.get("label") in CLASS_OF]


def train(rows, n_jobs=1):
    rf = new_forest(n_jobs)
    rf.fit(matrix(rows), [CLASS_OF[r["label"]] for r in rows])
    return rf


def p_attack(rf, X):
    """P(attack) for each row = 1 - P(benign)."""
    proba = rf.predict_proba(X)
    classes = list(rf.classes_)
    if "benign" not in classes:
        return np.ones(len(X))
    return 1.0 - proba[:, classes.index("benign")]


def load_or_train(csv_path, cache_path=None, n_jobs=1):
    """Train from the labelled CSV, caching the model next to it (per sklearn version)."""
    import sklearn
    csv_path = Path(csv_path)
    cache = Path(cache_path) if cache_path else csv_path.with_suffix(
        f".rf-sklearn{sklearn.__version__}.pkl")
    if cache.exists() and cache.stat().st_mtime >= csv_path.stat().st_mtime:
        with open(cache, "rb") as f:
            return pickle.load(f), cache, False
    rf = train(load_rows(csv_path), n_jobs=n_jobs)
    try:
        with open(cache, "wb") as f:
            pickle.dump(rf, f)
        os.chmod(cache, 0o666)
    except OSError:
        pass
    return rf, cache, True
