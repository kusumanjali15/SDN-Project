#!/usr/bin/env python3
"""
Build a labelled flow dataset from recorded runs with the live sensor's code.

  ~/venvs/cicflow/bin/python ml/live/build_training_set.py <out.csv> <run_dir> [<run_dir> ...]

Every session's *_mirror.pcap (all traffic crossing the core switch) is replayed
through ml/live/flow_sensor.py, so the flows and features are exactly what the
live sensor produces. Labels come from schedule.csv, never from an IDS:

  label = <scenario>  the flow's initiator is the session's attacker and the flow
                      starts inside [attack_start - 1 s, attack_end + 1 s]
  label = benign      any other flow (attacker flows outside the window are dropped)
"""
import csv
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from flow_sensor import FIELDS, replay  # noqa: E402

COLUMNS = (["run_dir", "session_id", "scenario", "variant", "attacker_ip", "label", "is_attack"]
           + FIELDS + ["start_ts", "last_ts", "emit_ts"])


def session_rows(args):
    run_dir, s = args
    pcap = Path(run_dir) / s["mirror_pcap"]
    if not pcap.exists():
        return s["run_id"], []
    a = s.get("attacker_ip") or ""
    a0 = float(s["attack_start"]) - 1 if s.get("attack_start") else None
    a1 = float(s["attack_end"]) + 1 if s.get("attack_end") else None
    rows = []
    for r in replay(pcap):
        t = r["start_ts"]
        attack = bool(a) and r["src_ip"] == a and a0 is not None and a0 <= t <= (a1 or t)
        if a and r["src_ip"] == a and not attack:
            continue
        r.update(run_dir=Path(run_dir).name, session_id=s["run_id"], scenario=s["scenario"],
                 variant=s["variant"], attacker_ip=a,
                 label=s["scenario"] if attack else "benign", is_attack=int(attack))
        rows.append(r)
    return s["run_id"], rows


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    out, run_dirs = Path(sys.argv[1]), sys.argv[2:]
    jobs = []
    for d in run_dirs:
        for s in csv.DictReader(open(Path(d) / "schedule.csv")):
            jobs.append((d, s))
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(out, "w", newline="") as f, ProcessPoolExecutor() as ex:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        for i, (sid, rows) in enumerate(ex.map(session_rows, jobs), 1):
            w.writerows(rows)
            n += len(rows)
            labels = {}
            for r in rows:
                labels[r["label"]] = labels.get(r["label"], 0) + 1
            print(f"[{i}/{len(jobs)}] {sid}: {labels}", flush=True)
    print(f"Wrote {n} flows to {out}")


if __name__ == "__main__":
    main()
