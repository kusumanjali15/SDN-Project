# Live ML path (paper Section IV)

```
mirror port (suricata-eth0) ──► flow sensor ──► $SDN_RUNTIME_DIR/flows.jsonl ──► controller FlowML thread
   (all core traffic)        ml/live/flow_sensor.py      one line per finished flow     RF P(attack) >= 0.60
                             CICFlowMeter features,                                     3 positives / 10 s / source
                             flow emitted after 1 s idle                                -> scoped block (source=ml)
```

* **Sensor** (`ml/live/flow_sensor.py`, CICFlowMeter venv, Python >= 3.12): runs inside
  the Suricata host's namespace next to Suricata. Start: `./scripts/start_flow_sensor.sh`.
* **Model** (`ml/live/flow_model.py`): random forest (200 trees, balanced subsample,
  min leaf 2) on 16 flow features. The controller trains it at start from
  `SDN_FLOW_TRAIN_DATA` (default `ml/data/datasets/live_train_flows.csv`) and caches it
  in `$SDN_RUNTIME_DIR/flow_rf.pkl`.
* **Training data** (`ml/live/build_training_set.py`): recorded pcaps replayed through
  the sensor code, labels from `schedule.csv` (attacker + attack window), never from an IDS.
* **Decisions**: `ml_positive` / `ml_trigger` / `decision` (source `ml`) in `events.jsonl`.
  Acted on only when the run's policy is `ml` or `hybrid`.
* **Offline evaluation**: `ml/live/evaluate.py` (results in `ml/results/live/`).

Install the sensor environment once (Kali's python3 is 3.13):

    python3 -m venv ~/venvs/cicflow && ~/venvs/cicflow/bin/pip install -r requirements-cicflow.lock
