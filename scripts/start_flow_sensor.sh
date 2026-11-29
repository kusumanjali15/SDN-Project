#!/bin/bash
# Start the live flow sensor (ML input) on Suricata's mirrored interface.
# Run in its own terminal after the topology and Suricata are up:
#   ./scripts/start_flow_sensor.sh
# Needs the CICFlowMeter environment (once):
#   python3 -m venv ~/venvs/cicflow && ~/venvs/cicflow/bin/pip install -r requirements-cicflow.lock
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
PY="${SDN_CICFLOW_PY:-$HOME/venvs/cicflow/bin/python}"

if [ ! -x "$PY" ]; then
    echo "❌ CICFlowMeter environment not found at $PY"
    echo "   python3 -m venv ~/venvs/cicflow && ~/venvs/cicflow/bin/pip install -r requirements-cicflow.lock"
    exit 1
fi
SURICATA_PID=$(ps aux | grep -E "mininet:suricata" | grep -v grep | awk '{print $2}' | head -1)
if [ -z "$SURICATA_PID" ]; then
    echo "❌ Suricata host not found - start the topology first"
    exit 1
fi
OUT="$SDN_RUNTIME_DIR/flows.jsonl"
echo "✓ Suricata host PID $SURICATA_PID, writing flows to $OUT (Ctrl+C to stop)"
sudo nsenter -t "$SURICATA_PID" -n "$PY" "$PROJECT_DIR/ml/live/flow_sensor.py" \
    --iface suricata-eth0 --out "$OUT"
