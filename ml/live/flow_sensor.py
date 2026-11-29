#!/usr/bin/env python3
"""
Live flow sensor: CICFlowMeter flow features from the mirror port, in real time.

Runs next to Suricata on the same mirrored interface (inside the Suricata
host's network namespace) and writes one JSON line per finished flow. The
controller reads that file, classifies each flow with the random forest and
applies the persistence rule (ml/live/flow_model.py, controller FlowML thread).

A flow is emitted once it has been idle for --idle seconds (default 1 s), or
after 90 s of activity. CICFlowMeter on its own only writes a flow after 240 s
of inactivity or a FIN, which is far too late for mitigation; the features of a
flow are the same either way, because an idle flow receives no more packets.

The same code builds the training set from recorded pcaps (replay mode, see
ml/live/build_training_set.py), so training and live features come from one
implementation.

Needs the CICFlowMeter environment (Python >= 3.12, requirements-cicflow.lock):
  sudo nsenter -t <suricata pid> -n ~/venvs/cicflow/bin/python \
       ml/live/flow_sensor.py --iface suricata-eth0 --out $SDN_RUNTIME_DIR/flows.jsonl
(scripts/start_flow_sensor.sh does this.)
"""
import argparse
import json
import os
import signal
import sys
import threading
import time

from cicflowmeter.flow_session import FlowSession

# raw CICFlowMeter fields the model needs (ml/live/flow_model.py converts units)
FIELDS = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol",
          "flow_duration", "tot_fwd_pkts", "tot_bwd_pkts", "flow_pkts_s",
          "fwd_pkts_s", "bwd_pkts_s", "flow_iat_mean", "flow_iat_std",
          "flow_iat_max", "flow_iat_min", "syn_flag_cnt", "ack_flag_cnt",
          "rst_flag_cnt", "fin_flag_cnt", "psh_flag_cnt"]
MAX_ACTIVE = 90.0


class IdleFlowSession(FlowSession):
    """FlowSession that hands each flow to `emit` once it has been idle `idle` s."""

    def __init__(self, emit, idle=1.0, tick=0.25, virtual_clock=False):
        self.emit = emit
        self.idle = float(idle)
        self.tick = float(tick)
        self.virtual_clock = virtual_clock
        # the base class insists on a writer; ours is never used (flows go to `emit`)
        super().__init__(output_mode="csv", output=os.devnull, fields=None, verbose=False)

    def garbage_collect(self, latest_time) -> None:   # called by process() and our ticker
        with self._lock:
            items = list(self.flows.items())
        for key, flow in items:
            if latest_time is not None and (latest_time - flow.latest_timestamp < self.idle
                                            and flow.duration < MAX_ACTIVE):
                continue
            with self._lock:
                if self.flows.get(key) is not flow:
                    continue
                del self.flows[key]
            self._emit_flow(flow, latest_time)

    def flush_flows(self):
        self.garbage_collect(None)

    def _emit_flow(self, flow, now):
        if now is not None and self.virtual_clock:
            # replay: the clock only advances with packets, so cap the emit time at
            # the moment a live ticker would have emitted the flow
            now = min(now, float(flow.latest_timestamp) + self.idle + self.tick)
        try:
            data = flow.get_data(None)
        except Exception:
            return
        rec = {k: data.get(k) for k in FIELDS}
        rec["start_ts"] = float(flow.start_timestamp)
        rec["last_ts"] = float(flow.latest_timestamp)
        rec["emit_ts"] = float(now) if now is not None else float(flow.latest_timestamp)
        self.emit(rec)


def _ip_l4(pkt):
    return "IP" in pkt and ("TCP" in pkt or "UDP" in pkt)


def replay(pcap_path, idle=1.0, tick=0.25):
    """Run a recorded pcap through the sensor on a virtual clock; returns flow records."""
    from scapy.all import PcapReader
    out = []
    sess = IdleFlowSession(out.append, idle=idle, tick=tick, virtual_clock=True)
    last_gc = None
    for pkt in PcapReader(str(pcap_path)):
        if not _ip_l4(pkt):
            continue
        t = float(pkt.time)
        if last_gc is None:
            last_gc = t
        elif t - last_gc >= tick:
            sess.garbage_collect(t)
            last_gc = t
        sess.process(pkt)
    sess.flush_flows()
    return out


def live(iface, out_path, idle=1.0, tick=0.25):
    from scapy.all import AsyncSniffer
    lock = threading.Lock()
    f = open(out_path, "w", buffering=1)          # truncate: one file per sensor start
    try:
        os.chmod(out_path, 0o666)
    except OSError:
        pass
    stats = {"flows": 0, "pkts": 0}

    def emit(rec):
        with lock:
            f.write(json.dumps(rec) + "\n")
            stats["flows"] += 1

    sess = IdleFlowSession(emit, idle=idle, tick=tick)

    def on_pkt(pkt):
        if _ip_l4(pkt):
            stats["pkts"] += 1
            sess.process(pkt)

    sniffer = AsyncSniffer(iface=iface, prn=on_pkt, store=False,
                           filter="tcp or udp")
    sniffer.start()
    print(f"[flow-sensor] sniffing {iface} -> {out_path} (idle {idle}s)", flush=True)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *a: stop.set())
    signal.signal(signal.SIGINT, lambda *a: stop.set())
    last_report = time.time()
    while not stop.is_set():
        time.sleep(tick)
        sess.garbage_collect(time.time())
        if time.time() - last_report >= 30:
            print(f"[flow-sensor] {stats['pkts']} packets, {stats['flows']} flows, "
                  f"{len(sess.flows)} active", flush=True)
            last_report = time.time()
    sniffer.stop()
    sess.flush_flows()
    f.close()
    print("[flow-sensor] stopped", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--iface", help="live: interface to sniff (suricata-eth0)")
    src.add_argument("--pcap", help="replay a pcap instead (prints JSON lines)")
    ap.add_argument("--out", help="live: output JSON-lines file")
    ap.add_argument("--idle", type=float, default=1.0, help="emit a flow after this idle time (s)")
    a = ap.parse_args()
    if a.iface:
        if not a.out:
            sys.exit("--out is required with --iface")
        live(a.iface, a.out, a.idle)
    else:
        for rec in replay(a.pcap, a.idle):
            print(json.dumps(rec))


if __name__ == "__main__":
    main()
