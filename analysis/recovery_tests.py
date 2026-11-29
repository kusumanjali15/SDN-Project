#!/usr/bin/env python3
"""
Recovery and failure tests for the enforcement loop, against emulated switches.

  python analysis/recovery_tests.py --out ml/results/live/recovery

Starts the real controller (ryu-manager) with short lifetimes and N emulated
OpenFlow 1.3 switches that record every FlowMod they receive and can drop
barrier replies or disconnect. Five tests:

  T1 expiry and escalation  block the same source 4 times; lifetimes and expiry
  T2 manual release         UNBLOCK removes the rules from every switch
  T3 switch reconnection    a switch drops and returns; its rules are re-installed
  T4 missing barrier        one switch never acknowledges; retries, then 'partial'
  T5 controller restart     blocks survive a restart with their remaining lifetime

Switch-side records (what each switch received) are compared with the
controller's event log, so each check rests on both sides.
"""
import argparse
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OFPFC = {0: "add", 1: "modify", 2: "modify_strict", 3: "delete", 4: "delete_strict"}


class Switch(threading.Thread):
    """Minimal OpenFlow 1.3 switch: handshake, echo, port-desc, barrier, FlowMod log."""

    def __init__(self, dpid, port):
        super().__init__(daemon=True)
        self.dpid, self.port = dpid, port
        self.flowmods = []          # (ts, command, cookie, hard_timeout, priority)
        self.drop_barriers = False
        self.online = True          # False = stay disconnected
        self.stop = False
        self.connected = threading.Event()
        self.sock = None

    def kick(self):
        """Drop the current connection (it reconnects when online)."""
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def run(self):
        while not self.stop:
            if not self.online:
                time.sleep(0.1)
                continue
            try:
                self.sock = socket.create_connection(("127.0.0.1", self.port), timeout=1)
            except OSError:
                time.sleep(0.3)
                continue
            self.sock.settimeout(0.3)
            self._serve()
            self.connected.clear()
            try:
                self.sock.close()
            except OSError:
                pass

    def _send(self, typ, body=b"", xid=0):
        self.sock.sendall(struct.pack("!BBHI", 4, typ, 8 + len(body), xid) + body)

    def _serve(self):
        buf = b""
        try:
            self._send(0)
            while not self.stop and self.online:
                try:
                    d = self.sock.recv(65535)
                    if not d:
                        return
                    buf += d
                except socket.timeout:
                    continue
                while len(buf) >= 8:
                    _, typ, length, xid = struct.unpack("!BBHI", buf[:8])
                    if len(buf) < length:
                        break
                    msg, buf = buf[:length], buf[length:]
                    if typ == 5:
                        self._send(6, struct.pack("!QIBBxxII", self.dpid, 0, 254, 0, 0, 0), xid)
                        self.connected.set()
                    elif typ == 2:
                        self._send(3, msg[8:], xid)
                    elif typ == 18:
                        self._send(19, struct.pack("!HHxxxx", 13, 0), xid)
                    elif typ == 20 and not self.drop_barriers:
                        self._send(21, b"", xid)
                    elif typ == 14:
                        cookie, _, _, cmd, _, hard, prio = struct.unpack("!QQBBHHH", msg[8:32])
                        self.flowmods.append((time.time(), OFPFC.get(cmd, cmd), cookie, hard, prio))
        except OSError:
            return


class Harness:
    def __init__(self, run_dir, n=5, port=6653, env=None):
        self.dir, self.n, self.port = Path(run_dir), n, port
        self.dir.mkdir(parents=True, exist_ok=True)
        self.env = dict(os.environ, SDN_RUNTIME_DIR=str(self.dir), SDN_LOG_DIR=str(self.dir),
                        SDN_FLOW_ML="false", SDN_ML_LIVE="false", SDN_CONTROLLER_PORT=str(port),
                        **(env or {}))
        self.events_file = self.dir / "events.jsonl"
        self.cmd_file = self.dir / "controller_commands.txt"
        self.proc = None
        self.switches = []

    def start_controller(self):
        ryu = os.environ.get("RYU_MANAGER")       # path to a ryu-manager script, if not on PATH
        cmd = [sys.executable, ryu] if ryu else ["ryu-manager"]
        self.proc = subprocess.Popen(cmd + ["--ofp-tcp-listen-port", str(self.port),
                                            str(ROOT / "controller" / "ryu_controller.py")],
                                     env=self.env, cwd=str(ROOT), stdout=open(self.dir / "ryu.log", "a"),
                                     stderr=subprocess.STDOUT)
        time.sleep(4)

    def stop_controller(self):
        if self.proc:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None

    def start_switches(self):
        self.switches = [Switch(i + 1, self.port) for i in range(self.n)]
        for s in self.switches:
            s.start()
        for s in self.switches:
            s.connected.wait(10)
        time.sleep(1)

    def command(self, line):
        with open(self.cmd_file, "a") as f:
            f.write(line + "\n")
        return time.time()

    def events(self, stage=None, src=None, since=0.0):
        if not self.events_file.exists():
            return []
        out = []
        for l in open(self.events_file):
            try:
                e = json.loads(l)
            except ValueError:
                continue
            if e["ts"] < since or (stage and e["stage"] != stage) or (src and e.get("src_ip") != src):
                continue
            out.append(e)
        return out

    def wait_event(self, stage, src=None, since=0.0, timeout=30.0):
        t0 = time.time()
        while time.time() - t0 < timeout:
            ev = self.events(stage, src, since)
            if ev:
                return ev[0]
            time.sleep(0.05)
        return None

    def shutdown(self):
        for s in self.switches:
            s.stop = True
        self.stop_controller()


def cookie_ip(cookie):
    return socket.inet_ntoa(struct.pack("!I", cookie & 0xFFFFFFFF))


def t1_t2_t4(out, n):
    """Lifetimes 3 s -> cap 12 s; release; missing barrier on the last switch."""
    h = Harness(out / "t1", n=n, env={"SDN_BLOCK_HARD_TIMEOUT": "3", "SDN_BLOCK_MAX_TIMEOUT": "12"})
    res = {}
    try:
        h.start_controller(); h.start_switches()
        # T1 expiry and escalation
        ip, rows = "10.9.0.1", []
        for k in range(1, 5):
            t_cmd = h.command(f"BLOCK: {ip}")
            dec = h.wait_event("decision", ip, t_cmd)
            ver = h.wait_event("block_verified", ip, t_cmd)
            exp = h.wait_event("expiry", ip, t_cmd, timeout=dec["timeout"] + 10)
            time.sleep(0.3)
            deletes = sum(1 for s in h.switches for fm in s.flowmods
                          if fm[1] == "delete" and fm[0] >= exp["ts"] - 0.01
                          and cookie_ip(fm[2]) == ip)
            adds = [fm for s in h.switches for fm in s.flowmods
                    if fm[1] == "add" and fm[0] >= t_cmd and cookie_ip(fm[2]) == ip]
            rows.append({"offence": dec["offence"], "lifetime_s": dec["timeout"],
                         "switch_hard_timeouts": sorted({fm[3] for fm in adds}),
                         "verified_ms": ver["decision_to_verified_ms"] if ver else None,
                         "expiry_late_s": round(exp["ts"] - (dec["ts"] + dec["timeout"]), 3),
                         "switches_with_delete": deletes})
        res["T1_expiry_escalation"] = rows
        # T2 manual release
        ip = "10.9.0.2"
        t_cmd = h.command(f"BLOCK: {ip}")
        h.wait_event("block_verified", ip, t_cmd)
        time.sleep(0.5)
        t_rel = h.command(f"UNBLOCK: {ip}")
        rel = h.wait_event("release", ip, t_rel)
        time.sleep(0.3)
        dels = [fm for s in h.switches for fm in s.flowmods
                if fm[1] == "delete" and fm[0] >= t_rel and cookie_ip(fm[2]) == ip]
        res["T2_manual_release"] = {
            "command_to_release_event_s": round(rel["ts"] - t_rel, 3) if rel else None,
            "switches_with_delete": len({s.dpid for s in h.switches for fm in s.flowmods
                                         if fm[1] == "delete" and fm[0] >= t_rel
                                         and cookie_ip(fm[2]) == ip}),
            "last_delete_after_release_ms": (round((max(fm[0] for fm in dels) - rel["ts"]) * 1000, 2)
                                             if dels and rel else None)}
        # T4 missing barrier on the last switch
        ip = "10.9.0.4"
        h.switches[-1].drop_barriers = True
        t_cmd = h.command(f"BLOCK: {ip}")
        part = h.wait_event("block_partial", ip, t_cmd, timeout=15)
        adds_last = [fm for fm in h.switches[-1].flowmods if fm[1] == "add" and fm[0] >= t_cmd
                     and cookie_ip(fm[2]) == ip]
        res["T4_missing_barrier"] = {
            "barrier_timeouts": len(h.events("barrier_timeout", ip, t_cmd)),
            "flowmod_sends_to_silent_switch": len(adds_last),
            "partial_reported": part is not None,
            "partial_after_s": round(part["ts"] - t_cmd, 2) if part else None,
            "acked": part["acked"] if part else None, "sent": part["sent"] if part else None,
            "missing_dpids": part["missing_dpids"] if part else None,
            "block_verified_logged": bool(h.events("block_verified", ip, t_cmd))}
        h.switches[-1].drop_barriers = False
    finally:
        h.shutdown()
    return res


def t3_t5(out, n):
    """Reconnection and controller restart, with 60 s lifetimes."""
    h = Harness(out / "t3", n=n, port=6654, env={"SDN_BLOCK_HARD_TIMEOUT": "60"})
    res = {}
    try:
        h.start_controller(); h.start_switches()
        ip = "10.9.0.3"
        t_cmd = h.command(f"BLOCK: {ip}")
        h.wait_event("block_verified", ip, t_cmd)
        sw = h.switches[2]
        sw.online = False; sw.kick()
        time.sleep(2.0)
        t_back = time.time()
        sw.online = True
        rec = h.wait_event("block_reconciled", ip, t_back, timeout=15)
        adds = [fm for fm in sw.flowmods if fm[1] == "add" and fm[0] >= t_back
                and cookie_ip(fm[2]) == ip]
        res["T3_reconnect"] = {
            "disconnect_logged": bool(h.events("switch_disconnected", None, t_cmd)),
            "reconnect_to_reconciled_s": round(rec["ts"] - t_back, 3) if rec else None,
            "rules_reinstalled": len(adds),
            "reinstalled_hard_timeout_s": adds[0][3] if adds else None}
        # T5 restart: stop controller 3 s, start again; switches reconnect on their own
        dec = h.events("decision", ip)[0]
        h.stop_controller()
        for s in h.switches:
            s.kick()
        time.sleep(3.0)
        t_start = time.time()
        h.start_controller()
        restored = h.wait_event("state_restored", None, t_start, timeout=15)
        ver = h.wait_event("block_verified", ip, t_start, timeout=20)
        time.sleep(0.5)
        adds = [(s.dpid, fm) for s in h.switches for fm in s.flowmods
                if fm[1] == "add" and fm[0] >= t_start and cookie_ip(fm[2]) == ip]
        res["T5_restart"] = {
            "restored": restored["restored"] if restored else None,
            "switches_reinstalled": len({d for d, _ in adds}),
            "reinstalled_hard_timeout_s": sorted({fm[3] for _, fm in adds}),
            "original_expiry_remaining_s": round(dec["ts"] + dec["timeout"] - t_start, 1),
            "verified_after_restart": ver is not None}
    finally:
        h.shutdown()
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "ml" / "results" / "live" / "recovery"))
    ap.add_argument("--switches", type=int, default=5)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    res = {"switches": a.switches}
    res.update(t1_t2_t4(out, a.switches))
    res.update(t3_t5(out, a.switches))
    (out / "recovery_results.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
