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
        self.table = {}             # (cookie, priority, match) -> expiry time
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
                        cookie, mask, _, cmd, _, hard, prio = struct.unpack("!QQBBHHH", msg[8:32])
                        now = time.time()
                        self.flowmods.append((now, OFPFC.get(cmd, cmd), cookie, hard, prio))
                        match = msg[48:]
                        if cmd == 0:                       # add (same key replaces)
                            self.table[(cookie, prio, match)] = now + hard if hard else None
                        elif cmd in (3, 4):                # delete by cookie mask
                            for k in [k for k in self.table if mask and (k[0] & mask) == (cookie & mask)]:
                                del self.table[k]
        except OSError:
            return


def live_entries(sw, ip):
    """Entries for `ip` (by cookie) still in an emulated switch's table, after hard timeouts."""
    now = time.time()
    return sum(1 for (c, _, _), exp in sw.table.items()
               if cookie_ip(c) == ip and (exp is None or exp > now))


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


def pct(xs, q):
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    k = min(len(xs) - 1, max(0, int(round(q / 100 * (len(xs) - 1)))))
    return round(xs[k], 4)


def stats(xs):
    xs = [x for x in xs if x is not None]
    return {"n": len(xs), "median": pct(xs, 50), "p95": pct(xs, 95), "max": pct(xs, 100)}


def repeated(out, n, trials):
    """Repeat release, reconnection, reconnection-after-expiry, silent switch and restart."""
    h = Harness(out / "rep", n=n, port=6655, env={"SDN_BLOCK_HARD_TIMEOUT": "30"})
    R = {k: [] for k in ("release", "reconnect", "reconnect_after_expiry", "silent", "restart")}
    try:
        h.start_controller(); h.start_switches()
        for i in range(trials):
            # release: latency, stale entries
            ip = f"10.8.{i}.1"
            t = h.command(f"BLOCK: {ip}")
            v = h.wait_event("block_verified", ip, t)
            before = sum(live_entries(s, ip) for s in h.switches)
            tr = h.command(f"UNBLOCK: {ip}")
            rel = h.wait_event("release", ip, tr)
            time.sleep(0.2)
            R["release"].append({"ok": bool(v and rel), "latency_s": rel["ts"] - tr if rel else None,
                                 "entries_before": before,
                                 "stale_after": sum(live_entries(s, ip) for s in h.switches)})
            # reconnect: rules restored once, no duplicates
            ip = f"10.8.{i}.2"
            t = h.command(f"BLOCK: {ip}")
            h.wait_event("block_verified", ip, t)
            sw = h.switches[i % n]
            per_switch = live_entries(sw, ip)
            sw.online = False; sw.kick(); sw.table.clear()      # a restarted switch has an empty table
            time.sleep(1.0)
            tb = time.time(); sw.online = True
            rec = h.wait_event("block_reconciled", ip, tb, timeout=10)
            time.sleep(0.2)
            R["reconnect"].append({"ok": rec is not None and live_entries(sw, ip) == per_switch,
                                   "latency_s": rec["ts"] - tb if rec else None,
                                   "entries_expected": per_switch,
                                   "entries_after": live_entries(sw, ip),
                                   "inconsistent_switches": sum(1 for s in h.switches
                                                                if live_entries(s, ip) != per_switch)})
            h.command(f"UNBLOCK: {ip}")
            time.sleep(0.3)
            # silent switch: never answers barriers -> re-sent, then reported partial
            ip = f"10.8.{i}.3"
            silent = h.switches[(i + 1) % n]
            silent.drop_barriers = True
            t = h.command(f"BLOCK: {ip}")
            part = h.wait_event("block_partial", ip, t, timeout=10)
            silent.drop_barriers = False
            R["silent"].append({"ok": part is not None and part["missing_dpids"] == [silent.dpid]
                                and not h.events("block_verified", ip, t),
                                "reported_after_s": part["ts"] - t if part else None})
            h.command(f"UNBLOCK: {ip}")
            time.sleep(0.3)
    finally:
        h.shutdown()
    h2 = Harness(out / "rep2", n=n, port=6656, env={"SDN_BLOCK_HARD_TIMEOUT": "2", "SDN_BLOCK_MAX_TIMEOUT": "2"})
    try:
        h2.start_controller(); h2.start_switches()
        for i in range(trials):
            ip = f"10.7.{i}.1"
            sw = h2.switches[i % n]
            t = h2.command(f"BLOCK: {ip}")
            h2.wait_event("block_verified", ip, t)
            sw.online = False; sw.kick(); sw.table.clear()
            exp = h2.wait_event("expiry", ip, t, timeout=10)
            time.sleep(0.3)
            tb = time.time(); sw.online = True
            sw.connected.wait(5); time.sleep(1.0)
            got = [fm for fm in sw.flowmods if fm[1] == "add" and fm[0] >= tb and cookie_ip(fm[2]) == ip]
            R["reconnect_after_expiry"].append({"ok": exp is not None and not got,
                                                "rules_reinstalled": len(got),
                                                "stale_entries": sum(live_entries(s, ip) for s in h2.switches)})
    finally:
        h2.shutdown()
    h3 = Harness(out / "rep3", n=n, port=6657, env={"SDN_BLOCK_HARD_TIMEOUT": "120"})
    try:
        h3.start_controller(); h3.start_switches()
        for i in range(max(1, trials // 2)):
            ip = f"10.6.{i}.1"
            t = h3.command(f"BLOCK: {ip}")
            dec = h3.wait_event("decision", ip, t)
            h3.wait_event("block_verified", ip, t)
            h3.stop_controller()
            for s in h3.switches:
                s.kick(); s.table.clear()
            time.sleep(1.0)
            ts = time.time()
            h3.start_controller()
            ver = h3.wait_event("block_verified", ip, ts, timeout=20)
            time.sleep(0.3)
            adds = [(s.dpid, fm) for s in h3.switches for fm in s.flowmods
                    if fm[1] == "add" and fm[0] >= ts and cookie_ip(fm[2]) == ip]
            remaining = dec["ts"] + dec["timeout"] - ts
            hts = sorted({fm[3] for _, fm in adds})
            R["restart"].append({"ok": ver is not None and len({d for d, _ in adds}) == n
                                 and all(abs(x - remaining) <= 2 for x in hts),
                                 "latency_s": ver["ts"] - ts if ver else None,
                                 "remaining_s": round(remaining, 1), "installed_hard_timeout_s": hts,
                                 "switches": len({d for d, _ in adds})})
            h3.command(f"UNBLOCK: {ip}")
            time.sleep(0.5)
    finally:
        h3.shutdown()
    summary = {}
    for k, rows in R.items():
        summary[k] = {"trials": len(rows), "success": sum(1 for r in rows if r["ok"])}
        if any("latency_s" in r for r in rows):
            summary[k]["latency_s"] = stats([r.get("latency_s") for r in rows])
        if k == "silent":
            summary[k]["reported_after_s"] = stats([r["reported_after_s"] for r in rows])
        for f in ("stale_after", "stale_entries", "inconsistent_switches", "rules_reinstalled"):
            if rows and f in rows[0]:
                summary[k][f + "_total"] = sum(r[f] for r in rows)
    return {"summary": summary, "trials": R}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "ml" / "results" / "live" / "recovery"))
    ap.add_argument("--switches", type=int, default=5)
    ap.add_argument("--trials", type=int, default=0, help="also repeat the tests this many times")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    res = {"switches": a.switches}
    res.update(t1_t2_t4(out, a.switches))
    res.update(t3_t5(out, a.switches))
    if a.trials:
        res["repeated"] = repeated(out, a.switches, a.trials)
    (out / "recovery_results.json").write_text(json.dumps(res, indent=2))
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
