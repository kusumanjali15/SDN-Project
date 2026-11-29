#!/usr/bin/env python3
"""
Run labelled traffic sessions on the running Mininet testbed.

Two modes:

  capture     Build the test dataset. Benign traffic plus scheduled attacks,
              recorded as pcaps, with the attack schedule as ground truth.
              The controller logs its decisions but does NOT block
              (enforce=false), so every attack runs for its full duration.

  experiment  Measure mitigation. Same traffic, but the controller enforces
              the chosen policy. A capture on the victim shows when attack
              traffic actually stops. The controller is RESET between runs.

Run it while controller, topology and Suricata are up (see the team guide):

  sudo python3 scripts/run_sessions.py capture --sessions 10
  sudo python3 scripts/run_sessions.py experiment --policy signature --sessions 10

Ground-truth labels: a flow is malicious if its source is the session's
attacker IP and it starts inside [attack_start, attack_end]; everything else
is benign. The attacker host sends no benign traffic during its session, so
this rule is exact.

Outputs (default <repo>/data/captures/<mode>_<timestamp>/):
  <run_id>_mirror.pcap   all traffic mirrored to Suricata (switch s1)
  <run_id>_victim.pcap   traffic at the victim's interface
  schedule.csv           one row per session (ground truth)
  manifest.json          settings used, tool versions, seed
Stage events (attack_start, attack_end) go to logs/events.jsonl, next to
the controller's own events.
"""
import argparse
import csv
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import settings                      # noqa: E402
from controller.event_log import EventLogger     # noqa: E402

# Filled in by discover_hosts() from the running topology (8 hosts by default,
# more for the scalability sweep). Odd hosts: VLAN 1 = 10.0.1.n; even: VLAN 2.
VLANS = {1: {}, 2: {}}
ALL_HOSTS = {}


def discover_hosts():
    """Find the Mininet hosts that are running (h1..hN)."""
    out = subprocess.run(["pgrep", "-af", r"mininet:h[0-9]+$"], capture_output=True, text=True)
    names = sorted({line.rsplit("mininet:", 1)[1] for line in out.stdout.splitlines()},
                   key=lambda h: int(h[1:]))
    VLANS[1].clear(); VLANS[2].clear(); ALL_HOSTS.clear()
    for h in names:
        n = int(h[1:])
        vlan = 1 if n % 2 else 2
        VLANS[vlan][h] = f"10.0.{vlan}.{n}"
        ALL_HOSTS[h] = VLANS[vlan][h]
    return names
HTTP_PORT = 8080
ALT_TOOL = str(Path(__file__).resolve().parent / "tools" / "alt_attacks.py")

# Attack variants: (label, command template, description). {victim} and {port}
# are filled in per session; rates vary so the detector sees easy and hard cases.
ATTACKS = {
    "icmp_flood": [
        ("icmp_2000pps", "hping3 --icmp -i u500 -q {victim}"),
        ("icmp_500pps", "hping3 --icmp -i u2000 -q {victim}"),
        ("icmp_100pps", "hping3 --icmp -i u10000 -q {victim}"),
        ("icmp_20pps", "hping3 --icmp -i u50000 -q {victim}"),
    ],
    "syn_flood": [
        ("syn_2000pps", "hping3 -S -p {port} -i u500 -q {victim}"),
        ("syn_500pps", "hping3 -S -p {port} -i u2000 -q {victim}"),
        ("syn_100pps", "hping3 -S -p {port} -i u10000 -q {victim}"),
        ("syn_20pps", "hping3 -S -p {port} -i u50000 -q {victim}"),
    ],
    "port_scan": [
        ("scan_T4_1024", "nmap -sS -Pn -T4 -p 1-1024 {victim}"),
        ("scan_T3_1024", "nmap -sS -Pn -T3 -p 1-1024 {victim}"),
        ("scan_T4_top100", "nmap -sS -Pn -T4 --top-ports 100 {victim}"),
        ("scan_T2_top100", "nmap -sS -Pn -T2 --top-ports 100 {victim}"),
    ],
    # slow reconnaissance (nmap T2, ~0.4 s between probes): signatures miss it
    "slow_scan": [
        ("scan_T2_top100", "nmap -sS -Pn -T2 --top-ports 100 {victim}"),
    ],
    # Different tools from hping3 / nmap (generalization tests; never in training data)
    "syn_flood_alt": [
        ("nping_syn_100pps", "nping --tcp --flags syn -p {port} --rate 100 -c 1000000 -q {victim}"),
        ("nping_syn_1000pps", "nping --tcp --flags syn -p {port} --rate 1000 -c 1000000 -q {victim}"),
        ("pyraw_syn_500pps", "python3 {alt} synflood {victim} --port {port} --rate 500"),
    ],
    "port_scan_alt": [
        ("connscan_fast_1024", "python3 {alt} connscan {victim} --ports 1-1024 --workers 64 --timeout 0.5"),
        ("connscan_fast_200", "python3 {alt} connscan {victim} --ports 1-200 --workers 16 --timeout 0.5"),
    ],
    "slow_scan_alt": [
        ("connscan_slow_200", "python3 {alt} connscan {victim} --ports 1-200 --delay 0.5 --timeout 0.5"),
    ],
    "syn_lowrate": [
        ("syn_10pps", "hping3 -S -p {port} -i u100000 -q {victim}"),
        ("syn_5pps", "hping3 -S -p {port} -i u200000 -q {victim}"),
    ],
}
SCENARIOS = ["benign"] + list(ATTACKS)
REQUIRED_TOOLS = ["mnexec", "tcpdump", "hping3", "nmap", "curl", "ping", "python3"]


# ---------------------------------------------------------------- helpers
def host_pid(name):
    """PID of a Mininet host's shell (`bash ... mininet:<name>`)."""
    out = subprocess.run(["pgrep", "-f", f"mininet:{name}$"], capture_output=True, text=True)
    pids = out.stdout.split()
    if not pids:
        raise RuntimeError(f"Mininet host '{name}' not found - is the topology running?")
    return pids[0]


class HostProcs:
    """Starts commands inside Mininet hosts and stops them all at the end."""

    def __init__(self):
        self.procs = []

    def start(self, host, cmd, stdout=subprocess.DEVNULL):
        p = subprocess.Popen(["mnexec", "-a", host_pid(host), "bash", "-c", cmd],
                             stdout=stdout, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        self.procs.append(p)
        return p

    def stop(self, p, sig=signal.SIGINT, wait=3):
        if p.poll() is None:
            try:
                os.killpg(p.pid, sig)
                p.wait(timeout=wait)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def stop_all(self):
        for p in reversed(self.procs):
            self.stop(p)
        self.procs.clear()


def tool_version(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        line = (out.stdout or out.stderr).strip().splitlines()
        return line[0] if line else "?"
    except Exception:
        return "not found"


class NetworkDown(RuntimeError):
    pass


def network_ok(hosts, timeout=30):
    """Ping between all hosts of a VLAN; retry for up to `timeout` s.

    Catches a stalled controller before a session records useless pcaps.
    """
    pairs = list(zip(hosts, hosts[1:] + hosts[:1]))
    deadline = time.time() + timeout
    while True:
        bad = []
        for a, b in pairs:
            r = subprocess.run(["mnexec", "-a", host_pid(a), "ping", "-c", "1", "-W", "1",
                                ALL_HOSTS[b]], capture_output=True)
            if r.returncode != 0:
                bad.append(f"{a}->{b}")
        if not bad:
            return True
        if time.time() >= deadline:
            raise NetworkDown(f"no connectivity for {timeout}s: {', '.join(bad)}")
        time.sleep(2)


def write_current_run(run):
    tmp = Path(str(settings.CURRENT_RUN_FILE) + ".tmp")
    tmp.write_text(json.dumps(run))
    os.chmod(tmp, 0o644)
    tmp.replace(settings.CURRENT_RUN_FILE)


def send_command(cmd):
    with open(settings.COMMAND_FILE, "a") as f:
        f.write(cmd + "\n")
    try:
        os.chmod(settings.COMMAND_FILE, 0o666)
    except OSError:
        pass


def chown_to_user(path):
    """Files created under sudo belong to root; hand them back to the real user."""
    user = os.environ.get("SUDO_USER")
    if not user:
        return
    try:
        shutil.chown(path, user=user, group=user)
    except (LookupError, OSError):
        pass


class CpuSampler:
    """Samples the controller's (ryu-manager) CPU use once per second."""

    def __init__(self):
        out = subprocess.run(["pgrep", "-f", "ryu-manager"], capture_output=True, text=True)
        self.pids = out.stdout.split()
        self.samples = []
        self._stop = False
        import threading
        self._t = threading.Thread(target=self._run, daemon=True)

    def _ticks(self):
        total = 0
        for pid in self.pids:
            try:
                f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
                total += int(f[11]) + int(f[12])  # utime + stime
            except (OSError, IndexError, ValueError):
                pass
        return total

    def _run(self):
        hz = os.sysconf("SC_CLK_TCK")
        last, t_last = self._ticks(), time.time()
        while not self._stop:
            time.sleep(1)
            now, t = self._ticks(), time.time()
            self.samples.append(100.0 * (now - last) / hz / max(t - t_last, 1e-6))
            last, t_last = now, t

    def start(self):
        if self.pids:
            self._t.start()
        return self

    def stop(self):
        self._stop = True
        if self._t.is_alive():
            self._t.join(timeout=2)
        if not self.samples:
            return "", ""
        return f"{sum(self.samples) / len(self.samples):.1f}", f"{max(self.samples):.1f}"


# ---------------------------------------------------------------- session
def benign_loop_cmd(peers, rng):
    """IoT-like background traffic: one small request every 2-6 s.

    Mostly HTTP polling (telemetry/status), sometimes a single ping. About one
    ping per 10-20 s per device, well below the flood rules' thresholds (15
    pings in 10 s), so benign devices are not mistaken for attackers.
    """
    targets = " ".join(peers)
    return (
        f"peers=({targets}); n=${{#peers[@]}}; "
        f"for i in $(seq 1 100000); do "
        f"t=${{peers[RANDOM % n]}}; "
        f"if (( RANDOM % 3 == 0 )); then ping -c 1 -W 1 $t >/dev/null 2>&1; "
        f"else curl -s -m 2 -o /dev/null http://$t:{HTTP_PORT}/status ; fi; "
        f"sleep $((RANDOM % 5 + 2)).$((RANDOM % 10)); "
        f"done"
    )


def bursty_loop_cmd(peers, rng):
    """Second benign profile (generalization test): irregular and bursty.

    Waits 1-15 s between actions. Each action is one of: a single HTTP poll; a
    reconnection storm (5-15 parallel requests to several peers, as after a
    gateway reboot); a 200 kB camera-snapshot download; a small UDP telemetry
    datagram to port 1883; or a single ping.
    """
    targets = " ".join(peers)
    return (
        f"peers=({targets}); n=${{#peers[@]}}; "
        f"for i in $(seq 1 100000); do "
        f"t=${{peers[RANDOM % n]}}; r=$((RANDOM % 10)); "
        f"if (( r < 4 )); then curl -s -m 2 -o /dev/null http://$t:{HTTP_PORT}/status; "
        f"elif (( r < 6 )); then for k in $(seq 1 $((RANDOM % 11 + 5))); do "
        f"curl -s -m 2 -o /dev/null http://${{peers[RANDOM % n]}}:{HTTP_PORT}/status & done; wait; "
        f"elif (( r < 7 )); then curl -s -m 5 -o /dev/null http://$t:{HTTP_PORT}/snapshot.bin; "
        f"elif (( r < 9 )); then echo \"{{\\\"temp\\\":$((RANDOM % 40))}}\" > /dev/udp/$t/1883; "
        f"else ping -c 1 -W 1 $t >/dev/null 2>&1; fi; "
        f"sleep $((RANDOM % 15 + 1)).$((RANDOM % 10)); "
        f"done"
    )


# ---------------------------------------------------------------- data-plane check
def switch_names():
    out = subprocess.run(["ovs-vsctl", "list-br"], capture_output=True, text=True)
    return sorted(out.stdout.split(), key=lambda n: (len(n), n))


def policy_rules(switch, attacker_ip):
    """Policy (cookie 0xb10c...) rules for `attacker_ip` installed on one switch."""
    out = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", switch],
                         capture_output=True, text=True).stdout
    rules = []
    for line in out.splitlines():
        m = re.search(r"cookie=(0x[0-9a-f]+)", line)
        if not m or not m.group(1).startswith("0xb10c") or f"nw_src={attacker_ip}" not in line:
            continue
        pr = re.search(r"priority=(\d+)", line)
        ht = re.search(r"hard_timeout=(\d+)", line)
        rules.append({"cookie": m.group(1), "priority": int(pr.group(1)) if pr else None,
                      "hard_timeout": int(ht.group(1)) if ht else None,
                      "drop": "actions=drop" in line or line.rstrip().endswith("actions="),
                      "match": line.split("actions")[0].split(" ")[-2] if " " in line else ""})
    return rules


def latest_decision(attacker_ip, run_id):
    """Most recent block decision for this attacker in this session (from the event log)."""
    dec = None
    try:
        for line in open(settings.EVENTS_FILE):
            if '"decision"' not in line or attacker_ip not in line or run_id not in line:
                continue
            e = json.loads(line)
            if e.get("stage") == "decision" and e.get("src_ip") == attacker_ip and \
                    e.get("run_id") == run_id and e.get("enforced", True) is not False:
                dec = e
    except OSError:
        pass
    return dec


def probe(host, kind, dst):
    """Send a small probe from `host`; True if the destination answered."""
    pid = host_pid(host)
    if kind == "icmp":
        r = subprocess.run(["mnexec", "-a", pid, "ping", "-c", "3", "-i", "0.3", "-W", "1", dst],
                           capture_output=True, text=True)
        m = re.search(r"(\d+) received", r.stdout)
        return bool(m and int(m.group(1)) > 0)
    if kind == "tcp":   # full HTTP request to the target's web server
        r = subprocess.run(["mnexec", "-a", pid, "curl", "-s", "-m", "2", "-o", "/dev/null",
                            "-w", "%{http_code}", f"http://{dst}:{HTTP_PORT}/status"],
                           capture_output=True, text=True)
        return r.stdout.strip() not in ("", "000")
    raise ValueError(kind)


def dataplane_check(row, attacker, victim, vlan_hosts):
    """After an attack: inspect the switches' flow tables and probe the data plane.

    Probes (3 each, small): the blocked path (attacker -> victim, blocked protocol),
    the same pair with the other protocol, attacker -> a third host, a third host ->
    victim, and victim -> attacker (the reverse service).
    """
    a_ip, v_ip = ALL_HOSTS[attacker], ALL_HOSTS[victim]
    dec = latest_decision(a_ip, row["run_id"])
    res = {"run_id": row["run_id"], "scenario": row["scenario"], "variant": row["variant"],
           "blocked": dec is not None}
    if dec is None:
        return res
    proto = dec.get("ip_proto")
    blocked_kind = "icmp" if proto == 1 else "tcp"
    other_kind = "tcp" if blocked_kind == "icmp" else "icmp"
    third = next((h for h in vlan_hosts if h not in (attacker, victim)), None)
    t0 = time.time()
    sw = switch_names()
    tables = {s: policy_rules(s, a_ip) for s in sw}
    res.update({
        "scope": dec.get("scope"), "ip_proto": proto, "decision_cookie": dec.get("cookie"),
        "switches": len(sw),
        "switches_with_rule": sum(1 for r in tables.values() if r),
        "rules_per_switch_max": max((len(r) for r in tables.values()), default=0),
        "cookie_match": all(x["cookie"] == dec.get("cookie") for r in tables.values() for x in r),
        "priority_ok": all(x["priority"] == 200 for r in tables.values() for x in r),
        "all_drop": all(x["drop"] for r in tables.values() for x in r),
        "hard_timeout_s": sorted({x["hard_timeout"] for r in tables.values() for x in r}),
        "probe_blocked_path_answered": probe(attacker, blocked_kind, v_ip),
        "probe_other_proto_answered": probe(attacker, other_kind, v_ip),
        "probe_attacker_to_third_answered": probe(attacker, blocked_kind, ALL_HOSTS[third]) if third else None,
        "probe_third_to_victim_answered": probe(third, blocked_kind, v_ip) if third else None,
        "probe_victim_to_attacker_answered": probe(victim, blocked_kind, a_ip),
        "check_s": None,
    })
    res["check_s"] = round(time.time() - t0, 2)
    return res


def run_session(args, mode, scenario, idx, rng, out_dir, events, writer, dp_writer=None):
    tag = f"_{args.tag}" if args.tag else ""
    run_id = f"{datetime.now():%Y%m%d_%H%M%S}_{scenario}_{args.policy}{tag}_run{idx:02d}"
    vlan = rng.choice(list(VLANS))
    hosts = list(VLANS[vlan])
    attacker, victim = rng.sample(hosts, 2) if scenario != "benign" else (None, rng.choice(hosts))
    variant, cmd_tpl = ("benign", None)
    if scenario != "benign":
        variant, cmd_tpl = rng.choice(ATTACKS[scenario])
    port = rng.choice([80, 22, 8080, 1883])
    attack_cmd = cmd_tpl.format(victim=ALL_HOSTS[victim], port=port, alt=ALT_TOOL) if cmd_tpl else ""
    duration = args.duration
    a_start_off = rng.uniform(*args.attack_start) if cmd_tpl else None
    a_len = rng.uniform(*args.attack_length) if cmd_tpl else None

    print(f"\n=== {run_id}: {scenario} ({variant}) "
          f"{'attacker ' + attacker + ' -> ' if attacker else ''}victim {victim} ===")

    if mode == "experiment":
        send_command("RESET:all")
        time.sleep(1.5)
    write_current_run({"run_id": run_id, "policy": args.policy, "attack": scenario,
                       "variant": variant, "enforce": mode == "experiment",
                       "attacker_ip": ALL_HOSTS.get(attacker), "victim_ip": ALL_HOSTS[victim]})

    for v_hosts in VLANS.values():
        network_ok(list(v_hosts))

    procs = HostProcs()
    mirror_pcap = out_dir / f"{run_id}_mirror.pcap"
    victim_pcap = out_dir / f"{run_id}_victim.pcap"
    row = {"run_id": run_id, "mode": mode, "policy": args.policy, "scenario": scenario,
           "variant": variant, "vlan": vlan, "attacker_host": attacker or "",
           "attacker_ip": ALL_HOSTS.get(attacker, ""), "victim_host": victim,
           "victim_ip": ALL_HOSTS[victim], "attack_cmd": attack_cmd,
           "session_start": "", "attack_start": "", "attack_end": "", "session_end": "",
           "mirror_pcap": mirror_pcap.name, "victim_pcap": victim_pcap.name,
           "n_hosts": len(ALL_HOSTS), "tag": args.tag or "",
           "controller_cpu_avg": "", "controller_cpu_max": ""}
    cpu = CpuSampler()
    try:
        # captures
        procs.start("suricata", f"exec tcpdump -i suricata-eth0 -U -s 0 -w {mirror_pcap}")
        procs.start(victim, f"exec tcpdump -i {victim}-eth0 -U -s 0 -w {victim_pcap}")
        # HTTP servers on every host (benign targets)
        for h in ALL_HOSTS:
            procs.start(h, f"cd /tmp && exec python3 -m http.server {HTTP_PORT} --bind {ALL_HOSTS[h]}")
        time.sleep(1.5)

        session_start = time.time()
        row["session_start"] = f"{session_start:.6f}"
        cpu.start()
        events.log("session_start", scenario=scenario, variant=variant,
                   attacker_ip=row["attacker_ip"] or None, victim_ip=row["victim_ip"])

        # benign traffic from every host except the attacker, to peers in its own VLAN
        for v_hosts in VLANS.values():
            for h in v_hosts:
                if h == attacker:
                    continue
                peers = [ip for p, ip in v_hosts.items() if p != h]
                procs.start(h, (bursty_loop_cmd if args.benign_profile == "bursty"
                                else benign_loop_cmd)(peers, rng))

        attack_proc = None
        while True:
            now = time.time()
            elapsed = now - session_start
            if cmd_tpl and attack_proc is None and elapsed >= a_start_off:
                attack_proc = procs.start(attacker, f"exec timeout {a_len:.1f} {attack_cmd}")
                row["attack_start"] = f"{time.time():.6f}"
                events.log("attack_start", src_ip=row["attacker_ip"], dst_ip=row["victim_ip"],
                           variant=variant, command=attack_cmd)
                print(f"  attack started at +{elapsed:.1f}s for up to {a_len:.1f}s: {attack_cmd}")
            if attack_proc is not None and not row["attack_end"] and attack_proc.poll() is not None:
                row["attack_end"] = f"{time.time():.6f}"
                events.log("attack_end", src_ip=row["attacker_ip"], dst_ip=row["victim_ip"],
                           variant=variant)
                print(f"  attack ended at +{time.time() - session_start:.1f}s")
            if elapsed >= duration and (attack_proc is None or row["attack_end"]):
                break
            time.sleep(0.2)
        if dp_writer is not None and attacker and mode == "experiment":
            dp = dataplane_check(row, attacker, victim, list(VLANS[vlan]))
            dp_writer(dp)
            if dp.get("blocked"):
                print(f"  data plane: rule on {dp['switches_with_rule']}/{dp['switches']} switches, "
                      f"blocked path answered={dp['probe_blocked_path_answered']}, "
                      f"third->victim answered={dp['probe_third_to_victim_answered']}")
            else:
                print("  data plane: no block decision for this attacker - nothing to check")
    finally:
        row["controller_cpu_avg"], row["controller_cpu_max"] = cpu.stop()
        procs.stop_all()
        row["session_end"] = f"{time.time():.6f}"
        events.log("session_end", scenario=scenario)
        for f in (mirror_pcap, victim_pcap):
            if f.exists():
                chown_to_user(f)
        writer.writerow(row)
        size = mirror_pcap.stat().st_size if mirror_pcap.exists() else 0
        if size < 20000:
            print(f"  WARNING: mirror capture is only {size} bytes - traffic may not be "
                  f"reaching Suricata (is the controller keeping up?)")

    if mode == "experiment":
        send_command("RESET:all")
    time.sleep(args.gap)
    return row


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["capture", "experiment"])
    ap.add_argument("--scenarios", default="benign,icmp_flood,syn_flood,port_scan",
                    help=f"comma list from: {', '.join(SCENARIOS)}")
    ap.add_argument("--sessions", type=int, default=10, help="sessions per scenario")
    ap.add_argument("--duration", type=float, default=60, help="seconds per session")
    ap.add_argument("--attack-start", type=float, nargs=2, default=(10, 20),
                    metavar=("MIN", "MAX"), help="attack starts this many seconds in")
    ap.add_argument("--attack-length", type=float, nargs=2, default=(15, 30),
                    metavar=("MIN", "MAX"), help="attack lasts this long (seconds)")
    ap.add_argument("--policy", default="capture",
                    help="experiment: signature | ml | hybrid (capture mode records 'capture')")
    ap.add_argument("--gap", type=float, default=5, help="pause between sessions (seconds)")
    ap.add_argument("--seed", type=int, default=None, help="random seed (default: time-based)")
    ap.add_argument("--out", default=None, help="output folder")
    ap.add_argument("--tag", default="", help="label added to run IDs and the folder, e.g. hosts32")
    ap.add_argument("--benign-profile", choices=["iot", "bursty"], default="iot",
                    help="background traffic: iot (regular polling) or bursty (storms, downloads, UDP)")
    ap.add_argument("--dataplane-check", action="store_true",
                    help="after each attack: inspect flow tables and probe blocked/unblocked paths")
    args = ap.parse_args()

    if os.geteuid() != 0:
        sys.exit("Run with sudo: sudo python3 scripts/run_sessions.py ...")
    if args.mode == "experiment" and args.policy not in ("signature", "ml", "hybrid"):
        sys.exit("experiment mode needs --policy signature|ml|hybrid")
    if args.mode == "capture":
        args.policy = "capture"
    # "name" uses --sessions; "name:N" runs N sessions of that scenario
    counts = {}
    for item in (x.strip() for x in args.scenarios.split(",") if x.strip()):
        name, _, n = item.partition(":")
        counts[name] = int(n) if n else args.sessions
    scenarios = list(counts)
    bad = [s for s in scenarios if s not in SCENARIOS]
    if bad:
        sys.exit(f"Unknown scenario(s): {bad}. Choose from {SCENARIOS}")
    if "syn_flood_alt" in counts and shutil.which("nping") is None:
        print("NOTE: nping not found - SYN-flood alternative uses only the raw-socket generator")
        ATTACKS["syn_flood_alt"] = [v for v in ATTACKS["syn_flood_alt"] if not v[0].startswith("nping")]
    needed = REQUIRED_TOOLS + (["ovs-ofctl", "ovs-vsctl"] if args.dataplane_check else [])
    missing = [t for t in needed if shutil.which(t) is None]
    if missing:
        sys.exit(f"Missing tools: {missing}. Install with: sudo apt install -y "
                 + " ".join({'mnexec': 'mininet', 'ping': 'iputils-ping'}.get(t, t) for t in missing))
    if not discover_hosts():
        sys.exit("No Mininet hosts found - is the topology running?")
    host_pid("suricata")  # fails early if Suricata's host is missing
    print(f"Topology: {len(ALL_HOSTS)} hosts ({len(VLANS[1])} in VLAN 1, {len(VLANS[2])} in VLAN 2)")

    seed = args.seed if args.seed is not None else int(time.time())
    rng = random.Random(seed)
    out_dir = Path(args.out) if args.out else \
        settings.ROOT / "data" / "captures" / (f"{args.mode}_{datetime.now():%Y%m%d_%H%M%S}"
                                               + (f"_{args.tag}" if args.tag else ""))
    out_dir.mkdir(parents=True, exist_ok=True)
    settings.ensure_dirs()
    if args.benign_profile == "bursty":   # file served for camera-snapshot downloads
        with open("/tmp/snapshot.bin", "wb") as fsnap:
            fsnap.write(os.urandom(200 * 1024))
    events = EventLogger(settings.EVENTS_FILE, settings.CURRENT_RUN_FILE, default_policy=args.policy)

    plan = [(s, i) for s in scenarios for i in range(1, counts[s] + 1)]
    rng.shuffle(plan)  # interleave scenarios so drift over time doesn't bias one class
    est = len(plan) * (args.duration + args.gap + 4) / 60
    manifest = {
        "mode": args.mode, "policy": args.policy, "scenarios": scenarios,
        "sessions_per_scenario": counts, "duration_s": args.duration,
        "attack_start_s": args.attack_start, "attack_length_s": args.attack_length,
        "seed": seed, "started": datetime.now().isoformat(), "attacks": ATTACKS,
        "n_hosts": len(ALL_HOSTS), "tag": args.tag, "benign_profile": args.benign_profile,
        "dataplane_check": args.dataplane_check,
        "tools": {t: tool_version(c) for t, c in {
            "hping3": ["hping3", "--version"], "nmap": ["nmap", "--version"],
            "tcpdump": ["tcpdump", "--version"]}.items()},
        "controller_settings": {k: str(getattr(settings, k)) for k in (
            "POLICY_MODE", "BLOCK_SCOPE", "BLOCK_HARD_TIMEOUT", "PERSISTENCE_R",
            "PERSISTENCE_WINDOW", "ML_CONFIDENCE")},
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print(f"{len(plan)} sessions, about {est:.0f} minutes. Output: {out_dir}  (seed {seed})")

    sched_path = out_dir / "schedule.csv"
    fields = ["run_id", "mode", "policy", "scenario", "variant", "vlan", "attacker_host",
              "attacker_ip", "victim_host", "victim_ip", "attack_cmd", "session_start",
              "attack_start", "attack_end", "session_end", "mirror_pcap", "victim_pcap",
              "n_hosts", "tag", "controller_cpu_avg", "controller_cpu_max"]
    interrupted = False
    dp_path = out_dir / "dataplane.jsonl"

    def dp_writer(rec):
        with open(dp_path, "a") as fdp:
            fdp.write(json.dumps(rec) + "\n")

    with open(sched_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        try:
            for n, (scenario, idx) in enumerate(plan, 1):
                print(f"[{n}/{len(plan)}]", end="")
                run_session(args, args.mode, scenario, idx, rng, out_dir, events, writer,
                            dp_writer if args.dataplane_check else None)
                f.flush()
        except KeyboardInterrupt:
            interrupted = True
            print("\nInterrupted - sessions finished so far are saved.")
        except NetworkDown as e:
            interrupted = True
            print(f"\nSTOPPED: {e}.\nThe controller has probably stalled. Restart controller, "
                  "topology and Suricata, then run again. Sessions finished so far are saved.")
        finally:
            write_current_run({"run_id": "adhoc", "policy": settings.POLICY_MODE,
                               "attack": "unknown", "enforce": True})
            subprocess.run(["pkill", "-f", f"http.server {HTTP_PORT}"], capture_output=True)
    for p in (sched_path, out_dir / "manifest.json", dp_path, out_dir):
        chown_to_user(p)
    print(f"\n{'Partial' if interrupted else 'Done'}: {sched_path}")
    print("Copy for the team:  cp -r", out_dir, "/media/sf_sdn-share/captures/")


if __name__ == "__main__":
    main()
