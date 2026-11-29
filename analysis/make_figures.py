#!/usr/bin/env python3
"""
Paper figures (PDF for LaTeX + PNG preview).

  python analysis/make_figures.py --sig <signature sessions.csv> --ml <ml sessions.csv>
         [--ml-live <live sessions.csv>] --bench <bench.csv> --curve <live_ml_results.json>
         --out <dir>
"""
import argparse
import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt                      # noqa: E402
from matplotlib.patches import FancyBboxPatch        # noqa: E402

BLUE, ORANGE, AQUA, GREY = "#257de0", "#f47230", "#00b894", "#6b6b6b"
plt.rcParams.update({"font.family": "serif", "font.size": 8, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.edgecolor": "#888888",
                     "axes.linewidth": 0.6, "xtick.color": "#444444", "ytick.color": "#444444",
                     "grid.color": "#dddddd", "grid.linewidth": 0.5, "legend.frameon": False,
                     "pdf.fonttype": 42})
W = 3.45  # IEEE column width, inches


def fnum(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def save(fig, out, name):
    fig.savefig(out / f"{name}.pdf", bbox_inches="tight")
    fig.savefig(out / f"{name}.png", dpi=220, bbox_inches="tight")
    plt.close(fig)


def label_of(scenario, variant):
    if scenario not in ("icmp_flood", "syn_flood", "port_scan", "slow_scan"):
        return None
    if scenario == "icmp_flood":
        return "ICMP flood"
    if scenario == "syn_flood":
        return "SYN flood"
    if scenario == "slow_scan" or "T2" in (variant or ""):
        return "Slow scan (T2)"
    return "Fast scan"


def fig_detection(sig_csv, ml_csv, live_csv, out):
    rows = ["ICMP flood", "SYN flood", "Fast scan", "Slow scan (T2)"]
    series = [("Signature (live)", BLUE, "o", sig_csv, "t_decision_from_first_pkt_s", "detected"),
              ("Flow RF (offline replay)", ORANGE, "s", ml_csv, "t_detect_s", "detected")]
    if live_csv:
        series.append(("Flow RF (live)", AQUA, "^", live_csv, "t_decision_from_first_pkt_s",
                       "detected"))
    fig, ax = plt.subplots(figsize=(W, 2.1))
    n = len(series)
    for si, (name, color, mk, path, tcol, dcol) in enumerate(series):
        data = defaultdict(list)
        missed = defaultdict(int)
        for r in csv.DictReader(open(path)):
            lab = label_of(r["scenario"], r.get("variant", ""))
            if lab not in rows:
                continue
            t = fnum(r.get(tcol))
            if r.get(dcol) in ("True", "true", "1") and t is not None:
                data[lab].append(t)
            elif r.get(dcol) in ("False", "false", "0"):
                missed[lab] += 1
        for yi, lab in enumerate(rows):
            y = yi + (si - (n - 1) / 2) * 0.22
            xs = sorted(data.get(lab, []))
            jit = [((i % 3) - 1) * 0.05 for i in range(len(xs))]
            ax.scatter(xs, [y + j for j in jit], s=10, marker=mk, color=color, alpha=0.75,
                       linewidths=0, label=name if yi == 0 else None, zorder=3)
            if missed.get(lab):
                ax.text(28, y, f"{missed[lab]} missed", color=color, va="center",
                        ha="right", fontsize=6.5)
    ax.set_yticks(range(len(rows)), rows)
    ax.invert_yaxis()
    ax.set_xscale("log")
    ax.set_xlim(0.03, 32)
    ax.set_xticks([0.03, 0.1, 0.3, 1, 3, 10, 30], ["0.03", "0.1", "0.3", "1", "3", "10", "30"])
    ax.set_xlabel("Time from first attack packet to block decision (s)")
    ax.grid(axis="x")
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=n, fontsize=6.5,
              handletextpad=0.2, columnspacing=0.8)
    save(fig, out, "fig_detection_times")


def fig_bench(bench_csv, out):
    rows = list(csv.DictReader(open(bench_csv)))
    xs = [int(r["switches"]) for r in rows]
    med = [float(r["median_ms"]) for r in rows]
    mx = [float(r["max_ms"]) for r in rows]
    fig, ax = plt.subplots(figsize=(W, 1.6))
    ax.plot(xs, med, color=BLUE, lw=1.5, marker="o", ms=4, label="median", zorder=3)
    ax.plot(xs, mx, color=BLUE, lw=1, ls="--", marker="o", ms=3, mfc="white", label="max")
    for x, y in zip(xs, med):
        ax.annotate(f"{y:.0f}", (x, y), textcoords="offset points", xytext=(0, -10),
                    ha="center", fontsize=6.5, color="#333333")
    ax.set_xlabel("Connected OpenFlow switches")
    ax.set_ylabel("Decision to all rules\nconfirmed (ms)")
    ax.set_xlim(0, max(xs) * 1.05)
    ax.set_ylim(0, max(mx) * 1.15)
    ax.grid(axis="y")
    ax.legend(loc="upper left", fontsize=6.5)
    save(fig, out, "fig_block_scaling")


def fig_curve(results_json, out):
    R = json.load(open(results_json))
    by_k = defaultdict(list)
    for r in R["C_learning_curve"]:
        if "skipped" in r:
            continue
        d, n = map(int, r["attack_sessions_detected"].split("/"))
        by_k[r["k"]].append((d / n, r["sessions_with_false_isolation"] / r["n_sessions"]))
    ks = sorted(by_k)
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(W, 1.5))
    for ax, idx, title in ((a1, 0, "Attack sessions blocked"),
                           (a2, 1, "Sessions with a benign host blocked")):
        med = [statistics.median(v[idx] for v in by_k[k]) * 100 for k in ks]
        lo = [min(v[idx] for v in by_k[k]) * 100 for k in ks]
        hi = [max(v[idx] for v in by_k[k]) * 100 for k in ks]
        ax.fill_between(ks, lo, hi, color=BLUE, alpha=0.15, linewidth=0)
        ax.plot(ks, med, color=BLUE, lw=1.5, marker="o", ms=3)
        ax.set_xscale("log", base=2)
        ax.set_xticks(ks, [str(k) for k in ks])
        ax.set_ylim(-3, 103)
        ax.set_title(title, fontsize=7.5)
        ax.set_xlabel("Training sessions")
        ax.grid(axis="y")
    a1.set_ylabel("% (median, min-max)")
    fig.tight_layout(w_pad=1.2)
    save(fig, out, "fig_learning_curve")


def box(ax, x, y, w, h, text, fc="#ffffff", ec="#555555", fs=6.5, bold=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.01,rounding_size=0.015",
                                fc=fc, ec=ec, lw=0.7))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs,
            fontweight="bold" if bold else "normal", linespacing=1.15)


def arrow(ax, x0, y0, x1, y1, color="#333333", ls="-", text=None, tx=0, ty=0.012):
    ax.annotate("", xy=(x1, y1), xytext=(x0, y0),
                arrowprops=dict(arrowstyle="-|>", color=color, lw=0.8, ls=ls,
                                mutation_scale=7, shrinkA=0, shrinkB=0))
    if text:
        ax.text((x0 + x1) / 2 + tx, (y0 + y1) / 2 + ty, text, fontsize=5.6, color=color,
                ha="center", va="bottom")


def fig_architecture(out):
    fig, ax = plt.subplots(figsize=(7.1, 2.5))
    ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")
    data, ctrl, ev = "#333333", BLUE, ORANGE
    box(ax, 0.0, 0.62, 0.125, 0.28, "Traffic generation\n(experiment driver,\nNode-RED dashboard)\nbenign IoT + attacks",
        fc="#f4f4f4", ec="#999999", fs=5.4)
    box(ax, 0.155, 0.50, 0.285, 0.46, "", fc="#fbfbfb", ec="#bbbbbb")
    ax.text(0.2975, 0.925, "Mininet data plane", ha="center", fontsize=6.3, color="#555555")
    box(ax, 0.165, 0.54, 0.105, 0.33, "IoT hosts\nh1 ... hN\nVLAN 1 / 2", fs=5.6)
    box(ax, 0.30, 0.54, 0.13, 0.14, "Access OVS\ns2-s5", fs=5.6)
    box(ax, 0.30, 0.74, 0.13, 0.14, "Core OVS s1\n(mirror port)", fs=5.6)
    arrow(ax, 0.125, 0.76, 0.165, 0.76, data)
    arrow(ax, 0.27, 0.61, 0.30, 0.61, data)
    arrow(ax, 0.365, 0.68, 0.365, 0.74, data)
    box(ax, 0.50, 0.76, 0.13, 0.17, "Suricata IDS\nrules + approved\nSID allow-list", fs=5.6)
    box(ax, 0.50, 0.52, 0.13, 0.17, "Flow sensor\nCICFlowMeter,\nflow out after 1 s idle", fs=5.6)
    arrow(ax, 0.43, 0.83, 0.50, 0.845, data)
    arrow(ax, 0.43, 0.79, 0.50, 0.60, data)
    ax.text(0.465, 0.855, "mirror", fontsize=5.4, ha="center", color=data)
    box(ax, 0.68, 0.36, 0.315, 0.60, "", fc="#f3f8fe", ec=ctrl)
    ax.text(0.8375, 0.925, "Ryu controller", ha="center", fontsize=6.3, color=ctrl)
    box(ax, 0.69, 0.75, 0.135, 0.14, "Signature path\napproved SIDs only", fs=5.4)
    box(ax, 0.69, 0.54, 0.135, 0.16, "Flow RF\nP(attack) >= 0.6\n3 in 10 s per source", fs=5.4)
    box(ax, 0.84, 0.54, 0.145, 0.35, "Decision\nscope (src, dst, proto)\npolicy cookie\ntimeout 120 s,\nx2 per repeat, <= 900 s\nreply-direction\nsuppression", fs=5.2)
    box(ax, 0.69, 0.39, 0.295, 0.10, "FlowMod + barrier on every switch\n-> block_verified; expiry, release, reconcile", fs=5.2)
    arrow(ax, 0.63, 0.845, 0.69, 0.82, ev)
    ax.text(0.66, 0.86, "alerts", fontsize=5.4, ha="center", color=ev)
    arrow(ax, 0.63, 0.605, 0.69, 0.62, ev)
    ax.text(0.66, 0.64, "flows", fontsize=5.4, ha="center", color=ev)
    arrow(ax, 0.825, 0.82, 0.84, 0.79, ctrl)
    arrow(ax, 0.825, 0.62, 0.84, 0.65, ctrl)
    arrow(ax, 0.9125, 0.54, 0.9125, 0.49, ctrl)
    ax.annotate("", xy=(0.365, 0.54), xytext=(0.69, 0.42),
                arrowprops=dict(arrowstyle="-|>", color=ctrl, lw=0.8, ls="--",
                                connectionstyle="arc3,rad=-0.2", mutation_scale=7))
    ax.text(0.53, 0.40, "OpenFlow 1.3: scoped drop rules", fontsize=5.6, color=ctrl,
            ha="center")
    box(ax, 0.36, 0.03, 0.27, 0.20, "Offline: labelled sessions (schedule.csv),\nreplayed through the sensor code;\nRF training; InSDN cross-dataset test",
        fc="#ffffff", ec="#999999", fs=5.4)
    box(ax, 0.68, 0.03, 0.315, 0.20, "Event log per run: alert, ml_positive, ml_trigger,\ndecision, flowmod_sent, barrier_ack,\nblock_verified, release",
        fc="#ffffff", ec="#999999", fs=5.4)
    ax.annotate("", xy=(0.69, 0.56), xytext=(0.63, 0.20),
                arrowprops=dict(arrowstyle="-|>", color="#999999", lw=0.8, ls=":",
                                connectionstyle="arc3,rad=0.25", mutation_scale=7))
    ax.text(0.645, 0.33, "model", fontsize=5.4, color="#777777")
    arrow(ax, 0.8375, 0.39, 0.8375, 0.23, "#999999", ls=":")
    ax.plot([], [], color=data, lw=0.8, label="traffic / mirror")
    ax.plot([], [], color=ev, lw=0.8, label="evidence")
    ax.plot([], [], color=ctrl, lw=0.8, ls="--", label="control")
    ax.plot([], [], color="#999999", lw=0.8, ls=":", label="offline / logging")
    ax.legend(loc="lower left", bbox_to_anchor=(0.0, 0.02), fontsize=5.8)
    save(fig, out, "fig1_architecture")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sig"); ap.add_argument("--ml"); ap.add_argument("--ml-live")
    ap.add_argument("--bench"); ap.add_argument("--curve"); ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    fig_architecture(out)
    if a.sig and a.ml:
        fig_detection(a.sig, a.ml, a.ml_live, out)
    if a.bench:
        fig_bench(a.bench, out)
    if a.curve:
        fig_curve(a.curve, out)


if __name__ == "__main__":
    main()
