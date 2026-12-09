"""Draw the paper figures from analysis outputs (no message content is read or plotted).

Figures:
  fig_recovery.pdf  recovery per client and run (ARR, deleted originals, pre-edit bodies), k/n labels
  fig_survival.pdf  items still recoverable at each time-decay phase, one panel per client
  fig_timeline.pdf  activity spans, process starts and WhatsApp message times per application

Usage (paths are examples; evidence and results stay outside the repository):
  python tools/paper/make_figures.py --out internal/paper/figs \
      --recovery C:/wmf/work/R2_items.csv C:/wmf/work/R3_items.csv C:/wmf/work/R4_items.csv \
      --recovery-phases R2 R3 T0 \
      --survival C:/wmf/work/R4_items.csv \
      --timeline-records C:/wmf/work/analysis/R4-T0/records \
      --timeline-start "2026-12-08 18:15" --timeline-end "2026-12-08 23:25" --tz +05:30
"""
from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.dates as mdates  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
import matplotlib.ticker  # noqa: E402

from wmforensics.eval.score import parse_tz  # noqa: E402
from wmforensics.timeline.build import (  # noqa: E402
    APP_PROCESSES, BOUNDARY_EVENTS, activity_spans, correlate, load_jsonl)

# Validated categorical slots (light surface); contrast < 3:1 is relieved by k/n labels and hatching.
METRIC_COLORS = {"arr": "#257de0", "deleted": "#f47230", "pre_edit": "#00b894"}
METRIC_HATCH = {"arr": "", "deleted": "////", "pre_edit": "...."}
METRIC_LABEL = {"arr": "Items present", "deleted": "Deleted originals", "pre_edit": "Pre-edit bodies"}
INK, INK2, GRID = "#1f1f1f", "#5f5f5f", "#e3e3e3"
CLIENTS = ["chrome", "edge", "brave", "firefox", "whatsapp_desktop"]
CLIENT_LABEL = {"chrome": "Chrome", "edge": "Edge", "brave": "Brave", "firefox": "Firefox",
                "whatsapp_desktop": "WA Desktop"}
PHASE_LABEL = {"T0": "0", "T1H": "1", "T24H": "24"}  # hours after the T0 collection
DELETE_ACTIONS = ("delete_everyone", "delete_me")
PREVIEW = False


def _style() -> None:
    plt.rcParams.update({
        "font.family": "serif", "font.size": 7.5, "axes.titlesize": 7.5, "axes.labelsize": 7.5,
        "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7,
        "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2, "ytick.color": INK2,
        "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": 0.6,
        "xtick.major.width": 0.6, "ytick.major.width": 0.6, "pdf.fonttype": 42,
    })


def _true(v: str) -> bool:
    return str(v).strip().lower() == "true"


def load_items(paths: list[str]) -> dict[str, list[dict[str, str]]]:
    """Rows of score item CSVs grouped by run label (``client@phase``)."""
    runs: dict[str, list[dict[str, str]]] = defaultdict(list)
    for p in paths:
        with open(p, encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                runs[row["run"]].append(row)
    return runs


def counts(rows: list[dict[str, str]]) -> dict[str, tuple[int, int]]:
    """(recovered, total) for each metric, using the same definitions as ``eval.score``."""
    dele = [r for r in rows if r["action"] in DELETE_ACTIONS]
    edit = [r for r in rows if r["action"] == "edit"]
    return {"arr": (sum(_true(r["present"]) for r in rows), len(rows)),
            "deleted": (sum(_true(r["original_recovered"]) for r in dele), len(dele)),
            "pre_edit": (sum(_true(r["pre_edit_recovered"]) for r in edit), len(edit))}


def fig_recovery(runs: dict[str, list[dict[str, str]]], phases: list[str], out: Path) -> None:
    labels = [f"{c}@{p}" for p in phases for c in CLIENTS if f"{c}@{p}" in runs]
    metrics = list(METRIC_COLORS)
    h, gap = 0.26, 0.02
    fig, ax = plt.subplots(figsize=(3.45, 0.42 * len(labels) + 0.75))
    for gi, lab in enumerate(labels):
        c = counts(runs[lab])
        for mi, m in enumerate(metrics):
            y = gi + (mi - 1) * (h + gap)
            k, n = c[m]
            if n == 0:
                ax.text(1, y, "n/a", va="center", ha="left", color=INK2, fontsize=6.5)
                continue
            ax.barh(y, 100 * k / n, height=h, color=METRIC_COLORS[m], hatch=METRIC_HATCH[m],
                    edgecolor="white", linewidth=0.5, label=METRIC_LABEL[m] if gi == 0 else None)
            ax.text(100 * k / n + 1.5, y, f"{k}/{n}", va="center", ha="left", color=INK, fontsize=6.5)
    ax.set_yticks(range(len(labels)))
    ax.set_yticklabels([f"{CLIENT_LABEL[x.split('@')[0]]} ({'R4' if x.endswith('@T0') else x.split('@')[1]})" for x in labels])
    ax.invert_yaxis()
    ax.set_xlim(0, 118)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.set_xlabel("Recovered (%)")
    ax.xaxis.grid(True, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.legend(loc="lower center", bbox_to_anchor=(0.45, 1.0), ncol=3, frameon=False,
              handlelength=1.2, columnspacing=0.9)
    fig.tight_layout(pad=0.3)
    fig.savefig(out, bbox_inches="tight", pad_inches=0.02)
    if PREVIEW:
        fig.savefig(out.with_suffix(".png"), dpi=200, bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


def fig_survival(runs: dict[str, list[dict[str, str]]], out: Path) -> None:
    by_client: dict[str, dict[str, list[dict[str, str]]]] = defaultdict(dict)
    for lab, rows in runs.items():
        client, phase = lab.split("@", 1)
        by_client[client][phase] = rows
    order = [p for p in PHASE_LABEL if any(p in v for v in by_client.values())]
    clients = [c for c in CLIENTS if c in by_client]
    fig, axes = plt.subplots(1, len(clients), figsize=(3.45, 1.55), sharey=True)
    axes = list(axes) if len(clients) > 1 else [axes]
    markers = {"arr": "o", "deleted": "s", "pre_edit": "^"}
    ymax = 0
    for ax, client in zip(axes, clients):
        xs = [i for i, p in enumerate(order) if p in by_client[client]]
        per = [counts(by_client[client][order[i]]) for i in xs]
        for m in METRIC_COLORS:
            if all(c[m][1] == 0 for c in per):
                continue
            ys = [c[m][0] for c in per]
            ymax = max(ymax, max(c[m][1] for c in per))
            ax.plot(xs, ys, color=METRIC_COLORS[m], linewidth=1.5, marker=markers[m], markersize=4,
                    markeredgecolor="white", markeredgewidth=0.6, label=METRIC_LABEL[m])
        ax.set_title(CLIENT_LABEL[client], color=INK)
        ax.set_xticks(range(len(order)))
        ax.set_xticklabels([PHASE_LABEL[p] for p in order], rotation=0)
        ax.set_xlim(-0.4, len(order) - 0.6)
        ax.yaxis.grid(True, color=GRID, linewidth=0.5)
        ax.set_axisbelow(True)
    axes[0].set_ylabel("Items recoverable")
    axes[0].set_ylim(-0.4, ymax + 0.8)
    axes[0].yaxis.set_major_locator(matplotlib.ticker.MaxNLocator(integer=True))
    handles, names = [], []
    for ax in axes:
        for hd, nm in zip(*ax.get_legend_handles_labels()):
            if nm not in names:
                handles.append(hd)
                names.append(nm)
    fig.legend(handles, names, loc="upper center", ncol=3, frameon=False, handlelength=1.6,
               columnspacing=0.9, bbox_to_anchor=(0.5, 1.02))
    fig.supxlabel("Hours after first collection (T0)", fontsize=7, color=INK, y=0.0)
    fig.tight_layout(pad=0.3, rect=(0, 0.03, 1, 0.86))
    fig.savefig(out, bbox_inches="tight", pad_inches=0.02)
    if PREVIEW:
        fig.savefig(out.with_suffix(".png"), dpi=200, bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


def fig_timeline(records_dir: str, start: str, end: str, tz: str, out: Path) -> None:
    zone = parse_tz(tz)
    t0 = datetime.fromisoformat(start).replace(tzinfo=zone)
    t1 = datetime.fromisoformat(end).replace(tzinfo=zone)
    recs = load_jsonl(sorted(Path(records_dir).glob("*.jsonl")))
    starts: dict[str, list[datetime]] = defaultdict(list)
    bounds: list[datetime] = []
    for r in recs:
        if r.get("artifact_type") != "os_event" or not r.get("timestamp_utc"):
            continue
        e = r.get("extra") or {}
        t = datetime.fromisoformat(r["timestamp_utc"])
        if e.get("event") in ("process_start", "process_run") and e.get("process"):
            starts[e["process"].lower()].append(t)
        elif e.get("event") in BOUNDARY_EVENTS:
            bounds.append(t)
    corr = correlate(recs)
    apps = [a for a in CLIENTS if any(c.app == a for c in corr)]
    fig, ax = plt.subplots(figsize=(7.1, 0.42 * len(apps) + 0.75))
    for i, app in enumerate(apps):
        procs = APP_PROCESSES.get(app, ())
        st = sorted(t for p in procs for t in starts.get(p, []))
        for a, b in activity_spans(st, bounds):
            if b < t0 or a > t1:
                continue
            b = max(b, a + timedelta(minutes=1))  # keep single-start spans visible
            ax.barh(i, (b - a).total_seconds() / 86400, left=mdates.date2num(a), height=0.5,
                    color="#cce3fd", edgecolor="#84b9f3", linewidth=0.5)
        win = [t for t in st if t0 <= t <= t1]
        ax.vlines([mdates.date2num(t) for t in win], i - 0.25, i + 0.25, color=INK2, linewidth=0.4)
        for ok in (True, False):
            ts = [datetime.fromisoformat(c.time_utc) for c in corr
                  if c.app == app and c.corroborated == ok]
            ts = [t for t in ts if t0 <= t <= t1]
            if ts:
                ax.plot([mdates.date2num(t) for t in ts], [i] * len(ts), linestyle="none", marker="o",
                        markersize=4.5, markeredgewidth=1.0, markeredgecolor="#1757ac",
                        markerfacecolor="#257de0" if ok else "white")
    ax.set_yticks(range(len(apps)))
    ax.set_yticklabels([CLIENT_LABEL[a] for a in apps])
    ax.invert_yaxis()
    ax.set_ylim(len(apps) - 0.4, -0.6)
    ax.set_xlim(mdates.date2num(t0), mdates.date2num(t1))
    ax.xaxis.set_major_locator(mdates.MinuteLocator(byminute=[0, 30], tz=zone))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M", tz=zone))
    ax.set_xlabel(f"Local time (UTC{tz}), {t0:%Y-%m-%d}")
    ax.xaxis.grid(True, color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    from matplotlib.lines import Line2D
    from matplotlib.patches import Patch
    legend = [Patch(facecolor="#cce3fd", edgecolor="#84b9f3", label="Activity span (process starts)"),
              Line2D([], [], color=INK2, linewidth=0.8, label="Process start (EVTX/Prefetch)"),
              Line2D([], [], linestyle="none", marker="o", markerfacecolor="#257de0",
                     markeredgecolor="#1757ac", label="Message time, corroborated"),
              Line2D([], [], linestyle="none", marker="o", markerfacecolor="white",
                     markeredgecolor="#1757ac", label="Message time, not corroborated")]
    ax.legend(handles=legend, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2, frameon=False)
    fig.tight_layout(pad=0.3)
    fig.savefig(out, bbox_inches="tight", pad_inches=0.02)
    if PREVIEW:
        fig.savefig(out.with_suffix(".png"), dpi=200, bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="output folder for the PDF figures")
    ap.add_argument("--recovery", nargs="*", default=[], help="score item CSVs (wmforensics score --items-out)")
    ap.add_argument("--recovery-phases", nargs="*", default=[], help="phase labels to show, in order")
    ap.add_argument("--survival", nargs="*", default=[], help="item CSVs of one time-decay series")
    ap.add_argument("--timeline-records", help="folder of record JSONL files (analyze output records/)")
    ap.add_argument("--timeline-start", help="local start, e.g. '2026-12-08 18:15'")
    ap.add_argument("--timeline-end", help="local end")
    ap.add_argument("--tz", default="+05:30")
    ap.add_argument("--png", action="store_true", help="also write PNG previews")
    a = ap.parse_args(argv)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    global PREVIEW
    PREVIEW = a.png
    _style()
    if a.recovery:
        fig_recovery(load_items(a.recovery), a.recovery_phases, out / "fig_recovery.pdf")
        print("written:", out / "fig_recovery.pdf")
    if a.survival:
        fig_survival(load_items(a.survival), out / "fig_survival.pdf")
        print("written:", out / "fig_survival.pdf")
    if a.timeline_records:
        fig_timeline(a.timeline_records, a.timeline_start, a.timeline_end, a.tz, out / "fig_timeline.pdf")
        print("written:", out / "fig_timeline.pdf")


if __name__ == "__main__":
    main()
