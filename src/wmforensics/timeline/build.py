"""Merge evidence records into one UTC timeline and corroborate messages with OS activity.

Input: JSONL files written by ``wmforensics parse`` (WhatsApp messages, history, Prefetch, EVTX).
Output: a time-sorted list of :class:`TimelineEvent` (one line per record; message keys collapsed
to their first appearance unless ``all_versions``), and per-message correlation results.

Correlation rule (IMPLEMENTATION_PLAN 3.6, adapted to the lab data). Process-end events (4689) are
usually not audited, so an app's *activity spans* are built from its process starts (EVTX 4688 and
Prefetch run times): consecutive starts no more than ``span_gap_s`` apart, never across a boot or
shutdown. Browsers start renderer/utility processes all the time while they run, so the spans follow
the real sessions closely. A message record from app X is *corroborated* when its time falls inside
one of X's spans, widened by ``window_s``. Messages synced from the phone's older history fall
outside every span, which is expected and tells them apart from messages exchanged on this machine.
Clock changes (4616 / Kernel-General 1) within ``window_s`` are flagged.
No message content is read.
"""
from __future__ import annotations

import bisect
import csv
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any, Iterable, Sequence

APP_PROCESSES: dict[str, tuple[str, ...]] = {
    "chrome": ("chrome.exe",),
    "edge": ("msedge.exe",),
    "brave": ("brave.exe",),
    "firefox": ("firefox.exe",),
    "whatsapp_desktop": ("whatsapp.root.exe", "whatsapp.exe", "msedgewebview2.exe"),
}


@dataclass
class TimelineEvent:
    time_utc: str
    time_local: str
    source: str          # whatsapp / history / prefetch / evtx / other
    app: str
    event: str
    detail: str
    record_state: str
    artifact_id: str
    source_path: str


def load_jsonl(paths: Iterable[str | Path]) -> list[dict[str, Any]]:
    out = []
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            out.extend(json.loads(line) for line in fh if line.strip())
    return out


def _ts(r: dict[str, Any]) -> datetime | None:
    v = r.get("timestamp_utc")
    return datetime.fromisoformat(v) if v else None


def _app(r: dict[str, Any]) -> str:
    return r.get("browser") or r.get("app") or ""


def describe(r: dict[str, Any]) -> tuple[str, str, str]:
    """``(source, event, detail)`` for a record, without message content."""
    e = r.get("extra") or {}
    kind = r.get("artifact_type")
    if kind == "message":
        direction = "sent" if e.get("from_me") else "received"
        flags = ",".join(e.get("lifecycle") or [])
        detail = f"{e.get('msg_type')} {direction} key=...{str(e.get('msg_key', ''))[-8:]}"
        if flags:
            detail += f" [{flags}]"
        if e.get("edit_time_utc"):
            detail += f" edited@{e['edit_time_utc'][11:19]}Z"
        return "whatsapp", "message", detail
    if kind == "os_event":
        src = e.get("source", "os")
        name = e.get("event", "")
        detail = e.get("process") or ""
        if name in ("logon", "logoff", "logoff_user"):
            detail = f"{e.get('TargetUserName', '')} type={e.get('LogonType', '')}".strip()
        if name == "clock_changed":
            detail = f"{e.get('PreviousTime') or e.get('OldTime', '')} -> {e.get('NewTime', '')}"
        if src == "prefetch":
            detail = f"{detail} run[{e.get('run_index')}] of {e.get('run_count')}"
        return src, name, detail
    if kind == "app_event":
        key = str(e.get("msg_key") or "")
        return "whatsapp", str(e.get("action") or "app_event"), f"key=...{key[-8:]}" if key else ""
    if kind == "history":
        return "history", "visit", (r.get("content_preview") or e.get("url") or "")[:120]
    return kind or "other", kind or "", ""


def build_timeline(records: Sequence[dict[str, Any]], tz: tzinfo = timezone.utc, *,
                   all_versions: bool = False, start: datetime | None = None,
                   end: datetime | None = None) -> list[TimelineEvent]:
    seen_keys: set[tuple[str, str]] = set()
    out: list[tuple[datetime, TimelineEvent]] = []
    for r in sorted(records, key=lambda x: (x.get("timestamp_utc") or "", x.get("artifact_id", ""))):
        t = _ts(r)
        if t is None or (start and t < start) or (end and t > end):
            continue
        if r.get("artifact_type") == "message" and not all_versions:
            k = (_app(r), str((r.get("extra") or {}).get("msg_key")))
            if k in seen_keys:
                continue
            seen_keys.add(k)
        source, event, detail = describe(r)
        state = (r.get("extra") or {}).get("leveldb_state") or r.get("record_state") or ""
        out.append((t, TimelineEvent(t.isoformat(), t.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S"), source,
                                     _app(r), event, detail, state, r.get("artifact_id", ""),
                                     r.get("source_path", ""))))
    return [e for _, e in out]


def write_timeline_csv(events: Sequence[TimelineEvent], path: str | Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(TimelineEvent.__dataclass_fields__))
        w.writeheader()
        w.writerows(asdict(e) for e in events)


BOUNDARY_EVENTS = {"os_start", "os_stop", "shutdown_initiated", "audit_shutdown", "audit_startup",
                   "eventlog_started", "eventlog_stopped", "unexpected_shutdown"}


@dataclass
class Correlation:
    app: str
    msg_key: str
    time_utc: str
    corroborated: bool
    span_start_utc: str | None
    span_end_utc: str | None
    nearest_process_start_s: float | None
    evidence: str
    clock_change_nearby: bool


def activity_spans(starts: Sequence[datetime], boundaries: Sequence[datetime],
                   span_gap_s: float = 3600.0) -> list[tuple[datetime, datetime]]:
    """Group sorted process-start times into spans (gap <= span_gap_s, no boundary in between)."""
    spans: list[list[datetime]] = []
    bounds = sorted(boundaries)
    for t in sorted(starts):
        if spans:
            last = spans[-1][1]
            i = bisect.bisect_right(bounds, last)
            crossed = i < len(bounds) and bounds[i] <= t
            if not crossed and (t - last).total_seconds() <= span_gap_s:
                spans[-1][1] = t
                continue
        spans.append([t, t])
    return [(a, b) for a, b in spans]


def correlate(records: Sequence[dict[str, Any]], window_s: float = 300.0,
              span_gap_s: float = 3600.0) -> list[Correlation]:
    """Corroborate each WhatsApp message key with an activity span of its app."""
    starts: dict[str, list[tuple[datetime, str]]] = {}
    clock: list[datetime] = []
    bounds: list[datetime] = []
    for r in records:
        if r.get("artifact_type") != "os_event":
            continue
        e = r.get("extra") or {}
        t = _ts(r)
        if t is None:
            continue
        if e.get("event") in ("process_start", "process_run") and e.get("process"):
            starts.setdefault(e["process"].lower(), []).append((t, e.get("source", "")))
        elif e.get("event") == "clock_changed":
            clock.append(t)
        elif e.get("event") in BOUNDARY_EVENTS:
            bounds.append(t)
    for v in starts.values():
        v.sort()
    clock.sort()
    spans: dict[str, list[tuple[datetime, datetime]]] = {}
    for app, procs in APP_PROCESSES.items():
        spans[app] = activity_spans([t for p in procs for t, _ in starts.get(p, [])], bounds, span_gap_s)
    first: dict[tuple[str, str], dict[str, Any]] = {}
    for r in records:
        if r.get("artifact_type") == "message" and _ts(r):
            k = (_app(r), str((r.get("extra") or {}).get("msg_key")))
            if k not in first or _ts(r) < _ts(first[k]):
                first[k] = r
    window = timedelta(seconds=window_s)
    out = []
    for (app, key), r in sorted(first.items(), key=lambda kv: (kv[1]["timestamp_utc"], kv[0])):
        t = _ts(r)
        best: tuple[float, str] | None = None
        for proc in APP_PROCESSES.get(app, ()):
            lst = starts.get(proc, [])
            i = bisect.bisect_left(lst, (t, ""))
            for j in (i - 1, i):
                if 0 <= j < len(lst):
                    gap = abs((lst[j][0] - t).total_seconds())
                    if best is None or gap < best[0]:
                        best = (gap, f"{lst[j][1]}:{proc}")
        span = next(((a, b) for a, b in spans.get(app, []) if a - window <= t <= b + window), None)
        i = bisect.bisect_left(clock, t - window)
        clock_near = i < len(clock) and clock[i] <= t + window
        out.append(Correlation(app, key, t.isoformat(), span is not None,
                               span[0].isoformat() if span else None, span[1].isoformat() if span else None,
                               best[0] if best else None, best[1] if best else "", clock_near))
    return out


def correlation_summary(results: Sequence[Correlation]) -> dict[str, dict[str, Any]]:
    by: dict[str, dict[str, Any]] = {}
    for c in results:
        s = by.setdefault(c.app, {"messages": 0, "corroborated": 0, "clock_flags": 0, "gaps": []})
        s["messages"] += 1
        s["corroborated"] += c.corroborated
        s["clock_flags"] += c.clock_change_nearby
        if c.nearest_process_start_s is not None:
            s["gaps"].append(c.nearest_process_start_s)
    for s in by.values():
        g = sorted(s.pop("gaps"))
        s["rate"] = s["corroborated"] / s["messages"] if s["messages"] else None
        s["median_gap_s"] = g[len(g) // 2] if g else None
    return by
