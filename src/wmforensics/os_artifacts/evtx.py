"""Windows event logs (.evtx): process starts, logons, boot/shutdown, sleep and clock changes.

Uses ``python-evtx`` (vetted in docs/RESOURCES.md R3). Only the events listed in ``EVENTS`` are
emitted, and process-creation events (4688) only for browser / WhatsApp processes by default, so
the timeline stays focused. Command lines are never exported (they may hold URLs or file names);
only the process image, its parent and the process id are kept.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

from wmforensics.core.models import ArtifactType, EvidenceRecord, RecordState
from wmforensics.parsers.base import ParseContext, SourceHasher, build_record

EXTRACTOR = "wmforensics.os_artifacts.evtx"
DEFAULT_PROCESS_PATTERN = r"\\(chrome|msedge|brave|firefox|whatsapp[^\\.]*(\.root)?|msedgewebview2)\.exe$"
_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

# (provider substring or None, event id) -> event name
EVENTS: dict[tuple[str | None, int], str] = {
    ("Security-Auditing", 4688): "process_start",
    ("Security-Auditing", 4689): "process_end",
    ("Security-Auditing", 4624): "logon",
    ("Security-Auditing", 4634): "logoff",
    ("Security-Auditing", 4647): "logoff_user",
    ("Security-Auditing", 4608): "audit_startup",
    ("Security-Auditing", 4616): "clock_changed",
    ("Eventlog", 1100): "audit_shutdown",
    ("EventLog", 6005): "eventlog_started",
    ("EventLog", 6006): "eventlog_stopped",
    ("EventLog", 6008): "unexpected_shutdown",
    ("User32", 1074): "shutdown_initiated",
    ("Kernel-General", 12): "os_start",
    ("Kernel-General", 13): "os_stop",
    ("Kernel-General", 1): "clock_changed",
    ("Kernel-Power", 42): "sleep",
    ("Power-Troubleshooter", 1): "resume",
}
KEEP_FIELDS = {"process_start": ("NewProcessName", "NewProcessId", "ParentProcessName", "SubjectUserName"),
               "process_end": ("ProcessName", "ProcessId", "SubjectUserName"),
               "logon": ("TargetUserName", "LogonType", "TargetLogonId"),
               "logoff": ("TargetUserName", "LogonType", "TargetLogonId"),
               "logoff_user": ("TargetUserName", "TargetLogonId"),
               "clock_changed": ("PreviousTime", "NewTime", "OldTime", "ProcessName")}
SKIP_LOGON_USERS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "DWM-1", "DWM-2", "UMFD-0", "UMFD-1", "UMFD-2"}


def parse_event_xml(xml: str) -> dict[str, Any] | None:
    """Parse one event's XML into ``{provider, event_id, time, record_id, data}``."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    system = root.find(f"{_NS}System")
    if system is None:
        return None
    prov = system.find(f"{_NS}Provider")
    eid = system.find(f"{_NS}EventID")
    tc = system.find(f"{_NS}TimeCreated")
    rid = system.find(f"{_NS}EventRecordID")
    if eid is None or tc is None or not (eid.text or "").strip().isdigit():
        return None
    data: dict[str, str] = {}
    for d in root.iter(f"{_NS}Data"):
        name = d.get("Name")
        if name:
            data[name] = d.text or ""
    return {"provider": prov.get("Name", "") if prov is not None else "",
            "event_id": int(eid.text.strip()),
            "time": _parse_time(tc.get("SystemTime", "")),
            "record_id": int(rid.text) if rid is not None and (rid.text or "").isdigit() else None,
            "data": data}


def _parse_time(value: str) -> datetime | None:
    if not value:
        return None
    v = value.strip().replace("Z", "+00:00")
    m = re.match(r"(.*\.\d{6})\d*(\+00:00)?$", v)       # evtx may carry 7 fractional digits
    if m:
        v = m.group(1) + "+00:00"
    try:
        t = datetime.fromisoformat(v)
    except ValueError:
        return None
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t.astimezone(timezone.utc)


def classify(event: dict[str, Any], process_rx: re.Pattern[str] | None) -> str | None:
    """Return the event name if the event is kept, else ``None``."""
    name = None
    for (prov, eid), n in EVENTS.items():
        if eid == event["event_id"] and (prov is None or prov.lower() in event["provider"].lower()):
            name = n
            break
    if name is None:
        return None
    data = event["data"]
    if name in ("process_start", "process_end") and process_rx is not None:
        image = data.get("NewProcessName") or data.get("ProcessName") or ""
        if not process_rx.search(image):
            return None
    if name in ("logon", "logoff", "logoff_user") and data.get("TargetUserName", "").upper() in SKIP_LOGON_USERS:
        return None
    return name


def event_records(events: Iterable[tuple[str | Path, dict[str, Any]]], ctx: ParseContext,
                  hasher: SourceHasher | None = None, *,
                  process_pattern: str | None = DEFAULT_PROCESS_PATTERN) -> Iterator[EvidenceRecord]:
    hasher = hasher or SourceHasher(ctx.evidence_root)
    rx = re.compile(process_pattern, re.I) if process_pattern else None
    for source, ev in events:
        name = classify(ev, rx)
        if name is None or ev["time"] is None:
            continue
        extra: dict[str, Any] = {"source": "evtx", "event": name, "event_id": ev["event_id"],
                                 "provider": ev["provider"], "event_record_id": ev["record_id"],
                                 "channel_file": Path(source).name}
        for k in KEEP_FIELDS.get(name, ()):
            if k in ev["data"]:
                extra[k] = ev["data"][k]
        image = extra.get("NewProcessName") or extra.get("ProcessName")
        if image:
            extra["process"] = image.replace("/", "\\").rsplit("\\", 1)[-1].lower()
        yield build_record(ctx, hasher, source, artifact_type=ArtifactType.OS_EVENT,
                           record_state=RecordState.LIVE, extractor=EXTRACTOR, timestamp_utc=ev["time"],
                           timestamp_source="evtx TimeCreated", extra=extra)


def read_evtx(path: str | Path, damage: list[str] | None = None) -> Iterator[tuple[Path, dict[str, Any]]]:
    """Yield ``(file, event)`` for a .evtx file or every .evtx file in a folder.

    A file python-evtx cannot open is skipped and reported in ``damage``; damaged records inside a
    readable file are skipped one by one.
    """
    from Evtx.Evtx import Evtx      # noqa: PLC0415 (optional dependency)

    p = Path(path)
    for f in (sorted(p.glob("*.evtx")) if p.is_dir() else [p]):
        try:
            with Evtx(str(f)) as log:
                for rec in log.records():
                    try:
                        ev = parse_event_xml(rec.xml())
                    except Exception:          # noqa: BLE001 (one damaged record must not stop the log)
                        ev = None
                    if ev is not None:
                        yield f, ev
        except Exception as exc:               # noqa: BLE001 (unreadable file: report, continue)
            if damage is not None:
                damage.append(f"{f.name}: unreadable ({type(exc).__name__})")


def evtx_records(path: str | Path, ctx: ParseContext, hasher: SourceHasher | None = None, *,
                 process_pattern: str | None = DEFAULT_PROCESS_PATTERN,
                 damage: list[str] | None = None) -> Iterator[EvidenceRecord]:
    return event_records(read_evtx(path, damage), ctx, hasher, process_pattern=process_pattern)
