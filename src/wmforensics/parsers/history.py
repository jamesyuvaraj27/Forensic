"""Browser history: Chromium ``History`` and Firefox ``places.sqlite``, one record per visit.

Both databases are read from a temporary working copy (with their -wal/-journal), so
the evidence is never opened by SQLite directly (PRECAUTIONS §3).

Scope: live rows only. Carving deleted rows from SQLite free pages is a later step.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from wmforensics.core.models import ArtifactType, EvidenceRecord, RecordState
from wmforensics.parsers.base import (
    ParseContext,
    SourceHasher,
    build_record,
    preview,
    sqlite_working_copy,
    unix_us_to_utc,
    webkit_to_utc,
)

EXTRACTOR = "wmforensics.history"

# Chromium ui/base/page_transition_types.h (core type = low byte)
_CHROMIUM_TRANSITIONS = {
    0: "link", 1: "typed", 2: "auto_bookmark", 3: "auto_subframe", 4: "manual_subframe",
    5: "generated", 6: "auto_toplevel", 7: "form_submit", 8: "reload", 9: "keyword",
    10: "keyword_generated",
}
# Firefox nsINavHistoryService TRANSITION_*
_FIREFOX_TRANSITIONS = {
    1: "link", 2: "typed", 3: "bookmark", 4: "embed", 5: "redirect_permanent",
    6: "redirect_temporary", 7: "download", 8: "framed_link", 9: "reload",
}


@dataclass(frozen=True)
class HistoryVisit:
    engine: str               # "chromium" | "gecko"
    visit_id: int
    url: str
    title: str | None
    visit_time_utc: datetime | None
    transition: str | None
    from_visit: int | None
    url_visit_count: int | None


@dataclass
class HistoryScan:
    path: Path
    engine: str
    visits: list[HistoryVisit]
    side_files: dict[str, Any]


def detect_engine(path: Path) -> str:
    name = path.name.lower()
    if name == "places.sqlite":
        return "gecko"
    if name == "history":
        return "chromium"
    raise ValueError(f"not a known history database: {path.name}")


def scan_history(path: str | Path, engine: str | None = None) -> HistoryScan:
    path = Path(path)
    engine = engine or detect_engine(path)
    with sqlite_working_copy(path) as (conn, side):
        if engine == "chromium":
            rows = conn.execute(
                "SELECT v.id, v.visit_time, v.from_visit, v.transition, u.url, u.title, u.visit_count "
                "FROM visits v JOIN urls u ON u.id = v.url ORDER BY v.visit_time, v.id").fetchall()
            visits = [HistoryVisit(
                "chromium", r[0], r[4], r[5] or None, webkit_to_utc(r[1]),
                _CHROMIUM_TRANSITIONS.get((r[3] or 0) & 0xFF, f"type_{(r[3] or 0) & 0xFF}"),
                r[2] or None, r[6]) for r in rows]
        elif engine == "gecko":
            rows = conn.execute(
                "SELECT v.id, v.visit_date, v.from_visit, v.visit_type, p.url, p.title, p.visit_count "
                "FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id "
                "ORDER BY v.visit_date, v.id").fetchall()
            visits = [HistoryVisit(
                "gecko", r[0], r[4], r[5] or None, unix_us_to_utc(r[1]),
                _FIREFOX_TRANSITIONS.get(r[3], f"type_{r[3]}"), r[2] or None, r[6]) for r in rows]
        else:
            raise ValueError(f"unknown engine {engine!r}")
    return HistoryScan(path, engine, visits, side)


def history_records(
    scan: HistoryScan, ctx: ParseContext, hasher: SourceHasher | None = None,
) -> Iterator[EvidenceRecord]:
    hasher = hasher or SourceHasher(ctx.evidence_root)
    for v in scan.visits:
        yield build_record(
            ctx, hasher, scan.path,
            artifact_type=ArtifactType.HISTORY,
            record_state=RecordState.LIVE,
            extractor=EXTRACTOR,
            timestamp_utc=v.visit_time_utc,
            timestamp_source=f"{scan.engine}_history_visit",
            content_preview=preview(v.url),
            extra={
                "engine": v.engine,
                "visit_id": v.visit_id,
                "host": urlsplit(v.url).hostname,
                "title": v.title,
                "transition": v.transition,
                "from_visit": v.from_visit,
                "url_visit_count": v.url_visit_count,
                "wal_present": scan.side_files.get("wal", False),
            },
        )
