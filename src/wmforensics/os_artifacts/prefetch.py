"""Windows Prefetch (.pf) parser: executable run count and the last eight run times.

Uses libscca (``pyscca``, vetted in docs/RESOURCES.md R4), which reads the Windows 10/11
compressed (MAM) format. Every run time becomes one ``os_event`` record so that it can be placed
on the timeline. By default only browser / WhatsApp executables are kept (``DEFAULT_PATTERN``).
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from wmforensics.core.models import ArtifactType, EvidenceRecord, RecordState
from wmforensics.parsers.base import ParseContext, SourceHasher, build_record

EXTRACTOR = "wmforensics.os_artifacts.prefetch"
DEFAULT_PATTERN = r"^(chrome|msedge|brave|firefox|whatsapp[^.]*(\.root)?|msedgewebview2)\.exe$"
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def filetime_to_utc(value: int | None) -> datetime | None:
    """FILETIME (100-ns intervals since 1601-01-01 UTC). 0/None means 'not set'."""
    if not value:
        return None
    return _FILETIME_EPOCH + timedelta(microseconds=int(value) // 10)


def read_prefetch(path: str | Path, scca_module: Any = None) -> dict[str, Any]:
    """Return ``{executable, run_count, format_version, run_times}`` for one .pf file."""
    if scca_module is None:
        import pyscca as scca_module          # noqa: PLC0415 (optional native dependency)
    pf = scca_module.file()
    pf.open(os.path.normpath(str(path)))      # libyal rejects forward slashes on Windows
    try:
        times = []
        for i in range(8):
            try:
                t = filetime_to_utc(pf.get_last_run_time_as_integer(i))
            except (IOError, OSError, ValueError):
                t = None
            if t is not None:
                times.append(t)
        return {"executable": pf.executable_filename, "run_count": pf.run_count,
                "format_version": pf.format_version, "run_times": times}
    finally:
        pf.close()


def prefetch_records(path: str | Path, ctx: ParseContext, hasher: SourceHasher | None = None, *,
                     pattern: str | None = DEFAULT_PATTERN, scca_module: Any = None) -> Iterator[EvidenceRecord]:
    """Records for a .pf file or every .pf file in a folder (sorted, read-only)."""
    p = Path(path)
    files = sorted(p.glob("*.pf")) if p.is_dir() else [p]
    hasher = hasher or SourceHasher(ctx.evidence_root)
    rx = re.compile(pattern, re.I) if pattern else None
    for f in files:
        info = read_prefetch(f, scca_module)
        exe = info["executable"] or ""
        if rx and not rx.search(exe):
            continue
        for idx, t in enumerate(info["run_times"]):
            yield build_record(
                ctx, hasher, f, artifact_type=ArtifactType.OS_EVENT, record_state=RecordState.LIVE,
                extractor=EXTRACTOR, timestamp_utc=t, timestamp_source=f"prefetch last run time [{idx}]",
                extra={"source": "prefetch", "event": "process_run", "process": exe.lower(),
                       "run_index": idx, "run_count": info["run_count"],
                       "format_version": info["format_version"], "prefetch_file": f.name})
