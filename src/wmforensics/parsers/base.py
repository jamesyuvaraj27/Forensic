"""Shared helpers for parsers: run context, source hashing, time conversion, JSON-safe values.

Parsers never write to evidence. LevelDB files are opened read-only (``rb``) by
ccl_chromium_reader; SQLite databases are copied to a temporary working copy first
(see :func:`sqlite_working_copy`), so SQLite cannot touch the source or its WAL.
"""

from __future__ import annotations

import base64
import contextlib
import json
import math
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from wmforensics import __version__
from wmforensics.core.hashing import sha256_file
from wmforensics.core.models import ArtifactType, EvidenceRecord, RecordState

EXTRACTOR_VERSION = __version__

_WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

PREVIEW_CHARS = 500
"""Maximum length of ``content_preview``; the full value stays in the parser-level entry."""

MAX_EXTRA_VALUE_CHARS = 32_768
"""Values whose JSON form is longer than this are not copied into ``extra`` (hash + length are)."""


@dataclass(frozen=True)
class ParseContext:
    """Who/what/where for records produced by one parser call."""

    case_id: str
    run_id: str
    evidence_root: Path | None = None   # source paths are stored relative to this folder
    browser: str | None = None
    browser_version: str | None = None
    profile: str | None = None
    private_mode: bool | None = None


class SourceHasher:
    """Caches SHA-256 and relative path of every source file a parser reads from."""

    def __init__(self, evidence_root: Path | None = None) -> None:
        self._root = Path(evidence_root).resolve() if evidence_root else None
        self._cache: dict[Path, tuple[str, str]] = {}

    def ref(self, path: str | Path) -> tuple[str, str]:
        """Return ``(path as stored, sha256)`` for a source file."""
        p = Path(path).resolve()
        if p not in self._cache:
            shown = str(p)
            if self._root is not None:
                with contextlib.suppress(ValueError):
                    shown = p.relative_to(self._root).as_posix()
            self._cache[p] = (shown, sha256_file(p))
        return self._cache[p]


def build_record(
    ctx: ParseContext,
    hasher: SourceHasher,
    source_file: str | Path,
    *,
    artifact_type: ArtifactType,
    record_state: RecordState,
    extractor: str,
    **fields: Any,
) -> EvidenceRecord:
    source_path, source_sha = hasher.ref(source_file)
    return EvidenceRecord(
        case_id=ctx.case_id,
        run_id=ctx.run_id,
        source_path=source_path,
        source_sha256=source_sha,
        artifact_type=artifact_type,
        record_state=record_state,
        extractor=extractor,
        extractor_version=EXTRACTOR_VERSION,
        browser=ctx.browser,
        browser_version=ctx.browser_version,
        profile=ctx.profile,
        private_mode=ctx.private_mode,
        **fields,
    )


# --- time -------------------------------------------------------------------------------
def webkit_to_utc(microseconds: int | None) -> datetime | None:
    """Chromium time (µs since 1601-01-01 UTC). 0/None means 'not set'."""
    if not microseconds:
        return None
    return _WEBKIT_EPOCH + timedelta(microseconds=int(microseconds))


def unix_us_to_utc(microseconds: int | None) -> datetime | None:
    """Firefox PRTime (µs since 1970-01-01 UTC). 0/None means 'not set'."""
    if not microseconds:
        return None
    return _UNIX_EPOCH + timedelta(microseconds=int(microseconds))


def naive_utc(value: datetime | None) -> datetime | None:
    """ccl returns naive datetimes that are UTC by construction; make them aware."""
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


# --- values -----------------------------------------------------------------------------
def to_jsonable(value: Any, _depth: int = 0) -> Any:
    """Convert a decoded storage value (JS object graph from ccl) into plain JSON types.

    Nothing is dropped silently: unknown types become ``{"$type": ..., "repr": ...}``.
    """
    if _depth > 64:
        return {"$type": "max-depth"}
    if value is None or isinstance(value, (bool, str, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else {"$float": repr(value)}
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        return {"$bytes_b64": base64.b64encode(raw).decode("ascii"), "len": len(raw)}
    if isinstance(value, datetime):
        return naive_utc(value).isoformat()
    if isinstance(value, dict):
        return {str(k): to_jsonable(v, _depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [to_jsonable(v, _depth + 1) for v in value]
    name = type(value).__name__
    if name == "CryptoKey":                            # never copy key material (PRECAUTIONS §4)
        return crypto_key_summary(value)
    if name in ("_Undefined", "Undefined"):            # ccl (Chromium) / dfindexeddb (Firefox)
        return {"$undefined": True}
    if name == "Null":                                 # dfindexeddb (Firefox) JS null
        return None
    if name in ("IdbKey", "IDBKey"):
        return to_jsonable(value.value, _depth + 1)
    if name == "JSArray":                              # dfindexeddb (Firefox) array
        return to_jsonable(list(value.values), _depth + 1)
    if name == "JSSet":                                # unordered: sort for a stable record hash
        return to_jsonable(sorted(value.values, key=repr), _depth + 1)
    return {"$type": name, "repr": repr(value)[:200]}


def crypto_key_summary(key: Any) -> dict[str, Any]:
    """Describe a WebCrypto ``CryptoKey`` without its key material.

    Records that the key exists, its algorithm, usages and size, plus the SHA-256 of the raw
    key bytes as a fingerprint (to compare runs). The bytes themselves are withheld so key
    material never reaches exports or reports (PRECAUTIONS §4).
    """
    import hashlib

    out: dict[str, Any] = {"$type": "CryptoKey", "key_material": "withheld"}
    for attr in ("algorithm_type", "sub_type", "key_usage", "byte_length", "hash_type",
                 "named_curve_type", "asymmetric_key_type"):
        v = getattr(key, attr, None)
        if v is not None:
            out[attr] = v if isinstance(v, (bool, int, str)) else str(v)
    data = getattr(key, "key_data", None)
    if isinstance(data, (bytes, bytearray, memoryview)):
        out["key_data_len"] = len(bytes(data))
        out["key_data_sha256"] = hashlib.sha256(bytes(data)).hexdigest()
    return out


def json_text(value: Any) -> str:
    return json.dumps(to_jsonable(value), ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def preview(text: str | None) -> str | None:
    if text is None:
        return None
    return text if len(text) <= PREVIEW_CHARS else text[:PREVIEW_CHARS] + "…"


# --- SQLite -----------------------------------------------------------------------------
@contextlib.contextmanager
def sqlite_working_copy(path: str | Path) -> Iterator[tuple[sqlite3.Connection, dict[str, Any]]]:
    """Open a temporary copy of a SQLite database (plus its -wal/-journal) read-only.

    Working on a copy keeps the evidence byte-identical: SQLite may replay a WAL or roll
    back a hot journal on open, which would modify the original (PRECAUTIONS §3).
    Yields ``(connection, info)`` where ``info`` lists which side files were present.
    """
    src = Path(path)
    if not src.is_file():
        raise FileNotFoundError(src)
    with tempfile.TemporaryDirectory(prefix="wmf_sqlite_") as tmp:
        dst = Path(tmp) / src.name
        shutil.copy2(src, dst)
        info: dict[str, Any] = {"wal": False, "journal": False}
        for suffix, key in (("-wal", "wal"), ("-journal", "journal")):
            side = src.with_name(src.name + suffix)
            if side.is_file():
                shutil.copy2(side, dst.with_name(dst.name + suffix))
                info[key] = True
        conn = sqlite3.connect(dst)
        try:
            conn.row_factory = sqlite3.Row
            yield conn, info
        finally:
            conn.close()
