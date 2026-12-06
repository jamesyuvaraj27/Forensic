"""Chromium Local Storage (``<profile>/Local Storage/leveldb``), including deleted values.

Key layout (Chromium ``components/services/storage/dom_storage``):

* ``VERSION``                          schema version
* ``_`` + origin + ``\\x00`` + script key   one localStorage item; key and value are
  *prefixed strings* (first byte 0 = UTF-16-LE, 1 = Latin-1)
* ``META:`` + origin                   protobuf {1: last_modified (WebKit µs), 2: size}
* ``METAACCESS:`` + origin             protobuf {1: last_accessed}

Batch timestamps: a commit writes the changed items **first** and the ``META:`` record
**last** in the same LevelDB write batch (sequence numbers are contiguous). We verified this
on Chrome, Edge and Brave in the lab (DRY-00). So an item's commit time is the
``last_modified`` of the ``META:`` record that *closes* its contiguous run, not the one
before it. (ccl_chromium_reader 0.4.0 assumes the opposite order, which shifts every
item to the previous commit's time; we therefore do our own batching.)
"""

from __future__ import annotations

import io
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from wmforensics.core.models import ArtifactType, EvidenceRecord
from wmforensics.parsers.base import (
    ParseContext,
    SourceHasher,
    build_record,
    preview,
    webkit_to_utc,
)
from wmforensics.parsers.leveldb_versions import (
    RawVersion,
    VersionState,
    classify_raw,
    read_raw_versions,
)

EXTRACTOR = "wmforensics.localstorage"

_DATA = b"_"
_META = b"META:"
_META_ACCESS = b"METAACCESS:"


def decode_prefixed_string(raw: bytes) -> str:
    """Chromium storage string: 0x00 + UTF-16-LE, or 0x01 + Latin-1."""
    if not raw:
        raise ValueError("empty prefixed string")
    if raw[0] == 0:
        return raw[1:].decode("utf-16-le")
    if raw[0] == 1:
        return raw[1:].decode("latin-1")
    raise ValueError(f"unknown string prefix 0x{raw[0]:02x}")


def _read_varint(buf: io.BytesIO) -> int | None:
    shift = result = 0
    while True:
        b = buf.read(1)
        if not b:
            return None
        result |= (b[0] & 0x7F) << shift
        if not b[0] & 0x80:
            return result
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


def parse_meta(value: bytes) -> dict[int, int]:
    """Decode the small varint-only protobufs used by META:/METAACCESS: records."""
    out: dict[int, int] = {}
    buf = io.BytesIO(value)
    while (tag := _read_varint(buf)) is not None:
        if tag & 0x07 != 0:
            raise ValueError(f"unexpected protobuf wire type {tag & 0x07}")
        v = _read_varint(buf)
        if v is None:
            raise ValueError("truncated protobuf")
        out[tag >> 3] = v
    return out


@dataclass(frozen=True)
class LocalStorageEntry:
    storage_key: str                 # origin, e.g. https://web.whatsapp.com
    script_key: str | None           # localStorage key (None if it could not be decoded)
    value: str | None                # None for tombstones and undecodable values
    seq: int
    state: VersionState
    origin_file: Path
    file_type: str
    offset: int
    raw_value_len: int
    commit_time_utc: datetime | None = None   # last_modified of the META closing the batch
    decode_error: str | None = None


@dataclass
class LocalStorageScan:
    leveldb_dir: Path
    entries: list[LocalStorageEntry]
    damage: list[str]
    origins: dict[str, dict[str, datetime | None]] = field(default_factory=dict)
    other_keys: int = 0              # VERSION and any key type we do not interpret


def scan_local_storage(leveldb_dir: str | Path) -> LocalStorageScan:
    leveldb_dir = Path(leveldb_dir)
    versions, damage = read_raw_versions(leveldb_dir)

    # 1. commit times: walk all versions in sequence order; items wait for their batch's META.
    commit_time: dict[int, datetime] = {}
    pending: list[int] = []
    pending_origin: bytes | None = None
    last_seq: int | None = None
    origins: dict[str, dict[str, datetime | None]] = {}
    for v in sorted(versions, key=lambda x: x.seq):
        contiguous = last_seq is not None and v.seq == last_seq + 1
        last_seq = v.seq
        k = v.user_key
        if k.startswith(_DATA):
            origin = k[1:].split(b"\x00", 1)[0]
            if not (contiguous and origin == pending_origin):
                pending = []
            pending_origin = origin
            pending.append(v.seq)
        elif k.startswith(_META_ACCESS):
            origin = k[len(_META_ACCESS):]
            if not (contiguous and origin == pending_origin):
                pending = []
            pending_origin = origin
            if v.is_put:
                _note_origin(origins, origin, "last_accessed_utc", v.value)
        elif k.startswith(_META):
            origin = k[len(_META):]
            ts = _note_origin(origins, origin, "last_modified_utc", v.value) if v.is_put else None
            if ts is not None and contiguous and origin == pending_origin:
                for s in pending:
                    commit_time[s] = ts
            pending, pending_origin = [], None
        else:
            pending, pending_origin = [], None

    # 2. version states of the items
    data = [v for v in versions if v.user_key.startswith(_DATA)]
    entries = [_entry(c.item, c.state, commit_time.get(c.item.seq)) for c in classify_raw(data)]
    other = sum(1 for v in versions if not v.user_key.startswith((_DATA, _META, _META_ACCESS)))
    return LocalStorageScan(leveldb_dir, entries, damage, origins, other)


def _note_origin(origins: dict, origin_raw: bytes, field_name: str, value: bytes) -> datetime | None:
    try:
        ts = webkit_to_utc(parse_meta(value).get(1))
    except ValueError:
        ts = None
    slot = origins.setdefault(origin_raw.decode("latin-1"), {})
    if ts is not None and (slot.get(field_name) is None or ts > slot[field_name]):
        slot[field_name] = ts
    return ts


def _entry(v: RawVersion, state: VersionState, commit: datetime | None) -> LocalStorageEntry:
    storage_raw, _, script_raw = v.user_key[1:].partition(b"\x00")
    errors: list[str] = []
    script_key = value = None
    try:
        script_key = decode_prefixed_string(script_raw)
    except (ValueError, UnicodeDecodeError) as exc:
        errors.append(f"key: {exc}")
    if v.is_put:
        try:
            value = decode_prefixed_string(v.value)
        except (ValueError, UnicodeDecodeError) as exc:
            errors.append(f"value: {exc}")
    return LocalStorageEntry(
        storage_key=storage_raw.decode("latin-1"),
        script_key=script_key,
        value=value,
        seq=v.seq,
        state=state,
        origin_file=v.origin_file,
        file_type=v.file_type,
        offset=v.offset,
        raw_value_len=len(v.value),
        commit_time_utc=commit,
        decode_error="; ".join(errors) or None,
    )


def local_storage_records(
    scan: LocalStorageScan,
    ctx: ParseContext,
    hasher: SourceHasher | None = None,
    *,
    include_tombstones: bool = True,
) -> Iterator[EvidenceRecord]:
    """Map scan entries to generic ``storage`` evidence records (one per version)."""
    hasher = hasher or SourceHasher(ctx.evidence_root)
    for e in scan.entries:
        if e.state is VersionState.TOMBSTONE and not include_tombstones:
            continue
        text = None if e.value is None else f"{e.script_key} = {e.value}"
        extra = {
            "store": "local_storage",
            "storage_key": e.storage_key,
            "script_key": e.script_key,
            "leveldb_seq": e.seq,
            "leveldb_state": e.state.value,
            "leveldb_file_type": e.file_type,
            "leveldb_offset": e.offset,
            "value_length": e.raw_value_len,
        }
        if e.decode_error:
            extra["decode_error"] = e.decode_error
        yield build_record(
            ctx, hasher, e.origin_file,
            artifact_type=ArtifactType.STORAGE,
            record_state=e.state.record_state,
            extractor=EXTRACTOR,
            timestamp_utc=e.commit_time_utc,
            timestamp_source="localstorage_meta_last_modified" if e.commit_time_utc else None,
            content_preview=preview(text if text is not None else e.script_key),
            extra=extra,
        )
