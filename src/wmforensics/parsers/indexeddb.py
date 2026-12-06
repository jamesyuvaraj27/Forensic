"""Chromium IndexedDB (``<profile>/IndexedDB/<origin>.indexeddb.leveldb``), incl. deleted records.

Decoding of keys and values (Blink envelope + V8 serialisation, snappy-compressed and
blob-backed values) is done by ccl_chromium_reader. This module adds:

* **object stores are found from the data, not from the live metadata.** When a site
  deletes a database (WhatsApp Web does this, e.g. on logout), its name record is removed
  from the live metadata but its records stay on disk until compaction. Enumerating only
  live metadata (as ccl's wrappers do) misses all of them. In the DRY-00 lab profile
  that was 3,802 of 3,829 object-store records. Names are recovered from *every* version
  of the metadata, including deleted ones, and each record says whether its database is
  still live;
* the real version state of every record (current / deleted / superseded / tombstone),
  from the sequence numbers of all versions of the same key (see ``leveldb_versions``);
* an explicit entry for every record ccl cannot decode (``decode_error``), so nothing in
  an object-store key range is skipped silently;
* mapping to generic ``storage`` evidence records.
"""

from __future__ import annotations

import io
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wmforensics.core.hashing import sha256_bytes
from wmforensics.core.models import ArtifactType, EvidenceRecord, RecordState
from wmforensics.parsers.base import (
    MAX_EXTRA_VALUE_CHARS,
    ParseContext,
    SourceHasher,
    build_record,
    json_text,
    preview,
    to_jsonable,
)
from wmforensics.parsers.leveldb_versions import (
    RawVersion,
    VersionState,
    classify_raw,
    read_raw_versions,
)

EXTRACTOR = "wmforensics.indexeddb"

_GLOBAL_DB_NAME = b"\x00\x00\x00\x00\xc9"   # DatabaseNameKey (type 201)
_OBJECT_STORE_META = 50
_DATA_INDEX_ID = 1


@dataclass(frozen=True)
class IdbEntry:
    origin: str | None
    database: str | None
    db_id: int
    database_live: bool           # False: the database was deleted, records survive on disk
    object_store: str | None
    store_id: int
    key: Any                      # decoded IndexedDB key (str, float, tuple, bytes, ...)
    value: Any                    # decoded JS value graph; None for tombstones / errors
    seq: int
    state: VersionState
    origin_file: Path
    file_type: str
    offset: int
    raw_value_len: int
    external_value_path: str | None = None
    decode_error: str | None = None

    @property
    def record_state(self) -> RecordState:
        """LIVE only if the version is current *and* its database still exists."""
        return self.state.record_state if self.database_live else RecordState.DELETED


@dataclass
class IdbScan:
    leveldb_dir: Path
    entries: list[IdbEntry]
    damage: list[str]
    stores: list[dict[str, Any]] = field(default_factory=list)


def default_blob_dir(leveldb_dir: Path) -> Path | None:
    """``x.indexeddb.leveldb`` → sibling ``x.indexeddb.blob`` if it exists."""
    name = leveldb_dir.name
    if name.endswith(".leveldb"):
        cand = leveldb_dir.with_name(name[: -len(".leveldb")] + ".blob")
        if cand.is_dir():
            return cand
    return None


def split_prefix(user_key: bytes) -> tuple[int, int, int, int] | None:
    """``(db_id, store_id, index_id, prefix_length)`` of an IndexedDB key, or None."""
    from ccl_chromium_reader import ccl_chromium_indexeddb as idb
    try:
        return idb.IndexedDb.read_prefix(io.BytesIO(user_key))
    except ValueError:
        return None


def _read_varint(buf: io.BytesIO) -> int:
    shift = result = 0
    while True:
        b = buf.read(1)
        if not b:
            raise ValueError("truncated varint")
        result |= (b[0] & 0x7F) << shift
        if not b[0] & 0x80:
            return result
        shift += 7


def _latest_puts(versions: list[RawVersion]) -> dict[bytes, RawVersion]:
    """Newest *put* of every key (deleted metadata keeps its last value)."""
    out: dict[bytes, RawVersion] = {}
    for v in versions:
        if v.is_put and (v.user_key not in out or v.seq > out[v.user_key].seq):
            out[v.user_key] = v
    return out


@dataclass
class IdbNames:
    databases: dict[int, tuple[str, str]]          # db_id -> (origin, name)
    stores: dict[tuple[int, int], str]             # (db_id, store_id) -> name
    live_db_ids: set[int]                          # newest version of the name record is a put


def recover_names(versions: list[RawVersion]) -> IdbNames:
    """Database and object-store names from every version of the metadata, live or deleted.

    Liveness is decided here, not by ccl: ccl 0.4.0 takes the newest *put* of each metadata
    key and ignores tombstones, so a deleted database still looks live there.
    """
    dbs: dict[int, tuple[str, str]] = {}
    stores: dict[tuple[int, int], str] = {}
    live: set[int] = set()
    newest: dict[bytes, RawVersion] = {}
    for v in versions:
        if v.user_key not in newest or v.seq > newest[v.user_key].seq:
            newest[v.user_key] = v
    for k, v in _latest_puts(versions).items():
        try:
            if k.startswith(_GLOBAL_DB_NAME):
                buf = io.BytesIO(k[len(_GLOBAL_DB_NAME):])
                origin = buf.read(_read_varint(buf) * 2).decode("utf-16-be")
                name = buf.read(_read_varint(buf) * 2).decode("utf-16-be")
                db_id = int.from_bytes(v.value, "little")
                dbs[db_id] = (origin, name)
                if newest[k].is_put:
                    live.add(db_id)
                continue
            p = split_prefix(k)
            if p and p[0] > 0 and p[1] == 0 and p[2] == 0 and k[p[3]:p[3] + 1] == bytes([_OBJECT_STORE_META]):
                buf = io.BytesIO(k[p[3] + 1:])
                store_id = _read_varint(buf)
                if buf.read(1) == b"\x00":                       # StoreName
                    stores[(p[0], store_id)] = v.value.decode("utf-16-be")
        except (ValueError, UnicodeDecodeError):
            continue      # malformed metadata only costs a name; the data is still scanned
    return IdbNames(dbs, stores, live)


def scan_indexeddb(leveldb_dir: str | Path, blob_dir: str | Path | None = None) -> IdbScan:
    from ccl_chromium_reader import ccl_chromium_indexeddb as idb

    leveldb_dir = Path(leveldb_dir)
    blob_dir = Path(blob_dir) if blob_dir else default_blob_dir(leveldb_dir)
    raw_versions, damage = read_raw_versions(leveldb_dir)
    names = recover_names(raw_versions)

    # object-store data records, grouped by (db, store), straight from the raw data
    groups: dict[tuple[int, int], list[RawVersion]] = {}
    for v in raw_versions:
        p = split_prefix(v.user_key)
        if p and p[0] > 0 and p[1] > 0 and p[2] == _DATA_INDEX_ID:
            groups.setdefault((p[0], p[1]), []).append(v)

    db = idb.IndexedDb(leveldb_dir, blob_dir)
    entries: list[IdbEntry] = []
    stores: list[dict[str, Any]] = []
    try:
        live_ids = names.live_db_ids
        for (db_id, store_id), versions in sorted(groups.items()):
            origin, db_name = names.databases.get(db_id, (None, None))
            store_name = names.stores.get((db_id, store_id))
            prefix = idb.IndexedDb.make_prefix(db_id, store_id, _DATA_INDEX_ID)
            decoded, error = _decode_store(db, db_id, store_id)
            n_before = len(entries)
            for c in classify_raw(versions):
                entries.append(_entry(db_id, origin, db_name, db_id in live_ids, store_name, store_id,
                                      prefix, c.item, c.state, decoded, error))
            stores.append({
                "origin": origin, "database": db_name, "db_id": db_id, "database_live": db_id in live_ids,
                "object_store": store_name, "store_id": store_id,
                "versions": len(entries) - n_before,
                "undecoded": sum(1 for e in entries[n_before:] if e.decode_error),
                "store_error": error,
            })
    finally:
        db.close()
    return IdbScan(leveldb_dir, entries, damage, stores)


def _decode_store(db, db_id: int, store_id: int) -> tuple[dict[int, Any], str | None]:
    """Decode one object store with ccl; returns {seq: IndexedDbRecord} and a store-level error."""
    decoded: dict[int, Any] = {}
    try:
        for rec in db.iterate_records(db_id, store_id, live_only=False,
                                      bad_deserializer_data_handler=lambda k, b: None):
            decoded.setdefault(rec.ldb_seq_no, rec)
    except Exception as exc:  # noqa: BLE001 - any library failure is reported per entry
        return decoded, f"{type(exc).__name__}: {exc}"
    return decoded, None


def _entry(db_id, origin, db_name, db_live, store_name, store_id, prefix: bytes, v: RawVersion,
           state: VersionState, decoded: dict[int, Any], store_error: str | None) -> IdbEntry:
    rec = decoded.get(v.seq)
    value: Any = None
    ext = err = None
    if rec is not None:
        key, value, ext = rec.key.value, rec.value, rec.external_value_path
    else:
        key = _decode_key(v.user_key[len(prefix):])
        if v.is_put:
            err = store_error or "value could not be decoded"
    return IdbEntry(
        origin=origin, database=db_name, db_id=db_id, database_live=db_live,
        object_store=store_name, store_id=store_id,
        key=key, value=value if v.is_put else None,
        seq=v.seq, state=state, origin_file=v.origin_file, file_type=v.file_type,
        offset=v.offset, raw_value_len=len(v.value), external_value_path=ext, decode_error=err,
    )


def _decode_key(raw: bytes) -> Any:
    from ccl_chromium_reader import ccl_chromium_indexeddb as idb
    try:
        return idb.IdbKey(raw).value
    except Exception:  # noqa: BLE001
        return {"$undecoded_key_hex": raw.hex()}


def indexeddb_records(
    scan: IdbScan,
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
        value_json = None if e.value is None else json_text(e.value)
        extra: dict[str, Any] = {
            "store": "indexeddb",
            "origin": e.origin,
            "database": e.database,
            "database_state": "live" if e.database_live else "deleted",
            "object_store": e.object_store,
            "key": to_jsonable(e.key),
            "leveldb_seq": e.seq,
            "leveldb_state": e.state.value,
            "leveldb_file_type": e.file_type,
            "leveldb_offset": e.offset,
            "value_length": e.raw_value_len,
        }
        if value_json is not None:
            extra["value_sha256"] = sha256_bytes(value_json.encode("utf-8"))
            if len(value_json) <= MAX_EXTRA_VALUE_CHARS:
                extra["value"] = to_jsonable(e.value)
            else:
                extra["value_truncated"] = True
        if e.external_value_path:
            extra["external_value_path"] = e.external_value_path
        if e.decode_error:
            extra["decode_error"] = e.decode_error
        yield build_record(
            ctx, hasher, e.origin_file,
            artifact_type=ArtifactType.STORAGE,
            record_state=e.record_state,
            extractor=EXTRACTOR,
            content_preview=preview(value_json),
            extra=extra,
        )
