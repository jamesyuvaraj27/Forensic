"""Firefox IndexedDB (``<profile>/storage/default/<origin>/idb/*.sqlite``), live records.

Each database is one SQLite file (plus ``-wal`` and a ``.files`` folder for blobs). The
database is read only through :func:`~wmforensics.parsers.base.sqlite_working_copy`, so the
evidence and its WAL are never opened by SQLite (PRECAUTIONS §3). Keys and values
(SpiderMonkey structured clone, optionally snappy-framed) are decoded with dfindexeddb's
Gecko decoder (docs/RESOURCES.md R2, decision D-008); its own SQLite reader is not used.

The result is an :class:`~wmforensics.parsers.indexeddb.IdbScan`, the same structure the
Chromium parser produces, so app plugins (e.g. ``apps.whatsapp_web``) work unchanged.

Scope: records that are live in the database as SQLite presents it (main file + WAL).
Older versions in WAL frames and deleted rows in free pages are *not* recovered yet; every
entry is therefore ``current`` and the scan says so in ``damage`` (no silent gaps).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from wmforensics.parsers.base import sqlite_working_copy
from wmforensics.parsers.indexeddb import IdbEntry, IdbScan
from wmforensics.parsers.leveldb_versions import VersionState

EXTRACTOR = "wmforensics.firefox_idb"
LIMITATION = "firefox: live records only (WAL history and free pages not yet carved)"


def _text(x: Any) -> str | None:
    if x is None:
        return None
    return x.decode("utf-8", "replace") if isinstance(x, (bytes, bytearray)) else str(x)


def database_files(path: str | Path) -> list[Path]:
    """SQLite files of an origin folder (``.../https+++web.whatsapp.com``), its ``idb`` folder,
    or a single ``.sqlite`` file."""
    p = Path(path)
    if p.is_file():
        return [p]
    idb = p / "idb" if (p / "idb").is_dir() else p
    return sorted(f for f in idb.glob("*.sqlite") if f.is_file())


def _decode_key(raw: bytes) -> tuple[Any, str | None]:
    from dfindexeddb.indexeddb.firefox import gecko
    try:
        return gecko.IDBKey.FromBytes(raw).value, None
    except Exception as exc:  # noqa: BLE001 - reported per entry
        return {"$undecoded_key_hex": bytes(raw).hex()}, f"key: {type(exc).__name__}: {exc}"


def _decode_value(raw: bytes) -> tuple[Any, str | None]:
    from dfindexeddb.indexeddb.firefox import gecko
    try:
        return gecko.JSStructuredCloneDecoder.FromBytes(bytes(raw)), None
    except Exception as exc:  # noqa: BLE001
        return None, f"value: {type(exc).__name__}: {exc}"


def scan_firefox_idb(path: str | Path) -> IdbScan:
    """Decode every object-store record of every database under ``path``."""
    files = database_files(path)
    entries: list[IdbEntry] = []
    stores: list[dict[str, Any]] = []
    damage: list[str] = [LIMITATION] if files else []
    for db_id, sqlite_file in enumerate(files, start=1):
        try:
            with sqlite_working_copy(sqlite_file) as (conn, info):
                conn.text_factory = bytes
                row = conn.execute("SELECT name, origin FROM database").fetchone()
                db_name, origin = (_text(row[0]), _text(row[1])) if row else (None, None)
                names = {sid: _text(n) for sid, n in conn.execute("SELECT id, name FROM object_store")}
                counts: dict[int, list[int]] = {}
                rows = conn.execute("SELECT object_store_id, key, data, file_ids FROM object_data "
                                    "ORDER BY object_store_id, key")
                for n, (sid, key_raw, data, file_ids) in enumerate(rows):
                    key, kerr = _decode_key(key_raw)
                    value, verr = _decode_value(data) if data is not None else (None, "value: empty")
                    err = "; ".join(e for e in (kerr, verr) if e) or None
                    entries.append(IdbEntry(
                        origin=origin, database=db_name, db_id=db_id, database_live=True,
                        object_store=names.get(sid), store_id=sid, key=key, value=value,
                        seq=n, state=VersionState.CURRENT, origin_file=sqlite_file,
                        file_type="sqlite+wal" if info["wal"] else "sqlite", offset=0,
                        raw_value_len=len(data or b""),
                        external_value_path=_text(file_ids), decode_error=err,
                    ))
                    c = counts.setdefault(sid, [0, 0])
                    c[0] += 1
                    c[1] += bool(err)
                for sid, (versions, undecoded) in sorted(counts.items()):
                    stores.append({"origin": origin, "database": db_name, "db_id": db_id, "database_live": True,
                                   "object_store": names.get(sid), "store_id": sid,
                                   "versions": versions, "undecoded": undecoded, "store_error": None})
        except Exception as exc:  # noqa: BLE001 - one broken database must not hide the others
            damage.append(f"{sqlite_file.name}: {type(exc).__name__}: {exc}")
    return IdbScan(Path(path), entries, damage, stores)
