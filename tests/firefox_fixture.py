"""Write synthetic Firefox IndexedDB SQLite files (test fixtures only, no real data).

Values use SpiderMonkey's structured-clone format (stored snappy-compressed): little-endian 64-bit pairs
``(tag << 32) | data``; strings are Latin-1 with the length's high bit set, padded to 8 bytes;
doubles are raw IEEE-754 pairs. Keys use Gecko's IndexedDB key encoding (string: type 0x30,
each ASCII byte + 1, NUL terminated). Only the subset the tests need is implemented.
"""

from __future__ import annotations

import sqlite3
import struct
from pathlib import Path

HEADER, NULL, UNDEFINED, BOOLEAN, INT32, STRING = 0xFFF10000, 0xFFFF0000, 0xFFFF0001, 0xFFFF0002, 0xFFFF0003, 0xFFFF0004
OBJECT, END_OF_KEYS = 0xFFFF0008, 0xFFFF0013

UNDEF = object()
"""Marker for a JS ``undefined`` value."""


def _pair(tag: int, data: int = 0) -> bytes:
    return struct.pack("<II", data & 0xFFFFFFFF, tag)


def _string(s: str) -> bytes:
    raw = s.encode("latin-1")
    return _pair(STRING, len(raw) | 0x80000000) + raw + b"\x00" * (-len(raw) % 8)


def _value(v: object) -> bytes:
    if v is UNDEF:
        return _pair(UNDEFINED)
    if v is None:
        return _pair(NULL)
    if isinstance(v, bool):
        return _pair(BOOLEAN, int(v))
    if isinstance(v, int):
        return _pair(INT32, v)
    if isinstance(v, float):
        return struct.pack("<d", v)
    if isinstance(v, dict):
        out = _pair(OBJECT)
        for k, x in v.items():
            out += _string(k) + _value(x)
        return out + _pair(END_OF_KEYS)
    return _string(str(v))


def sc_value(obj: dict) -> bytes:
    """A structured-clone buffer for one JS object, snappy-compressed as Firefox stores it."""
    import snappy

    return snappy.compress(_pair(HEADER, 0) + _value(obj))


def idb_key(s: str) -> bytes:
    return b"\x30" + bytes(b + 1 for b in s.encode("ascii")) + b"\x00"


def write_db(path: Path, name: str, origin: str, stores: dict[str, list[tuple[str, dict | bytes]]]) -> Path:
    """Create ``path`` (.sqlite) with the tables Firefox uses; values may be raw bytes (corrupt)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE database (name TEXT, origin TEXT, version INTEGER, last_vacuum_time INTEGER, "
        "last_analyze_time INTEGER, last_vacuum_size INTEGER);"
        "CREATE TABLE object_store (id INTEGER PRIMARY KEY, auto_increment INTEGER, name TEXT, key_path TEXT);"
        "CREATE TABLE object_data (object_store_id INTEGER, key BLOB, index_data_values BLOB, "
        "file_ids TEXT, data BLOB, PRIMARY KEY (object_store_id, key));"
    )
    conn.execute("INSERT INTO database VALUES (?, ?, 1, 0, 0, 0)", (name, origin))
    for sid, (store, rows) in enumerate(stores.items(), start=1):
        conn.execute("INSERT INTO object_store VALUES (?, 0, ?, 'id')", (sid, store))
        for key, value in rows:
            data = value if isinstance(value, bytes) else sc_value(value)
            conn.execute("INSERT INTO object_data VALUES (?, ?, NULL, NULL, ?)", (sid, idb_key(key), data))
    conn.commit()
    conn.close()
    return path
