"""Write synthetic LevelDB ``.log`` files in the real on-disk format (test fixtures only).

Format: https://github.com/google/leveldb/blob/main/doc/log_format.md
A write batch is ``seq:u64 | count:u32 | (tag key [value])*``; tag 1 = put, 0 = delete.
Batches are stored as log records in 32 KiB blocks with a masked CRC32C header.
"""

from __future__ import annotations

import struct
from pathlib import Path

BLOCK = 32768
HEADER = 7
FULL, FIRST, MIDDLE, LAST = 1, 2, 3, 4


def _crc32c_table() -> list[int]:
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        table.append(c)
    return table


_T = _crc32c_table()


def crc32c(data: bytes) -> int:
    c = 0xFFFFFFFF
    for b in data:
        c = _T[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def masked_crc(data: bytes) -> int:
    c = crc32c(data)
    return (((c >> 15) | (c << 17)) + 0xA282EAD8) & 0xFFFFFFFF


def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def encode_batch(seq: int, ops: list[tuple]) -> bytes:
    body = bytearray(struct.pack("<QI", seq, len(ops)))
    for op in ops:
        if op[0] == "put":
            _, k, v = op
            body += b"\x01" + varint(len(k)) + k + varint(len(v)) + v
        elif op[0] == "del":
            _, k = op
            body += b"\x00" + varint(len(k)) + k
        else:
            raise ValueError(op[0])
    return bytes(body)


class LogWriter:
    """Collect write batches, then write them as one ``NNNNNN.log`` file."""

    def __init__(self, first_seq: int = 1) -> None:
        self.next_seq = first_seq
        self._records: list[bytes] = []

    def batch(self, *ops: tuple) -> int:
        """Append a batch; returns the sequence number of its first op."""
        seq = self.next_seq
        self._records.append(encode_batch(seq, list(ops)))
        self.next_seq += len(ops)
        return seq

    def write(self, folder: Path, file_no: int = 3) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        out = bytearray()
        for data in self._records:
            first = True
            while True:
                left = BLOCK - len(out) % BLOCK
                if left < HEADER:
                    out += b"\x00" * left
                    left = BLOCK
                room = left - HEADER
                frag, data = data[:room], data[room:]
                kind = (FULL if first else LAST) if not data else (FIRST if first else MIDDLE)
                out += struct.pack("<IHB", masked_crc(bytes([kind]) + frag), len(frag), kind) + frag
                first = False
                if not data:
                    break
        path = folder / f"{file_no:06d}.log"
        path.write_bytes(bytes(out))
        (folder / "CURRENT").write_text("MANIFEST-000001\n")
        return path


# --- Chromium Local Storage helpers ---------------------------------------------------
def ls_string(s: str, utf16: bool = False) -> bytes:
    return b"\x00" + s.encode("utf-16-le") if utf16 else b"\x01" + s.encode("latin-1")


def ls_key(origin: str, key: str, utf16: bool = False) -> bytes:
    return b"_" + origin.encode("latin-1") + b"\x00" + ls_string(key, utf16)


def ls_meta(webkit_us: int, size: int) -> bytes:
    return b"\x08" + varint(webkit_us) + b"\x10" + varint(size)


# --- Chromium IndexedDB helpers (content/browser/indexed_db/docs/leveldb_coding_scheme.md) ---
def _utf16be_with_len(s: str) -> bytes:
    return varint(len(s)) + s.encode("utf-16-be")


def idb_global_db_name(origin: str, name: str) -> bytes:
    """Global metadata key: DatabaseNameKey (type 201) → value = database id."""
    return b"\x00\x00\x00\x00\xc9" + _utf16be_with_len(origin) + _utf16be_with_len(name)


def idb_db_meta(db_id: int, meta_type: int) -> bytes:
    return bytes([0, db_id, 0, 0, meta_type])


def idb_store_name(db_id: int, store_id: int) -> bytes:
    return bytes([0, db_id, 0, 0, 50]) + varint(store_id) + b"\x00"


def idb_string_key(s: str) -> bytes:
    return b"\x01" + _utf16be_with_len(s)


def idb_data_key(db_id: int, store_id: int, key: bytes) -> bytes:
    return bytes([0, db_id, store_id, 1]) + key


def v8_string(s: str) -> bytes:
    raw = s.encode("latin-1")
    return b'"' + varint(len(raw)) + raw


UNDEFINED = object()
"""Marker for a JS ``undefined`` value in :func:`v8_object`."""


def _v8_value(v: object) -> bytes:
    if v is UNDEFINED:
        return b"_"
    if v is None:
        return b"0"
    if isinstance(v, bool):
        return b"T" if v else b"F"
    if isinstance(v, int):
        return b"I" + varint((v << 1) ^ (v >> 31))
    if isinstance(v, float):
        return b"N" + struct.pack("<d", v)
    if isinstance(v, dict):
        return v8_object(v)
    return v8_string(str(v))


def v8_object(fields: dict[str, object]) -> bytes:
    """A JS object with string / int32 / double / bool / null / undefined / nested-object values."""
    out = b"o"
    for k, v in fields.items():
        out += v8_string(k) + _v8_value(v)
    return out + b"{" + varint(len(fields))


def idb_value(fields: dict[str, object]) -> bytes:
    """IndexedDB value: IDB version varint, Blink envelope (v20, no trailer), V8 v15 object."""
    return varint(1) + b"\xff" + varint(20) + b"\xff" + varint(15) + v8_object(fields)
