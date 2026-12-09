"""Carve deleted Firefox IndexedDB records from SQLite free space (``object_data`` only).

Firefox stores each IndexedDB database as a SQLite file whose ``object_data`` table is
``WITHOUT ROWID``: its rows are cells of an *index* B-tree (leaf page type ``0x0A``) holding
the record ``(object_store_id, key, index_data_values, file_ids, data)``. When a row is deleted
or rewritten, SQLite returns the cell's bytes to the page as a *freeblock* and, unless
``secure_delete`` is on, leaves them in place apart from the first four bytes, which become
the freeblock header. Freed pages go to the freelist with their content intact.

This module reads the raw file (never through SQLite, so nothing is modified) and recovers:

* cells at the start of a freeblock on an ``object_data`` leaf page (first 4 bytes lost:
  the payload length, header length and store-id serial type are inferred, then validated),
* intact cells elsewhere in freeblocks, in the unallocated gap of those pages, and on
  freelist leaf pages.

Every candidate must pass strict checks (schema-consistent serial types, a store id that
exists, a key that decodes with Gecko's key decoder, a structured-clone header in the value)
before it is reported. Values cut short by later writes are decoded as far as they go and
flagged ``truncated``; nothing is guessed beyond the bytes present. WAL frames are not carved
(collections are taken with the browser closed, when Firefox has checkpointed the WAL).
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

SC_HEADER = 0xFFF10000
_SC = {0xFFFF0000: "null", 0xFFFF0001: "undefined", 0xFFFF0002: "bool", 0xFFFF0003: "int",
       0xFFFF0004: "string", 0xFFFF0005: "date", 0xFFFF0007: "array", 0xFFFF0008: "object"}
_END_OF_KEYS = 0xFFFF0013


@dataclass
class CarvedCell:
    page: int
    offset: int            # byte offset of the cell inside the file
    source: str            # "freeblock-head", "freeblock", "unallocated", "freelist"
    store_id: int
    key: bytes
    data: bytes            # possibly truncated
    complete: bool
    data_len: int          # length the record header declares for ``data``

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


@dataclass
class CarveResult:
    cells: list[CarvedCell] = field(default_factory=list)
    pages_examined: int = 0
    notes: list[str] = field(default_factory=list)


# --- SQLite primitives --------------------------------------------------------------------

def _varint(b: bytes, i: int) -> tuple[int, int]:
    """SQLite varint at ``i``: ``(value, next index)``; IndexError if cut short."""
    v = 0
    for n in range(8):
        x = b[i + n]
        v = (v << 7) | (x & 0x7F)
        if x < 0x80:
            return v, i + n + 1
    return (v << 8) | b[i + 8], i + 9


def _serial_len(t: int) -> int | None:
    if t in (0, 8, 9):
        return 0
    if 1 <= t <= 4:
        return t
    if t == 5:
        return 6
    if t in (6, 7):
        return 8
    if t >= 12:
        return (t - 12) // 2
    return None


def _int(raw: bytes) -> int:
    return int.from_bytes(raw, "big", signed=True) if raw else 0


def _local_payload(payload: int, usable: int) -> int:
    """Bytes of an index-cell payload stored on the page itself (the rest is in overflow)."""
    x = (usable - 12) * 64 // 255 - 23
    if payload <= x:
        return payload
    m = (usable - 12) * 32 // 255 - 23
    k = m + (payload - m) % (usable - 4)
    return k if k <= x else m


# --- partial decoding ---------------------------------------------------------------------

def snappy_partial(buf: bytes) -> tuple[bytes, bool]:
    """Decompress raw snappy as far as ``buf`` allows: ``(output, complete)``."""
    try:
        want, i = _uvarint_le(buf, 0)
    except IndexError:
        return b"", False
    out = bytearray()
    try:
        while i < len(buf):
            tag = buf[i]
            i += 1
            kind = tag & 3
            if kind == 0:
                n = tag >> 2
                if n >= 60:
                    extra = n - 59
                    if i + extra > len(buf):
                        return bytes(out), False
                    n = int.from_bytes(buf[i:i + extra], "little")
                    i += extra
                n += 1
                chunk = buf[i:i + n]
                out += chunk
                i += n
                if len(chunk) < n:
                    return bytes(out), False
            else:
                if kind == 1:
                    n, off = ((tag >> 2) & 7) + 4, ((tag >> 5) << 8) | buf[i]
                    i += 1
                elif kind == 2:
                    n, off = (tag >> 2) + 1, int.from_bytes(buf[i:i + 2], "little")
                    i += 2
                else:
                    n, off = (tag >> 2) + 1, int.from_bytes(buf[i:i + 4], "little")
                    i += 4
                if off == 0 or off > len(out) or i > len(buf):
                    return bytes(out), False
                for _ in range(n):
                    out.append(out[-off])
            if len(out) > want:
                return bytes(out[:want]), False
    except IndexError:
        return bytes(out), False
    return bytes(out), len(out) == want


def _uvarint_le(b: bytes, i: int) -> tuple[int, int]:
    v = s = 0
    while True:
        x = b[i]
        i += 1
        v |= (x & 0x7F) << s
        s += 7
        if x < 0x80 or s > 35:
            return v, i


class _Stop(Exception):
    """Input ended (or held a tag this reader does not handle) inside a value."""


class _Reader:
    def __init__(self, b: bytes) -> None:
        self.b, self.i = b, 0

    def pair(self) -> tuple[int, int]:
        if self.i + 8 > len(self.b):
            raise _Stop("truncated")
        data, tag = struct.unpack_from("<II", self.b, self.i)
        self.i += 8
        return data, tag

    def string(self, data: int) -> str:
        n, latin1 = data & 0x7FFFFFFF, bool(data >> 31)
        size = n if latin1 else 2 * n
        if self.i + size > len(self.b):
            raise _Stop("truncated")
        raw = self.b[self.i:self.i + size]
        self.i += (size + 7) // 8 * 8
        return raw.decode("latin-1") if latin1 else raw.decode("utf-16-le", "replace")

    def value(self, sink: list[dict[str, Any]]) -> Any:
        data, tag = self.pair()
        if tag < 0xFFF00000:                      # a raw IEEE-754 double
            return struct.unpack("<d", struct.pack("<II", data, tag))[0]
        kind = _SC.get(tag)
        if kind in ("null", "undefined"):
            return None
        if kind == "bool":
            return bool(data)
        if kind == "int":
            return struct.unpack("<i", struct.pack("<I", data))[0]
        if kind == "string":
            return self.string(data)
        if kind == "date":
            d2, t2 = self.pair()
            return struct.unpack("<d", struct.pack("<II", d2, t2))[0]
        if kind in ("object", "array"):
            obj: dict[str, Any] = {}
            sink.append(obj)
            while True:
                kd, kt = self.pair()
                if kt == _END_OF_KEYS:
                    sink.pop()
                    return obj
                if kt == 0xFFFF0004:
                    key: Any = self.string(kd)
                elif kt == 0xFFFF0003:
                    key = kd
                else:
                    raise _Stop(f"unsupported key tag {kt:#x}")
                obj[key] = self.value(sink)
        raise _Stop(f"unsupported tag {tag:#x}")


def partial_structured_clone(raw: bytes) -> tuple[dict[str, Any] | None, str | None]:
    """Top-level object of a (possibly cut) structured clone: ``(fields, reason it stopped)``.

    Only plain values, strings, objects and arrays are read; reading stops at the first other
    tag (e.g. a typed array) or at the end of the input, and returns the fields read so far.
    """
    r = _Reader(raw)
    try:
        _, tag = r.pair()
        if tag != SC_HEADER:
            return None, "no structured-clone header"
        stack: list[dict[str, Any]] = []
        top = r.value(stack)
        return (top if isinstance(top, dict) else {"$value": top}), None
    except _Stop as exc:
        return (stack[0] if stack else None), str(exc)


# --- carving ------------------------------------------------------------------------------

KeyCheck = Callable[[bytes], bool]


def _value_ok(data: bytes) -> bool:
    """The value starts like a snappy-compressed structured clone (header tag in the first literal)."""
    out, _ = snappy_partial(data[:64])
    return len(out) >= 8 and struct.unpack_from("<I", out, 4)[0] == SC_HEADER


def _body(page: bytes, start: int, serials: list[int], limit: int, payload_local: int | None,
          stores: set[int], key_ok: KeyCheck) -> tuple[int, bytes, bytes, bool, int] | None:
    """Validate the 5 serial types and read the body; ``(store, key, data, complete, data_len)``."""
    if len(serials) != 5:
        return None
    s_store, s_key, s_idx, s_file, s_data = serials
    if s_store not in (1, 2, 8, 9) or s_key < 14 or s_key % 2 or s_data < 14 or s_data % 2:
        return None
    if not (s_idx == 0 or (s_idx >= 12 and s_idx % 2 == 0)) or not (s_file == 0 or (s_file >= 13 and s_file % 2)):
        return None
    lens = [_serial_len(t) for t in serials]
    if None in lens:
        return None
    end_local = start + (payload_local if payload_local is not None else sum(lens))  # type: ignore[arg-type]
    i = start
    if s_store in (8, 9):
        store = s_store - 8
    else:
        if i + lens[0] > limit:
            return None
        store = _int(page[i:i + lens[0]])
        i += lens[0]
    if store not in stores:
        return None
    if i + lens[1] > limit:
        return None
    key = bytes(page[i:i + lens[1]])
    i += lens[1]
    if not key_ok(key):
        return None
    i += lens[2] + lens[3]          # index_data_values, file_ids: not needed
    data_len = lens[4]
    stop = min(limit, end_local, i + data_len)
    if stop <= i:
        return None
    data = bytes(page[i:stop])
    if not _value_ok(data):
        return None
    return store, key, data, len(data) == data_len, data_len


def _serials(page: bytes, i: int, n: int, limit: int) -> tuple[list[int], int] | None:
    out = []
    try:
        for _ in range(n):
            v, i = _varint(page, i)
            out.append(v)
    except IndexError:
        return None
    return (out, i) if i <= limit else None


def _intact_at(page: bytes, p: int, limit: int, usable: int, stores: set[int],
               key_ok: KeyCheck) -> tuple[tuple[int, bytes, bytes, bool, int], int] | None:
    """An undamaged cell at ``p``: ``(fields, end)``."""
    try:
        payload, i = _varint(page, p)
        hdr_len, j = _varint(page, i)
    except IndexError:
        return None
    if not 7 <= hdr_len <= 30 or payload < hdr_len:
        return None
    got = _serials(page, j, 5, limit)
    if got is None or got[1] != i + hdr_len:
        return None
    serials, body = got
    total = hdr_len + sum(_serial_len(t) or 0 for t in serials)
    if total != payload:
        return None
    local = _local_payload(payload, usable)
    res = _body(page, body, serials, limit, local - hdr_len, stores, key_ok)
    if res is None:
        return None
    return res, i + local


def _head_at(page: bytes, p: int, limit: int, usable: int, stores: set[int],
             key_ok: KeyCheck) -> tuple[int, bytes, bytes, bool, int] | None:
    """A cell whose first 4 bytes were overwritten by a freeblock header."""
    i = p + 4
    for lost_store in (True, False):
        if lost_store:                       # [payload(2), header-len, store serial] were lost
            got = _serials(page, i, 4, limit)
            hyps = [([s, *got[0]], got[1]) for s in (1, 2, 9, 8)] if got else []
        else:                                # [payload(3), header-len] were lost
            got = _serials(page, i, 5, limit)
            hyps = [got] if got else []
        for serials, body in hyps:
            lens = [_serial_len(t) for t in serials]
            if None in lens:
                continue
            hdr_len = 1 + (body - i) + (1 if lost_store else 0)
            payload = hdr_len + sum(lens)  # type: ignore[arg-type]
            local = _local_payload(payload, usable) - hdr_len
            res = _body(page, body, serials, limit, local, stores, key_ok)
            if res is not None:
                return res
    return None


def _page_header(buf: bytes, base: int, hdr: int) -> tuple[int, int, int, int]:
    t = buf[base + hdr]
    first_fb, ncells, content = struct.unpack_from(">HHH", buf, base + hdr + 1)
    return t, first_fb, ncells, content or 65536


def _tree_pages(buf: bytes, page_size: int, root: int) -> set[int]:
    pages: set[int] = set()
    todo = [root]
    npages = len(buf) // page_size
    while todo:
        n = todo.pop()
        if n in pages or not 1 <= n <= npages:
            continue
        pages.add(n)
        base, hdr = (n - 1) * page_size, (100 if n == 1 else 0)
        t, _, ncells, _ = _page_header(buf, base, hdr)
        if t in (2, 5):
            for c in range(ncells):
                cp = struct.unpack_from(">H", buf, base + hdr + 12 + 2 * c)[0]
                todo.append(struct.unpack_from(">I", buf, base + cp)[0])
            todo.append(struct.unpack_from(">I", buf, base + hdr + 8)[0])
    return pages


def _freelist_pages(buf: bytes, page_size: int) -> set[int]:
    leaves: set[int] = set()
    trunk = struct.unpack_from(">I", buf, 32)[0]
    seen = set()
    npages = len(buf) // page_size
    while trunk and trunk not in seen and 1 <= trunk <= npages:
        seen.add(trunk)
        base = (trunk - 1) * page_size
        nxt, count = struct.unpack_from(">II", buf, base)
        count = min(count, page_size // 4 - 2)
        leaves.update(struct.unpack_from(">I", buf, base + 8 + 4 * k)[0] for k in range(count))
        trunk = nxt
    return {p for p in leaves if 1 <= p <= npages}


def _scan_intact(page: bytes, start: int, end: int, usable: int, stores: set[int], key_ok: KeyCheck,
                 emit: Callable[[int, tuple[int, bytes, bytes, bool, int]], None]) -> None:
    p = start
    while p < end - 8:
        hit = _intact_at(page, p, end, usable, stores, key_ok)
        if hit:
            emit(p, hit[0])
            p = max(hit[1], p + 1)
        else:
            p += 1


def _scan_freeblock(page: bytes, start: int, end: int, usable: int, stores: set[int], key_ok: KeyCheck,
                    emit: Callable[[int, tuple[int, bytes, bytes, bool, int]], None]) -> None:
    """Intact cells, and cells whose first 4 bytes were lost to an earlier (since merged) freeblock."""
    p = start
    while p < end - 8:
        hit = _intact_at(page, p, end, usable, stores, key_ok)
        if hit:
            emit(p, hit[0])
            p = max(hit[1], p + 1)
            continue
        head = _head_at(page, p, end, usable, stores, key_ok)
        if head:
            emit(p, head)
        p += 1


def carve_object_data(buf: bytes, object_data_root: int, stores: set[int], key_ok: KeyCheck,
                      live: dict[tuple[int, bytes], str] | None = None) -> CarveResult:
    """Carve ``object_data`` cells from the free space of a raw SQLite image ``buf``.

    ``live`` maps ``(store id, key bytes)`` to the SHA-256 of the live value: a carved copy
    identical to the live row (left behind when SQLite moved a cell) adds nothing and is skipped.
    """
    live = live or {}
    res = CarveResult()
    if len(buf) < 100 or not buf.startswith(b"SQLite format 3\x00"):
        res.notes.append("not a SQLite database image")
        return res
    page_size = struct.unpack_from(">H", buf, 16)[0]
    page_size = 65536 if page_size == 1 else page_size
    usable = page_size - buf[20]
    seen: set[tuple[int, bytes, str]] = set()

    def emitter(pgno: int, base: int, source: str) -> Callable[[int, tuple[int, bytes, bytes, bool, int]], None]:
        def emit(p: int, f: tuple[int, bytes, bytes, bool, int]) -> None:
            store, key, data, complete, data_len = f
            sig = (store, key, hashlib.sha256(data).hexdigest())
            if sig in seen or live.get((store, key)) == sig[2]:
                return
            seen.add(sig)
            res.cells.append(CarvedCell(pgno, base + p, source, store, key, data, complete, data_len))
        return emit

    for pgno in sorted(_tree_pages(buf, page_size, object_data_root)):
        base, hdr = (pgno - 1) * page_size, (100 if pgno == 1 else 0)
        t, fb, ncells, content = _page_header(buf, base, hdr)
        if t != 10:
            continue
        res.pages_examined += 1
        page = buf[base:base + page_size]
        gap_start = hdr + 8 + 2 * ncells
        if content > gap_start:
            _scan_intact(page, gap_start, min(content, usable), usable, stores, key_ok,
                         emitter(pgno, base, "unallocated"))
        hops = 0
        while fb and hops < page_size // 4:
            hops += 1
            if fb + 4 > usable:
                break
            nxt, size = struct.unpack_from(">HH", page, fb)
            end = min(fb + size, usable)
            head = _head_at(page, fb, end, usable, stores, key_ok)
            if head:
                emitter(pgno, base, "freeblock-head")(fb, head)
            _scan_freeblock(page, fb + 4, end, usable, stores, key_ok, emitter(pgno, base, "freeblock"))
            if nxt and nxt <= fb:
                break
            fb = nxt
    for pgno in sorted(_freelist_pages(buf, page_size)):
        res.pages_examined += 1
        base = (pgno - 1) * page_size
        page = buf[base:base + page_size]
        _scan_intact(page, 0, usable, usable, stores, key_ok, emitter(pgno, base, "freelist"))
    return res


def read_image(path: str | Path) -> bytes:
    """The raw bytes of a database file, read-only (SQLite never opens the evidence)."""
    with open(path, "rb") as fh:
        return fh.read()
