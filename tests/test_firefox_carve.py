"""Carving deleted Firefox IndexedDB rows from SQLite free space (synthetic databases only)."""
import hashlib
import sqlite3
import struct

import pytest

from firefox_fixture import HEADER, _pair, _value, idb_key, sc_value
from wmforensics.parsers import firefox_carve as fc
from wmforensics.parsers.firefox_idb import scan_firefox_idb
from wmforensics.parsers.leveldb_versions import VersionState

ORIGIN = "https://web.whatsapp.com"


def _msg(i: int, pad: int = 300) -> dict:
    return {"id": f"true_111@lid_MSG{i:04d}", "type": "chat", "t": 1796749000 + i, "ack": 1,
            "note": "x" * pad}


def make_db(path, rows, *, delete=(), update=(), page_size=4096):
    """A Firefox-like IDB file (``object_data`` WITHOUT ROWID), then deletes/updates rows."""
    conn = sqlite3.connect(path)
    conn.executescript(
        f"PRAGMA page_size={page_size}; PRAGMA auto_vacuum=NONE; PRAGMA secure_delete=OFF;"
        "CREATE TABLE database (name TEXT, origin TEXT, version INTEGER, last_vacuum_time INTEGER, "
        "last_analyze_time INTEGER, last_vacuum_size INTEGER);"
        "CREATE TABLE object_store (id INTEGER PRIMARY KEY, auto_increment INTEGER, name TEXT, key_path TEXT);"
        "CREATE TABLE object_data (object_store_id INTEGER NOT NULL, key BLOB NOT NULL, "
        "index_data_values BLOB DEFAULT NULL, file_ids TEXT, data BLOB NOT NULL, "
        "PRIMARY KEY (object_store_id, key)) WITHOUT ROWID;")
    conn.execute("INSERT INTO database VALUES ('model-storage', ?, 1, 0, 0, 0)", (ORIGIN,))
    conn.execute("INSERT INTO object_store VALUES (36, 0, 'message', 'id')")
    for i, v in rows:
        conn.execute("INSERT INTO object_data VALUES (36, ?, NULL, NULL, ?)", (idb_key(v["id"]), sc_value(v)))
    conn.commit()
    for i in delete:
        conn.execute("DELETE FROM object_data WHERE key = ?", (idb_key(_msg(i)["id"]),))
    for i, v in update:
        conn.execute("UPDATE object_data SET data = ? WHERE key = ?", (sc_value(v), idb_key(v["id"])))
    conn.commit()
    conn.close()
    return path


def _carved(scan):
    return [e for e in scan.entries if e.file_type.startswith("sqlite-carved")]


def test_deleted_rows_are_carved_and_marked_deleted(tmp_path):
    rows = [(i, _msg(i)) for i in range(40)]
    db = make_db(tmp_path / "1x.sqlite", rows, delete=(5, 6, 20))
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    scan = scan_firefox_idb(db)
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before        # evidence untouched
    live = [e for e in scan.entries if e.state is VersionState.CURRENT]
    assert len(live) == 37
    deleted = {e.value["id"] for e in _carved(scan) if e.state is VersionState.DELETED and e.value}
    assert {f"true_111@lid_MSG{i:04d}" for i in (5, 6, 20)} <= deleted
    for e in _carved(scan):
        assert e.object_store == "message" and e.key == e.value["id"]
        assert e.value["type"] == "chat"


def test_rewritten_rows_leave_superseded_copies(tmp_path):
    rows = [(i, _msg(i)) for i in range(30)]
    new = {**_msg(7), "note": "".join(chr(65 + (n * 7) % 26) for n in range(900)), "ack": 3}  # larger: no slot reuse
    scan = scan_firefox_idb(make_db(tmp_path / "2x.sqlite", rows, update=[(7, new)]))
    sup = [e for e in _carved(scan) if e.state is VersionState.SUPERSEDED]
    assert any(e.value and e.value["id"] == new["id"] and e.value["ack"] == 1 for e in sup)
    live = [e for e in scan.entries if e.state is VersionState.CURRENT and e.key == new["id"]]
    assert live[0].value["ack"] == 3


def test_freed_pages_are_carved(tmp_path):
    rows = [(i, _msg(i)) for i in range(120)]
    db = make_db(tmp_path / "3x.sqlite", rows, delete=range(10, 110))
    buf = db.read_bytes()
    assert struct.unpack_from(">I", buf, 36)[0] > 0                      # freelist is not empty
    scan = scan_firefox_idb(db)
    ids = {e.value["id"] for e in _carved(scan) if e.value and e.state is VersionState.DELETED}
    assert len(ids) >= 50
    assert any(e.file_type == "sqlite-carved:freelist" for e in _carved(scan))


def test_carving_can_be_disabled_and_no_false_positives_without_deletes(tmp_path):
    rows = [(i, _msg(i)) for i in range(30)]
    db = make_db(tmp_path / "4x.sqlite", rows)
    assert _carved(scan_firefox_idb(db)) == []
    db2 = make_db(tmp_path / "5x.sqlite", rows, delete=(3,))
    assert _carved(scan_firefox_idb(db2, carve=False)) == []
    assert "not yet carved" in scan_firefox_idb(db2, carve=False).damage[0]


def test_truncated_cell_is_partially_decoded(tmp_path):
    rows = [(i, _msg(i)) for i in range(30)]
    db = make_db(tmp_path / "6x.sqlite", rows, delete=(12,))
    buf = bytearray(db.read_bytes())
    key = idb_key(_msg(12)["id"])
    hits, at = [], buf.find(key)
    while at > 0:
        hits.append(at)
        at = buf.find(key, at + 1)
    head = None
    for at in hits:                               # the copy that heads a freeblock on a leaf page
        base = at // 4096 * 4096
        fb = struct.unpack_from(">H", buf, base + 1)[0]
        if buf[base] == 10 and fb and fb < at - base < fb + 12:
            head = (base, fb, at)
    assert head, "deleted row did not leave a freeblock"
    base, fb, at = head
    for other in hits:                            # remove the stale copies elsewhere
        if other != at:
            buf[other:other + len(key)] = bytes(len(key))
    # a later write shrank the free block: only 100 bytes of the value are left
    struct.pack_into(">H", buf, base + fb + 2, (at - base - fb) + len(key) + 100)
    damaged = tmp_path / "7x.sqlite"
    damaged.write_bytes(bytes(buf))
    got = [e for e in _carved(scan_firefox_idb(damaged)) if e.value and e.value.get("id") == _msg(12)["id"]]
    assert len(got) == 1
    e = got[0]
    assert e.file_type == "sqlite-carved:freeblock-head" and e.state is VersionState.DELETED
    assert e.value["type"] == "chat" and e.raw_value_len == 100
    assert "value truncated, 100 of" in e.decode_error


def test_carved_value_fallbacks():
    from wmforensics.parsers.firefox_idb import _carved_value
    data = sc_value(_msg(1))
    full = fc.CarvedCell(1, 0, "freeblock", 36, b"", data, True, len(data))
    assert _carved_value(full)[1] is None
    broken = fc.CarvedCell(1, 0, "freeblock", 36, b"", data[:-5] + bytes([0xFF]) * 5, True, len(data))
    value, err = _carved_value(broken)
    assert "carved (freeblock)" in err


def test_snappy_partial_and_structured_clone_partial():
    import snappy
    raw = _pair(HEADER, 0) + _value({"id": "abc", "t": 5, "nested": {"a": None, "b": True}, "x": 1.5})
    comp = snappy.compress(raw)
    out, ok = fc.snappy_partial(comp)
    assert ok and out == raw
    obj, why = fc.partial_structured_clone(out)
    assert why is None and obj == {"id": "abc", "t": 5, "nested": {"a": None, "b": True}, "x": 1.5}
    cut, ok = fc.snappy_partial(comp[: len(comp) // 2])
    assert not ok and raw.startswith(cut)
    obj, why = fc.partial_structured_clone(raw[:52])
    assert why == "truncated" and obj["id"] == "abc"
    assert fc.partial_structured_clone(b"\x00" * 8) == (None, "no structured-clone header")
    assert fc.snappy_partial(b"") == (b"", False)


def test_non_sqlite_image_is_reported():
    res = fc.carve_object_data(b"not a database" * 20, 2, {1}, lambda k: True)
    assert res.cells == [] and res.notes == ["not a SQLite database image"]


@pytest.mark.parametrize("payload,expected", [(500, 500), (1002, 1002), (3000, None)])
def test_local_payload(payload, expected):
    got = fc._local_payload(payload, 4096)
    if expected is None:
        assert got < payload
    else:
        assert got == expected
