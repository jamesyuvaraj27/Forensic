import math
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest
from leveldb_fixture import (
    LogWriter,
    idb_data_key,
    idb_db_meta,
    idb_global_db_name,
    idb_store_name,
    idb_string_key,
    idb_value,
)

from wmforensics.core.hashing import hash_tree
from wmforensics.core.models import ArtifactType, RecordState
from wmforensics.parsers.base import ParseContext, to_jsonable
from wmforensics.parsers.indexeddb import default_blob_dir, indexeddb_records, scan_indexeddb
from wmforensics.parsers.leveldb_versions import VersionState as S

WA = "https://web.whatsapp.com"


def key(store: int, k: str) -> bytes:
    return idb_data_key(1, store, idb_string_key(k))


@pytest.fixture
def idb_dir(tmp_path):
    """Synthetic WhatsApp-like IndexedDB: messages are sent, one edited, one deleted."""
    d = tmp_path / "IndexedDB" / "https_web.whatsapp.com_0.indexeddb.leveldb"
    w = LogWriter()
    w.batch(
        ("put", idb_global_db_name(WA, "model-storage"), b"\x01"),
        ("put", idb_db_meta(1, 3), b"\x02"),                        # max object store id = 2
        ("put", idb_store_name(1, 1), "message".encode("utf-16-be")),
        ("put", idb_store_name(1, 2), "chat".encode("utf-16-be")),
    )
    w.batch(("put", key(1, "m1"), idb_value({"id": "m1", "body": "RUN-00-M1 hello", "t": 1765015200})))
    w.batch(("put", key(1, "m2"), idb_value({"id": "m2", "body": "RUN-00-M2 to be deleted", "t": 1765015260})))
    w.batch(("put", key(2, "c1"), idb_value({"id": "c1", "name": "test-user-b"})))
    w.batch(("put", key(1, "m1"), idb_value({"id": "m1", "body": "RUN-00-M1 hello (edited)", "t": 1765015200})))
    w.batch(("del", key(1, "m2")))
    w.batch(("put", key(1, "m3"), b"\x01\x00not-a-blink-envelope"))
    w.write(d)
    return d


def _by(scan):
    return {(e.object_store, e.key, e.seq): e for e in scan.entries}


def test_states_and_values(idb_dir):
    scan = scan_indexeddb(idb_dir)
    assert scan.damage == []
    e = _by(scan)
    assert e[("message", "m1", 5)].state is S.SUPERSEDED
    assert e[("message", "m1", 5)].value["body"] == "RUN-00-M1 hello"
    assert e[("message", "m1", 8)].state is S.CURRENT
    assert e[("message", "m1", 8)].value["body"] == "RUN-00-M1 hello (edited)"
    assert e[("message", "m2", 6)].state is S.DELETED                     # deleted message recovered
    assert e[("message", "m2", 6)].value["body"] == "RUN-00-M2 to be deleted"
    assert e[("message", "m2", 9)].state is S.TOMBSTONE and e[("message", "m2", 9)].value is None
    assert e[("chat", "c1", 7)].state is S.CURRENT
    assert {(s["object_store"], s["versions"]) for s in scan.stores} == {("message", 5), ("chat", 1)}
    assert all(x.origin == WA and x.database == "model-storage" for x in scan.entries)


def test_undecodable_record_is_reported(idb_dir):
    bad = _by(scan_indexeddb(idb_dir))[("message", "m3", 10)]
    assert bad.value is None and bad.decode_error and bad.state is S.CURRENT


def test_evidence_records(idb_dir):
    ctx = ParseContext(case_id="CASE-T", run_id="RUN-00", evidence_root=idb_dir.parent.parent, browser="chrome")
    recs = list(indexeddb_records(scan_indexeddb(idb_dir), ctx))
    assert len(recs) == 6 and all(r.artifact_type is ArtifactType.STORAGE and r.verify_hash() for r in recs)
    deleted = [r for r in recs if r.extra["leveldb_state"] == "deleted"]
    assert len(deleted) == 1 and deleted[0].record_state is RecordState.DELETED
    assert deleted[0].extra["value"]["body"] == "RUN-00-M2 to be deleted"
    assert deleted[0].extra["key"] == "m2" and len(deleted[0].extra["value_sha256"]) == 64
    assert "RUN-00-M2" in deleted[0].content_preview
    assert recs[0].source_path == "IndexedDB/https_web.whatsapp.com_0.indexeddb.leveldb/000003.log"
    assert len(list(indexeddb_records(scan_indexeddb(idb_dir), ctx, include_tombstones=False))) == 5


def test_records_of_a_deleted_database_are_recovered(tmp_path):
    """A site deletes a whole database (e.g. logout): metadata goes, records stay on disk."""
    d = tmp_path / "https_web.whatsapp.com_0.indexeddb.leveldb"
    old_name = idb_global_db_name(WA, "model-storage")
    w = LogWriter()
    w.batch(("put", old_name, b"\x03"), ("put", idb_db_meta(3, 3), b"\x01"),
            ("put", idb_store_name(3, 1), "message".encode("utf-16-be")))
    w.batch(("put", idb_data_key(3, 1, idb_string_key("m9")), idb_value({"id": "m9", "body": "RUN-00-M9"})))
    w.batch(("del", old_name), ("del", idb_db_meta(3, 3)), ("del", idb_store_name(3, 1)))   # database deleted
    w.batch(("put", idb_global_db_name(WA, "wawc"), b"\x04"), ("put", idb_db_meta(4, 3), b"\x01"),
            ("put", idb_store_name(4, 1), "user".encode("utf-16-be")))
    w.batch(("put", idb_data_key(4, 1, idb_string_key("u1")), idb_value({"id": "u1"})))
    w.write(d)

    scan = scan_indexeddb(d)
    old = next(e for e in scan.entries if e.key == "m9")
    assert old.database == "model-storage" and old.object_store == "message"   # names recovered
    assert old.database_live is False and old.state is S.CURRENT
    assert old.record_state is RecordState.DELETED and old.value["body"] == "RUN-00-M9"
    new = next(e for e in scan.entries if e.key == "u1")
    assert new.database_live is True and new.record_state is RecordState.LIVE

    (rec,) = [r for r in indexeddb_records(scan, ParseContext(case_id="C", run_id="R")) if r.extra["key"] == "m9"]
    assert rec.extra["database_state"] == "deleted" and rec.record_state is RecordState.DELETED


def test_parser_does_not_modify_evidence(idb_dir):
    before = hash_tree(idb_dir)
    list(indexeddb_records(scan_indexeddb(idb_dir), ParseContext(case_id="C", run_id="R")))
    assert hash_tree(idb_dir).by_path() == before.by_path()


def test_blob_dir_detection(tmp_path):
    ldb = tmp_path / "https_x_0.indexeddb.leveldb"
    ldb.mkdir()
    assert default_blob_dir(ldb) is None
    (tmp_path / "https_x_0.indexeddb.blob").mkdir()
    assert default_blob_dir(ldb) == tmp_path / "https_x_0.indexeddb.blob"


def test_to_jsonable_never_drops_values():
    class Odd:
        pass

    out = to_jsonable({"b": b"\x00\x01", "f": math.nan, "d": datetime(2026, 1, 1), "t": (1, 2), "o": Odd()})
    assert out["b"] == {"$bytes_b64": "AAE=", "len": 2}
    assert out["f"] == {"$float": "nan"}
    assert out["d"] == datetime(2026, 1, 1, tzinfo=timezone.utc).isoformat()
    assert out["t"] == [1, 2] and out["o"]["$type"] == "Odd"


# --- optional: real lab data (never in the repo). Set WMF_REAL_IDB to an IndexedDB *working copy*.
@pytest.mark.skipif(not os.environ.get("WMF_REAL_IDB"), reason="WMF_REAL_IDB not set (lab data, local only)")
def test_real_lab_indexeddb_matches_raw_scan():
    from wmforensics.parsers.leveldb_versions import read_raw_versions

    d = Path(os.environ["WMF_REAL_IDB"])
    scan = scan_indexeddb(d)
    raw, _ = read_raw_versions(d)
    in_stores = {(v.user_key, v.seq) for v in raw if v.user_key[:1] == b"\x00" and v.user_key[2:3] != b"\x00"}
    assert scan.entries and len(scan.entries) <= len(in_stores)
    undecoded = [e for e in scan.entries if e.decode_error]
    print(f"\n{len(scan.entries)} versions in {len(scan.stores)} stores; {len(undecoded)} undecoded; "
          f"states: { {s.value: sum(e.state is s for e in scan.entries) for s in S} }")


def test_crypto_key_material_is_withheld():
    import hashlib

    class CryptoKey:                       # same name and attributes as ccl's CryptoKey
        algorithm_type = "AesKeyAlgorithm"
        key_usage = 12
        byte_length = 32
        key_data = b"K" * 32

        def __repr__(self):
            return f"CryptoKey(key_data={self.key_data!r})"

    out = to_jsonable({"key": CryptoKey(), "_expiration": 1.0})["key"]
    assert out["key_material"] == "withheld" and out["key_data_len"] == 32
    assert out["key_data_sha256"] == hashlib.sha256(b"K" * 32).hexdigest()
    assert "KKKK" not in str(out) and "repr" not in out

