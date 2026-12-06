from datetime import datetime, timedelta, timezone

import pytest
from leveldb_fixture import LogWriter, ls_key, ls_meta, ls_string

from wmforensics.core.hashing import hash_tree, sha256_file
from wmforensics.core.models import ArtifactType, RecordState
from wmforensics.parsers.base import ParseContext
from wmforensics.parsers.leveldb_versions import VersionState as S
from wmforensics.parsers.localstorage import (
    decode_prefixed_string,
    local_storage_records,
    parse_meta,
    scan_local_storage,
)

WA = "https://web.whatsapp.com"
TG = "https://web.telegram.org"
EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
T1 = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
T2 = T1 + timedelta(minutes=5)
T3 = T1 + timedelta(minutes=9)


def wk(t: datetime) -> int:
    return (t - EPOCH) // timedelta(microseconds=1)


@pytest.fixture
def ls_dir(tmp_path):
    """Synthetic Local Storage written in Chromium's real batch order (items first, META last)."""
    d = tmp_path / "evidence" / "browsers" / "chrome" / "Default" / "Local Storage" / "leveldb"
    w = LogWriter()
    w.batch(("put", b"VERSION", b"1"))
    w.batch(                                                     # commit 1 (T1)
        ("put", ls_key(WA, "last-wid"), ls_string("test-user-b@c.us")),
        ("put", ls_key(WA, "draft"), ls_string("RUN-00-M1 hello")),
        ("put", ls_key(WA, "ключ", utf16=True), ls_string("значение", utf16=True)),
        ("put", b"METAACCESS:" + WA.encode(), ls_meta(wk(T1), 0)),
        ("put", b"META:" + WA.encode(), ls_meta(wk(T1), 64)),
    )
    w.batch(                                                     # commit 2 (T2)
        ("put", ls_key(WA, "last-wid"), ls_string("test-user-c@c.us")),
        ("del", ls_key(WA, "draft")),
        ("put", b"META:" + WA.encode(), ls_meta(wk(T2), 48)),
    )
    w.batch(                                                     # other origin (T3)
        ("put", ls_key(TG, "tg-auth"), b"\x07bad-prefix"),
        ("put", b"META:" + TG.encode(), ls_meta(wk(T3), 10)),
    )
    w.write(d)
    return d


def _by(scan):
    return {(e.script_key, e.seq): e for e in scan.entries}


def test_prefixed_strings_and_meta():
    assert decode_prefixed_string(b"\x01abc") == "abc"
    assert decode_prefixed_string(b"\x00" + "é€".encode("utf-16-le")) == "é€"
    with pytest.raises(ValueError):
        decode_prefixed_string(b"\x05x")
    assert parse_meta(ls_meta(123456789, 42)) == {1: 123456789, 2: 42}


def test_states_values_and_commit_times(ls_dir):
    scan = scan_local_storage(ls_dir)
    assert scan.damage == [] and scan.other_keys == 1
    e = _by(scan)
    # last-wid: overwritten in commit 2
    assert e[("last-wid", 2)].state is S.SUPERSEDED and e[("last-wid", 2)].value == "test-user-b@c.us"
    assert e[("last-wid", 7)].state is S.CURRENT and e[("last-wid", 7)].value == "test-user-c@c.us"
    # draft: deleted in commit 2; the deleted value is recovered
    assert e[("draft", 3)].state is S.DELETED and e[("draft", 3)].value == "RUN-00-M1 hello"
    assert e[("draft", 8)].state is S.TOMBSTONE and e[("draft", 8)].value is None
    # UTF-16 key and value
    assert e[("ключ", 4)].value == "значение" and e[("ключ", 4)].state is S.CURRENT
    # commit time comes from the META that CLOSES the batch
    assert e[("last-wid", 2)].commit_time_utc == T1
    assert e[("draft", 3)].commit_time_utc == T1
    assert e[("last-wid", 7)].commit_time_utc == T2
    assert e[("draft", 8)].commit_time_utc == T2      # deletion time of the draft
    assert scan.origins[WA] == {"last_accessed_utc": T1, "last_modified_utc": T2}


def test_undecodable_value_is_kept_and_flagged(ls_dir):
    e = _by(scan_local_storage(ls_dir))[("tg-auth", 10)]
    assert e.value is None and "unknown string prefix" in e.decode_error
    assert e.commit_time_utc == T3 and e.storage_key == TG


def test_batch_without_closing_meta_has_no_time(tmp_path):
    w = LogWriter()
    w.batch(("put", ls_key(WA, "a"), ls_string("1")), ("put", b"META:" + WA.encode(), ls_meta(wk(T1), 1)))
    w.batch(("put", ls_key(WA, "b"), ls_string("2")))           # no META: browser crashed mid-commit
    w.write(tmp_path)
    e = _by(scan_local_storage(tmp_path))
    assert e[("a", 1)].commit_time_utc == T1
    assert e[("b", 3)].commit_time_utc is None


def test_evidence_records(ls_dir):
    root = ls_dir.parents[4]
    ctx = ParseContext(case_id="CASE-T", run_id="RUN-00", evidence_root=root, browser="chrome", profile="Default")
    recs = list(local_storage_records(scan_local_storage(ls_dir), ctx))
    assert len(recs) == 6
    assert all(r.artifact_type is ArtifactType.STORAGE and r.verify_hash() for r in recs)
    log = ls_dir / "000003.log"
    assert {r.source_path for r in recs} == {"browsers/chrome/Default/Local Storage/leveldb/000003.log"}
    assert {r.source_sha256 for r in recs} == {sha256_file(log)}
    deleted = [r for r in recs if r.extra["leveldb_state"] == "deleted"]
    assert len(deleted) == 1 and deleted[0].record_state is RecordState.DELETED
    assert deleted[0].content_preview == "draft = RUN-00-M1 hello" and deleted[0].timestamp_utc == T1
    no_tomb = list(local_storage_records(scan_local_storage(ls_dir), ctx, include_tombstones=False))
    assert len(no_tomb) == 5


def test_parser_does_not_modify_evidence(ls_dir):
    before = hash_tree(ls_dir)
    ctx = ParseContext(case_id="CASE-T", run_id="RUN-00")
    list(local_storage_records(scan_local_storage(ls_dir), ctx))
    after = hash_tree(ls_dir)
    assert before.by_path() == after.by_path()


def test_cli_parse_localstorage(ls_dir, tmp_path, capsys):
    import json

    from wmforensics.cli import main

    out = tmp_path / "ls.jsonl"
    assert main(["parse", "localstorage", str(ls_dir), "--run-id", "RUN-00", "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "6 record(s)" in text and "deleted=1" in text and "tombstone=1" in text
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 6 and {r["artifact_type"] for r in rows} == {"storage"}
