import json

import pytest

from wmforensics.acquire import ingest_collection
from wmforensics.cli import main
from wmforensics.core.case_db import CaseDB
from wmforensics.core.custody import CustodyLog
from wmforensics.core.errors import IntegrityError
from wmforensics.core.hashing import hash_tree


def make_collection(root, run_id="RUN-01", phase="T0", bom=False):
    """Build a synthetic collection exactly like the guest script would (manifest first, then metadata)."""
    col = root / f"{run_id}_{phase}"
    (col / "browsers" / "chrome" / "Default" / "IndexedDB").mkdir(parents=True)
    (col / "browsers" / "chrome" / "Default" / "History").write_bytes(b"synthetic history")
    (col / "os" / "prefetch").mkdir(parents=True)
    (col / "os" / "prefetch" / "CHROME.EXE-0000.pf").write_bytes(b"synthetic pf")
    manifest = hash_tree(col)
    manifest.save(col / "manifest.json")
    meta = {"run_id": run_id, "phase": phase, "browser": "chrome", "mode": "private",
            "countermeasure": "none", "collected_at_utc": "2026-12-04T10:00:00Z"}
    text = json.dumps(meta)
    (col / "collection.json").write_bytes((b"\xef\xbb\xbf" if bom else b"") + text.encode())
    return col


@pytest.fixture
def case(tmp_path):
    db = CaseDB(tmp_path / "case" / "case.db", "CASE-TEST")
    custody = CustodyLog(tmp_path / "case" / "custody.jsonl")
    yield db, custody
    db.close()


def test_ingest_verified_registers_everything(tmp_path, case):
    db, custody = case
    col = make_collection(tmp_path, bom=True)
    res = ingest_collection(col, db, custody, "examiner")
    assert res.collection_id == "RUN-01:T0" and res.file_count == 2 and res.verification.ok
    assert len(db.sources()) == 2
    c = db.collections()[0]
    assert c["mode"] == "private" and c["run_info"]["browser"] == "chrome"
    entries = custody.entries()
    assert entries[-1].action == "ingest_verified" and entries[-1].sha256 == res.manifest_sha256
    assert custody.verify().ok and res.custody_head == entries[-1].entry_hash


def test_ingest_detects_tampering_after_transfer(tmp_path, case):
    db, custody = case
    col = make_collection(tmp_path)
    (col / "browsers" / "chrome" / "Default" / "History").write_bytes(b"altered in transit")
    with pytest.raises(IntegrityError):
        ingest_collection(col, db, custody, "examiner")
    assert db.collections() == [] and db.sources() == []
    last = custody.entries()[-1]
    assert last.action == "ingest_failed"
    assert last.details["problems"]["modified"] == ["browsers/chrome/Default/History"]


def test_ingest_detects_planted_file(tmp_path, case):
    db, custody = case
    col = make_collection(tmp_path)
    (col / "browsers" / "planted.txt").write_bytes(b"x")
    with pytest.raises(IntegrityError):
        ingest_collection(col, db, custody, "examiner")


def test_duplicate_ingest_refused(tmp_path, case):
    db, custody = case
    col = make_collection(tmp_path)
    ingest_collection(col, db, custody, "examiner")
    with pytest.raises(ValueError):
        ingest_collection(col, db, custody, "examiner")


def test_missing_or_incomplete_metadata(tmp_path, case):
    db, custody = case
    col = make_collection(tmp_path)
    (col / "collection.json").write_text('{"phase": "T0"}')
    with pytest.raises(ValueError):
        ingest_collection(col, db, custody, "examiner")
    (col / "collection.json").unlink()
    with pytest.raises(FileNotFoundError):
        ingest_collection(col, db, custody, "examiner")


def test_cli_ingest(tmp_path, capsys):
    col = make_collection(tmp_path)
    args = ["ingest", str(col), "--case-db", str(tmp_path / "c.db"), "--case-id", "C1",
            "--custody", str(tmp_path / "c.jsonl"), "--actor", "examiner"]
    assert main(args) == 0
    assert "OK: RUN-01:T0 verified" in capsys.readouterr().out
    assert main(args) == 2                           # already ingested
    col2 = make_collection(tmp_path, run_id="RUN-02")
    (col2 / "os" / "prefetch" / "CHROME.EXE-0000.pf").write_bytes(b"changed")
    args[1] = str(col2)
    assert main(args) == 1
    assert "FAIL" in capsys.readouterr().err
