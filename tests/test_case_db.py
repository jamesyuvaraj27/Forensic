import csv
import json
import sqlite3

import pytest

from wmforensics.core.case_db import CaseDB
from wmforensics.core.errors import CaseMismatchError, IntegrityError
from wmforensics.core.models import ArtifactType

SHA = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


@pytest.fixture
def db(tmp_path):
    with CaseDB(tmp_path / "case.db", "CASE-TEST") as d:
        yield d


def test_meta_created(db):
    m = db.meta()
    assert m["case_id"] == "CASE-TEST" and m["schema_version"] == "1" and "tool_version" in m


def test_reopen_same_case_and_reject_other_case(tmp_path):
    path = tmp_path / "case.db"
    CaseDB(path, "CASE-A").close()
    CaseDB(path, "CASE-A").close()
    with pytest.raises(CaseMismatchError):
        CaseDB(path, "CASE-B")
    with pytest.raises(ValueError):
        CaseDB(tmp_path / "x.db", "")


def test_sources_are_deduplicated(db):
    a = db.add_source("evidence/a.zip", SHA, 3, "profile copy")
    b = db.add_source("evidence/a.zip", SHA.upper(), 3)
    assert a == b and len(db.sources()) == 1


def test_records_roundtrip_ordered_by_time(db, make_record, minutes):
    recs = [make_record(timestamp_utc=minutes(m), content_preview=f"msg {m}") for m in (5, 1, 3)]
    recs.append(make_record(timestamp_utc=None, content_preview="undated"))
    assert db.add_records(recs) == 4 and db.count() == 4
    got = list(db.iter_records())
    assert [r.content_preview for r in got] == ["msg 1", "msg 3", "msg 5", "undated"]
    assert db.get(recs[0].artifact_id) == recs[0]
    assert db.get("missing") is None


def test_filters(db, make_record):
    db.add_records([
        make_record(app="whatsapp_web", artifact_type=ArtifactType.MESSAGE),
        make_record(app="telegram_web", artifact_type=ArtifactType.MESSAGE),
        make_record(app="whatsapp_web", artifact_type=ArtifactType.MEDIA, run_id="RUN-002"),
    ])
    assert len(list(db.iter_records(app="whatsapp_web"))) == 2
    assert len(list(db.iter_records(artifact_type=ArtifactType.MEDIA))) == 1
    assert len(list(db.iter_records(run_id="RUN-002"))) == 1


def test_insert_is_atomic(db, make_record):
    ok = make_record()
    other_case = make_record(case_id="CASE-OTHER")
    with pytest.raises(CaseMismatchError):
        db.add_records([ok, other_case])
    assert db.count() == 0
    db.add_records([ok])
    with pytest.raises(sqlite3.IntegrityError):
        db.add_records([make_record(), ok])  # duplicate artifact_id
    assert db.count() == 1


def test_rejects_record_with_bad_hash(db, make_record):
    import dataclasses

    bad = dataclasses.replace(make_record(), record_sha256="0" * 64)
    with pytest.raises(IntegrityError):
        db.add_records([bad])


def test_detects_tampering_inside_database(db, make_record):
    r1, r2 = make_record(), make_record(content_preview="second")
    db.add_records([r1, r2])
    db.conn.execute("UPDATE evidence SET content_preview = 'edited' WHERE artifact_id = ?", (r2.artifact_id,))
    db.conn.commit()
    assert db.verify_records() == [r2.artifact_id]
    with pytest.raises(IntegrityError):
        list(db.iter_records())


def test_exports(db, make_record, tmp_path):
    db.add_records([make_record(extra={"k": 1}), make_record(content_preview="తెలుగు")])
    jl, cs = tmp_path / "out.jsonl", tmp_path / "out.csv"
    assert db.export_jsonl(jl) == 2 and db.export_csv(cs) == 2
    lines = [json.loads(x) for x in jl.read_text(encoding="utf-8").splitlines()]
    assert {x["content_preview"] for x in lines} == {"Test msg 001", "తెలుగు"}
    with open(cs, encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 2 and "record_sha256" in rows[0]
