import dataclasses
from datetime import datetime, timedelta, timezone

import pytest

from wmforensics.core.errors import IntegrityError
from wmforensics.core.models import (
    EVIDENCE_FIELDS,
    ArtifactType,
    EvidenceRecord,
    RecordState,
    ensure_utc,
)


def test_ensure_utc_converts_offsets_and_rejects_naive():
    ist = timezone(timedelta(hours=5, minutes=30))
    assert ensure_utc(datetime(2026, 12, 3, 15, 30, tzinfo=ist)) == datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc)
    assert ensure_utc("2026-12-03T15:30:00+05:30").hour == 10
    assert ensure_utc(None) is None
    with pytest.raises(ValueError):
        ensure_utc(datetime(2026, 12, 3, 10))
    with pytest.raises(TypeError):
        ensure_utc(12345)


def test_record_defaults_and_hash(make_record):
    r = make_record()
    assert r.artifact_type is ArtifactType.MESSAGE and r.record_state is RecordState.LIVE
    assert len(r.artifact_id) == 32 and r.extracted_at_utc.tzinfo is not None
    assert len(r.record_sha256) == 64 and r.verify_hash()


def test_string_enums_are_coerced(make_record):
    r = make_record(artifact_type="media", record_state="deleted")
    assert r.artifact_type is ArtifactType.MEDIA and r.record_state is RecordState.DELETED
    with pytest.raises(ValueError):
        make_record(artifact_type="not-a-type")


def test_records_are_immutable(make_record):
    r = make_record()
    with pytest.raises(dataclasses.FrozenInstanceError):
        r.content_preview = "changed"


def test_hash_changes_with_content_and_is_deterministic(make_record, t0):
    fixed = dict(artifact_id="a" * 32, extracted_at_utc=t0)
    r1 = make_record(**fixed)
    r2 = make_record(**fixed)
    r3 = make_record(**fixed, content_preview="Test msg 002")
    assert r1.record_sha256 == r2.record_sha256
    assert r1.record_sha256 != r3.record_sha256


def test_equivalent_timezones_give_same_hash(make_record, t0):
    ist = timezone(timedelta(hours=5, minutes=30))
    fixed = dict(artifact_id="b" * 32, extracted_at_utc=t0)
    a = make_record(timestamp_utc=t0, **fixed)
    b = make_record(timestamp_utc=t0.astimezone(ist), **fixed)
    assert a.timestamp_utc == b.timestamp_utc and a.record_sha256 == b.record_sha256


@pytest.mark.parametrize(
    "override",
    [
        {"case_id": ""},
        {"source_sha256": "abc"},
        {"source_sha256": None},
        {"media_sha256": "zz" * 32},
        {"timestamp_utc": datetime(2026, 1, 1)},
        {"encrypted": False, "decrypted": True},
        {"extra": {"x": object()}},
    ],
)
def test_validation_rejects_bad_input(make_record, override):
    with pytest.raises((ValueError, TypeError)):
        make_record(**override)


def test_sha256_values_are_normalised_to_lowercase(make_record):
    r = make_record(source_sha256="BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD")
    assert r.source_sha256.islower()


def test_dict_roundtrip_preserves_everything(make_record):
    r = make_record(private_mode=True, encrypted=True, extra={"keyid": 7, "note": "తెలుగు"})
    d = r.to_dict()
    assert list(d) == list(EVIDENCE_FIELDS)
    assert d["timestamp_utc"].endswith("+00:00")
    back = EvidenceRecord.from_dict(d)
    assert back == r and back.verify_hash()


def test_from_dict_accepts_db_style_values(make_record):
    import json

    d = make_record(private_mode=False).to_dict()
    d.update(encrypted=0, decrypted=0, private_mode=0, extra=json.dumps(d["extra"]))
    assert EvidenceRecord.from_dict(d).private_mode is False


def test_from_dict_detects_tampering(make_record):
    d = make_record().to_dict()
    d["content_preview"] = "tampered"
    with pytest.raises(IntegrityError):
        EvidenceRecord.from_dict(d)
    loose = EvidenceRecord.from_dict(d, verify=False)
    assert not loose.verify_hash()
