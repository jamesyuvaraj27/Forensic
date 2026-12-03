import json
from datetime import datetime, timezone

import pytest

from wmforensics.core.custody import GENESIS_HASH, CustodyLog

SHA = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def _populated(tmp_path, n=3):
    log = CustodyLog(tmp_path / "custody.jsonl")
    for i in range(n):
        log.append("examiner1", "acquire", f"profile_{i}", sha256=SHA, details={"i": i})
    return log


def _rewrite(log, mutate):
    lines = log.path.read_text(encoding="utf-8").splitlines()
    lines = mutate(lines)
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_empty_log_head_and_verify(tmp_path):
    log = CustodyLog(tmp_path / "none.jsonl")
    assert log.head() == (0, GENESIS_HASH)
    v = log.verify()
    assert v.ok and v.count == 0


def test_append_builds_valid_chain(tmp_path):
    log = _populated(tmp_path)
    entries = log.entries()
    assert [e.seq for e in entries] == [1, 2, 3]
    assert entries[0].prev_hash == GENESIS_HASH
    assert entries[1].prev_hash == entries[0].entry_hash
    v = log.verify()
    assert v.ok and v.count == 3 and v.head == entries[-1].entry_hash
    assert log.head() == (3, entries[-1].entry_hash)


def test_timestamps_are_utc_and_naive_rejected(tmp_path):
    log = CustodyLog(tmp_path / "c.jsonl")
    e = log.append("a", "b", "c", timestamp=datetime(2026, 1, 1, 12, tzinfo=timezone.utc))
    assert e.timestamp_utc.endswith("+00:00")
    with pytest.raises(ValueError):
        log.append("a", "b", "c", timestamp=datetime(2026, 1, 1, 12))


def test_required_fields_and_serialisable_details(tmp_path):
    log = CustodyLog(tmp_path / "c.jsonl")
    with pytest.raises(ValueError):
        log.append("", "acquire", "x")
    with pytest.raises(TypeError):
        log.append("a", "b", "c", details={"bad": object()})
    assert not log.path.exists()  # nothing written on failure


def test_detects_modified_entry(tmp_path):
    log = _populated(tmp_path)

    def tamper(lines):
        d = json.loads(lines[1])
        d["target"] = "something_else"
        lines[1] = json.dumps(d)
        return lines

    _rewrite(log, tamper)
    v = log.verify()
    assert not v.ok and v.line == 2 and "modified" in v.error


def test_detects_deleted_middle_entry(tmp_path):
    log = _populated(tmp_path)
    _rewrite(log, lambda lines: [lines[0], lines[2]])
    v = log.verify()
    assert not v.ok and v.line == 2


def test_detects_reordered_entries(tmp_path):
    log = _populated(tmp_path)
    _rewrite(log, lambda lines: [lines[1], lines[0], lines[2]])
    assert not log.verify().ok


def test_detects_recomputed_hash_forgery(tmp_path):
    """Rewriting an entry AND its own hash still breaks the link to the next entry."""
    log = _populated(tmp_path)
    entries = log.entries()

    def forge(lines):
        from dataclasses import asdict, replace

        forged = replace(entries[0], target="forged")
        forged = replace(forged, entry_hash=forged.compute_hash())
        lines[0] = json.dumps(asdict(forged))
        return lines

    _rewrite(log, forge)
    v = log.verify()
    assert not v.ok and v.line == 2


def test_truncation_detected_only_with_external_anchor(tmp_path):
    log = _populated(tmp_path)
    _, anchor = log.head()
    _rewrite(log, lambda lines: lines[:2])
    assert log.verify().ok                     # documented limitation
    v = log.verify(expected_head=anchor)
    assert not v.ok and "anchor" in v.error


def test_garbage_line_reported(tmp_path):
    log = _populated(tmp_path)
    _rewrite(log, lambda lines: lines + ["{not json"])
    v = log.verify()
    assert not v.ok and "unparseable" in v.error
