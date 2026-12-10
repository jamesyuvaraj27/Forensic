"""Tests for the read-only RAM / .vmrs memory marker scanner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from wmforensics.cli import main
from wmforensics.core.hashing import sha256_file
from wmforensics.core.models import ArtifactType, RecordState
from wmforensics.parsers.base import ParseContext
from wmforensics.parsers.memory import (
    MemoryMarker,
    markers_from_ground_truth,
    memory_records,
    scan_memory_file,
)


def test_scan_memory_crosses_chunk_boundaries_without_double_counting(tmp_path: Path) -> None:
    dump = tmp_path / "sample.vmrs"
    u16 = "WMF-02".encode("utf-16le")
    # Place markers so they straddle 8-byte chunk boundaries.
    payload = (
        b"\x00\x00\x00\x00\x00\x00WMF-01"
        + b"____"
        + u16
        + b"____"
        + b"web.whatsapp.com"
        + b"\x00\x00"
    )
    dump.write_bytes(payload)
    before = sha256_file(dump)

    hits = scan_memory_file(
        dump,
        markers=[
            MemoryMarker(label="m1", text="WMF-01"),
            MemoryMarker(label="m2", text="WMF-02"),
            MemoryMarker(label="missing", text="NOT_PRESENT"),
        ],
        chunk_bytes=8,
    )

    assert sha256_file(dump) == before
    by_key = {(h.label, h.encoding): h for h in hits}
    assert set(by_key) == {
        ("origin_whatsapp", "utf-8"),
        ("m1", "utf-8"),
        ("m2", "utf-16le"),
    }
    assert by_key[("m1", "utf-8")].hit_count == 1
    assert by_key[("m1", "utf-8")].sample_offsets == (6,)
    assert by_key[("m2", "utf-16le")].hit_count == 1
    assert by_key[("origin_whatsapp", "utf-8")].hit_count == 1


def test_markers_from_ground_truth_extracts_pre_and_post_edit(tmp_path: Path) -> None:
    csv_path = tmp_path / "seed.csv"
    csv_path.write_text(
        "id,from,to,type,content_to_send,action_after_sending,sent_time_IST_HH:MM,done_Y/N,notes,sent_date,actual_text_sent,action_time_IST\n"
        "T01,A,B,text,WMF5B-01 hello,keep,10:35,Y,,2026-12-10,WMF5B-01 hello,\n"
        "T02,A,B,image,\"stock photo, caption: test\",keep,10:36,Y,,2026-12-10,stock photo,\n"
        "T03,A,B,text,WMF5B-03 old text,EDIT to: WMF5B-03 new text,10:37,Y,,2026-12-10,WMF5B-03 old text,10:37\n",
        encoding="utf-8",
    )

    markers = markers_from_ground_truth(csv_path)
    pairs = [(m.label, m.text) for m in markers]
    assert ("T01:tag", "WMF5B-01") in pairs
    assert ("T01:sent", "WMF5B-01 hello") in pairs
    assert ("T03:tag", "WMF5B-03") in pairs
    assert ("T03:sent", "WMF5B-03 old text") in pairs
    assert ("T03:edited", "WMF5B-03 new text") in pairs
    assert all("stock photo" not in m.text for m in markers)


def test_memory_records_and_cli_export(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    dump = tmp_path / "private_closed.vmrs"
    dump.write_bytes(
        b"header\x00"
        + b"model-storage\x00"
        + b"WMF5B-01 private test\x00"
        + "WMF5B-01".encode("utf-16le")
    )
    csv_path = tmp_path / "seed.csv"
    csv_path.write_text(
        "id,from,to,type,content_to_send,action_after_sending,actual_text_sent\n"
        "T01,A,B,text,WMF5B-01 private test,keep,WMF5B-01 private test\n",
        encoding="utf-8",
    )
    out_jsonl = tmp_path / "mem.jsonl"
    before = sha256_file(dump)

    ctx = ParseContext(case_id="WMF-TEST", run_id="R5B", private_mode=True)
    recs = list(memory_records(dump, ctx, markers=markers_from_ground_truth(csv_path)))
    assert recs
    assert all(r.record_state == RecordState.MEMORY for r in recs)
    assert all(r.private_mode is True for r in recs)
    assert all(r.content_preview is None for r in recs)
    assert any(r.artifact_type == ArtifactType.STORAGE and r.extra["marker"] == "idb_model_storage" for r in recs)
    assert any(r.artifact_type == ArtifactType.MESSAGE and r.extra["marker"] == "T01:sent" for r in recs)

    rc = main([
        "parse",
        "memory",
        str(dump),
        "--run-id",
        "R5B",
        "--private",
        "--ground-truth",
        str(csv_path),
        "-o",
        str(out_jsonl),
    ])
    assert rc == 0
    assert sha256_file(dump) == before
    out = capsys.readouterr().out
    assert "memory=" in out
    lines = [json.loads(line) for line in out_jsonl.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == len(recs)
    assert all(row["record_state"] == "memory" for row in lines)
