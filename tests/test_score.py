"""Scoring against ground truth, on synthetic records only (no lab data in the repository)."""
import csv
import json

import pytest

from wmforensics.cli import main
from wmforensics.eval.score import (
    load_ground_truth, parse_action, parse_tz, score_run, survival,
)

GT_ROWS = [
    # id, from, type, action, HH:MM
    ("G1", "A", "text", "keep", "22:00"),
    ("G2", "B", "image", "keep", "22:00"),
    ("G3", "A", "text", "DELETE FOR EVERYONE (A)", "22:01"),
    ("G4", "A", "text", "EDIT to: something", "22:24"),
    ("G5", "A", "text", "DELETE FOR ME (A)", "22:29"),
    ("G6", "B", "text", "keep", "22:40"),
    ("G7", "A", "text", "keep", "23:00"),          # not done -> ignored
]


def write_gt(path):
    cols = ["id", "from", "to", "type", "content_to_send", "action_after_sending",
            "sent_time_IST_HH:MM", "done_Y/N", "notes", "sent_date", "actual_text_sent", "action_time_IST"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for i, frm, typ, act, hhmm in GT_ROWS:
            w.writerow({"id": i, "from": frm, "to": "B" if frm == "A" else "A", "type": typ,
                        "content_to_send": "dummy", "action_after_sending": act, "sent_time_IST_HH:MM": hhmm,
                        "done_Y/N": "N" if i == "G7" else "Y", "sent_date": "2026-12-08"})
    return path


def rec(key, ts, msg_type="chat", from_me=True, body="b1", lifecycle=(), state="current", enc=True):
    return {"artifact_type": "message", "timestamp_utc": ts, "encrypted": enc, "decrypted": False,
            "content_preview": None,
            "extra": {"msg_key": key, "msg_type": msg_type, "from_me": from_me, "lifecycle": list(lifecycle),
                      "leveldb_state": state, "opaque": {"data_sha256": body}}}


def full_records():
    # 22:00 IST = 16:30 UTC
    return [
        rec("k1", "2026-12-08T16:30:09+00:00"),
        rec("k2", "2026-12-08T16:30:40+00:00", msg_type="image", from_me=False),
        rec("k3", "2026-12-08T16:31:23+00:00", lifecycle=["revoked", "pre_revoke_copy"], state="deleted"),
        rec("k3r", "2026-12-08T16:31:23+00:00", msg_type="revoked", lifecycle=["revoke_marker"]),
        rec("k4", "2026-12-08T16:54:49+00:00", body="old", lifecycle=["edited"], state="superseded"),
        rec("k4", "2026-12-08T16:54:49+00:00", body="new", lifecycle=["edited"]),
        rec("k5", "2026-12-08T16:59:59+00:00", lifecycle=["removed"], state="deleted"),
        rec("k6", "2026-12-08T17:10:05+00:00", from_me=False),
        rec("noise", "2026-12-08T10:00:00+00:00"),
        {"artifact_type": "chat", "timestamp_utc": "2026-12-08T16:30:00+00:00", "extra": {}},
    ]


@pytest.fixture
def items(tmp_path):
    return load_ground_truth(write_gt(tmp_path / "gt.csv"))


def test_parse_helpers():
    assert parse_tz("+05:30").utcoffset(None).total_seconds() == 19800
    assert parse_tz("-0400").utcoffset(None).total_seconds() == -14400
    with pytest.raises(ValueError):
        parse_tz("IST")
    assert parse_action("DELETE FOR EVERYONE (B)") == "delete_everyone"
    assert parse_action("delete for me") == "delete_me"
    assert parse_action("EDIT to: x") == "edit"
    assert parse_action("keep") == "keep"


def test_ground_truth_loading(items):
    assert [i.item_id for i in items] == ["G1", "G2", "G3", "G4", "G5", "G6"]
    assert items[0].sent_utc.isoformat() == "2026-12-08T16:30:00+00:00"
    assert items[1].from_me is False and items[1].kind == "image"


def test_ground_truth_missing_time(tmp_path):
    p = tmp_path / "bad.csv"
    p.write_text("id,from,type,action_after_sending,sent_time_IST_HH:MM,done_Y/N,sent_date\n"
                 "X1,A,text,keep,,Y,2026-12-08\n", encoding="utf-8")
    with pytest.raises(ValueError, match="X1"):
        load_ground_truth(p)


def test_full_recovery(items):
    s = score_run("full", items, full_records())
    by = {i.item_id: i for i in s.items}
    assert s.arr == 1.0 and s.deleted_recovery == 1.0 and s.pre_edit_recovery == 1.0
    assert s.dsr == 0.0
    assert by["G3"].marker_found and by["G3"].original_recovered and by["G3"].deletion_evidenced
    assert by["G4"].edit_evidenced and by["G4"].versions == 2
    assert by["G5"].deletion_evidenced
    assert by["G1"].ts_error_s == 0.0
    # G6 at 22:40 IST = 17:10 UTC; record 17:10:05 is inside the minute
    assert by["G6"].present and by["G6"].ts_error_s == 0.0
    assert s.summary()["present"] == 6


def test_marker_only_and_missing(items):
    recs = [r for r in full_records() if r["extra"].get("msg_key") not in ("k3", "k5")]
    recs = [r for r in recs if not (r["extra"].get("msg_key") == "k4" and r["extra"]["opaque"]["data_sha256"] == "old")]
    s = score_run("partial", items, recs)
    by = {i.item_id: i for i in s.items}
    assert by["G3"].present and by["G3"].marker_found and not by["G3"].original_recovered
    assert not by["G5"].present
    assert by["G4"].edit_evidenced and not by["G4"].pre_edit_recovered
    assert s.deleted_recovery == 0.0 and s.pre_edit_recovery == 0.0
    assert s.arr == pytest.approx(5 / 6)


def test_direction_type_and_tolerance(items):
    # wrong direction, wrong type, and outside the minute + tolerance: nothing may match G1
    recs = [rec("a", "2026-12-08T16:30:09+00:00", from_me=False),
            rec("b", "2026-12-08T16:30:09+00:00", msg_type="image"),
            rec("c", "2026-12-08T16:32:30+00:00")]
    by = {i.item_id: i for i in score_run("x", items[:1], recs).items}
    assert not by["G1"].present
    # within tolerance (40 s after the minute ends): matched, error counted
    by = {i.item_id: i for i in score_run("y", items[:1], [rec("d", "2026-12-08T16:31:40+00:00")]).items}
    assert by["G1"].present and by["G1"].ts_error_s == 40.0


def test_each_key_matches_once(items):
    two = [i for i in items if i.item_id == "G1"] * 2
    s = score_run("dup", two, [rec("only", "2026-12-08T16:30:09+00:00")])
    assert [i.present for i in s.items] == [True, False]


def test_empty_run_rates(items):
    s = score_run("empty", items, [])
    assert s.arr == 0.0 and s.dsr is None and s.mae_s is None and s.max_err_s is None
    assert score_run("none", [], []).arr is None


def test_survival(items):
    base = score_run("t0", items, full_records())
    later = score_run("t1", items, [r for r in full_records() if r["extra"].get("msg_key") != "k5"])
    esr = survival(base, later)
    assert esr["esr"] == pytest.approx(5 / 6)
    assert esr["esr_deleted"] == 0.5
    assert esr["esr_pre_edit"] == 1.0
    assert survival(score_run("e", items, []), later) == {"esr": None, "esr_deleted": None, "esr_pre_edit": None}


def test_cli_score(tmp_path, capsys):
    gt = write_gt(tmp_path / "gt.csv")
    t0, t1 = tmp_path / "t0.jsonl", tmp_path / "t1.jsonl"
    t0.write_text("\n".join(json.dumps(r) for r in full_records()) + "\n", encoding="utf-8")
    t1.write_text("\n".join(json.dumps(r) for r in full_records() if r["extra"].get("msg_key") != "k5"),
                  encoding="utf-8")
    out, items_out = tmp_path / "s.csv", tmp_path / "i.csv"
    assert main(["score", "--ground-truth", str(gt), "--baseline", "T0", f"app@T0={t0}", f"app@T1H={t1}",
                 "-o", str(out), "--items-out", str(items_out)]) == 0
    text = capsys.readouterr().out
    assert "app@T1H" in text and "not found: G5" in text
    rows = list(csv.DictReader(open(out, encoding="utf-8")))
    assert rows[1]["esr_deleted"] == "0.5"
    assert len(list(csv.DictReader(open(items_out, encoding="utf-8")))) == 12
    # label from file stem, no baseline
    assert main(["score", "--ground-truth", str(gt), str(t0)]) == 0
    assert "t0" in capsys.readouterr().out


def test_cli_score_errors(tmp_path, capsys):
    gt = write_gt(tmp_path / "gt.csv")
    assert main(["score", "--ground-truth", str(gt), str(tmp_path / "missing.jsonl")]) == 2
    f = tmp_path / "r.jsonl"
    f.write_text("", encoding="utf-8")
    assert main(["score", "--ground-truth", str(gt), "--baseline", "nope", f"a@T0={f}"]) == 2
    assert "matches no run" in capsys.readouterr().err
