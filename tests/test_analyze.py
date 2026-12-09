"""End-to-end `analyze` on a synthetic collection (no lab data in the repository)."""
import csv
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from firefox_fixture import write_db
from leveldb_fixture import (
    UNDEFINED, LogWriter, idb_data_key, idb_db_meta, idb_global_db_name, idb_store_name, idb_string_key,
    idb_value,
)

from wmforensics.cli import main
from wmforensics.core import CustodyLog, IntegrityError
from wmforensics.core.hashing import hash_tree
from wmforensics.report.analyze import analyze_collection

CHAT = "1000000000001@lid"
ME = "2000000000001@c.us"
TO = {"_serialized": CHAT, "server": "lid", "user": "1000000000001"}
OPAQUE = {"_scheme": "s1", "_keyId": "k1", "iv": "fake-iv", "_data": "fake-ciphertext"}
T = datetime(2026, 12, 8, 16, 30, 9, tzinfo=timezone.utc).timestamp()      # 22:00:09 IST
WEBKIT = datetime(1601, 1, 1, tzinfo=timezone.utc)


def mkey(n):
    return f"true_{CHAT}_{n}"


def msg(n, **kw):
    base = {"id": mkey(n), "type": "chat", "t": T, "ack": 1, "from": ME, "to": TO, "author": UNDEFINED,
            "msgRowOpaqueData": OPAQUE, "rowId": 1}
    base.update(kw)
    return base


def put(n, value):
    return ("put", idb_data_key(1, 1, idb_string_key(mkey(n))), idb_value(value))


def chrome_store(d):
    w = LogWriter()
    w.batch(("put", idb_global_db_name("https_web.whatsapp.com_0@1", "model-storage"), b"\x01"),
            ("put", idb_db_meta(1, 3), b"\x02"),
            ("put", idb_store_name(1, 1), "message".encode("utf-16-be")))
    w.batch(put("M1", msg("M1")))
    w.batch(put("M1", msg("M1", ack=2)))
    w.batch(put("DEL", msg("DEL", t=T + 60)))
    w.batch(put("MARK", msg("MARK", t=T + 60, type="revoked", revokeTimestamp=T + 70,
                            protocolMessageKey=mkey("DEL"))),
            ("del", idb_data_key(1, 1, idb_string_key(mkey("DEL")))))
    w.write(d)


def chrome_history(path):
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER,
                           typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
        CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,
                             from_visit INTEGER, transition INTEGER);""")
    conn.execute("INSERT INTO urls VALUES (1,'https://web.whatsapp.com/','WhatsApp',1,1,0,0)")
    visit = datetime(2026, 12, 8, 16, 0, tzinfo=timezone.utc)
    conn.execute("INSERT INTO visits VALUES (1,1,?,0,1)", ((visit - WEBKIT) // timedelta(microseconds=1),))
    conn.commit()
    conn.close()


def make_collection(root, tamper=False):
    col = root / "R9-TEST_T0"
    prof = col / "browsers" / "chrome" / "Default"
    chrome_store(prof / "IndexedDB" / "https_web.whatsapp.com_0.indexeddb.leveldb")
    chrome_history(prof / "History")
    ff = col / "browsers" / "firefox" / "abcd.default-release"
    write_db(ff / "storage" / "default" / "https+++web.whatsapp.com" / "idb" / "1111model-storage.sqlite",
             "model-storage", "https://web.whatsapp.com", {"message": [(mkey("M1"), msg("M1"))]})
    (ff / "prefs.js").write_text("// synthetic", encoding="utf-8")
    (col / "browsers" / "brave" / "Default").mkdir(parents=True)          # profile without WhatsApp/history
    (col / "os" / "prefetch").mkdir(parents=True)
    (col / "os" / "prefetch" / "CHROME.EXE-0000AAAA.pf").write_bytes(b"not a prefetch file")
    (col / "os" / "evtx").mkdir(parents=True)
    (col / "os" / "evtx" / "Security.evtx").write_bytes(b"not an event log")
    hash_tree(col).save(col / "manifest.json")
    meta = {"run_id": "R9-TEST", "phase": "T0", "mode": "na", "countermeasure": "none",
            "collected_at_utc": "2026-12-08T17:47:45Z", "os": "Windows 11", "os_build": "26300",
            "time_zone": "India Standard Time", "browser_versions": {"chrome": "158", "firefox": "161"}}
    (col / "collection.json").write_text(json.dumps(meta), encoding="utf-8")
    if tamper:
        (prof / "History").write_bytes(b"changed after collection")
    return col


def write_gt(path):
    rows = [("G1", "A", "text", "keep", "22:00"), ("G2", "A", "text", "DELETE FOR EVERYONE (A)", "22:01")]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "from", "type", "action_after_sending", "sent_time_IST_HH:MM", "done_Y/N", "sent_date"])
        for r in rows:
            w.writerow([*r, "Y", "2026-12-08"])
    return path


def test_analyze_end_to_end(tmp_path):
    col = make_collection(tmp_path)
    custody = CustodyLog(tmp_path / "custody.jsonl")
    res = analyze_collection(col, tmp_path / "out", ground_truth=write_gt(tmp_path / "gt.csv"),
                             custody=custody, actor="tester")
    assert res.collection_id == "R9-TEST:T0" and res.work_copy_unchanged
    clients = {c.browser: c for c in res.clients}
    assert set(clients) == {"chrome", "firefox"}
    assert clients["chrome"].message_keys == 3 and clients["chrome"].lifecycle["revoked"] == 1
    assert clients["chrome"].history_visits == 1 and clients["chrome"].whatsapp_visits == 1
    assert clients["firefox"].message_keys == 1
    scores = {s["run"]: s for s in res.scores}
    assert scores["chrome@T0"]["arr"] == 1.0 and scores["chrome@T0"]["deleted_recovery"] == 1.0
    assert scores["firefox@T0"]["deleted_recovery"] == 0.0
    assert any("CHROME.EXE-0000AAAA.pf: unreadable" in n for n in res.notes)
    assert any(n.startswith("evtx: Security.evtx: unreadable") for n in res.notes)
    assert any("Firefox: live records only" in n for n in res.notes)
    out = tmp_path / "out"
    for name in ("report.html", "timeline.csv", "correlation.csv", "scores.csv", "score_items.csv", "summary.json"):
        assert (out / name).is_file(), name
    page = (out / "report.html").read_text(encoding="utf-8")
    assert "R9-TEST:T0" in page and "verified" in page and "Scores against ground truth" in page
    assert "fake-ciphertext" not in page and "fake-iv" not in page
    assert json.loads((out / "summary.json").read_text(encoding="utf-8"))["collection_id"] == "R9-TEST:T0"
    log = (tmp_path / "custody.jsonl").read_text(encoding="utf-8")
    assert "analysis_completed" in log
    # evidence untouched
    from wmforensics.core.hashing import Manifest, verify_manifest
    assert verify_manifest(Manifest.load(col / "manifest.json"), col).modified == []


def test_analyze_refuses_bad_input(tmp_path):
    col = make_collection(tmp_path, tamper=True)
    with pytest.raises(IntegrityError):
        analyze_collection(col, tmp_path / "out")
    good = make_collection(tmp_path / "g")
    with pytest.raises(ValueError, match="inside the collection"):
        analyze_collection(good, good / "out")
    analyze_collection(good, tmp_path / "out2")
    with pytest.raises(FileExistsError):
        analyze_collection(good, tmp_path / "out2")


def test_cli_analyze(tmp_path, capsys):
    col = make_collection(tmp_path)
    assert main(["analyze", str(col), "--out", str(tmp_path / "o1"),
                 "--ground-truth", str(write_gt(tmp_path / "gt.csv"))]) == 0
    text = capsys.readouterr().out
    assert "working copy unchanged: yes" in text and "score chrome@T0" in text and "report:" in text
    assert main(["analyze", str(col), "--out", str(tmp_path / "o1")]) == 2            # exists
    assert main(["analyze", str(col), "--out", str(tmp_path / "o2"), "--custody", str(tmp_path / "c.jsonl")]) == 2
    bad = make_collection(tmp_path / "b", tamper=True)
    assert main(["analyze", str(bad), "--out", str(tmp_path / "o3")]) == 1
    assert "FAIL" in capsys.readouterr().err
