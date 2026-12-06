import shutil
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from wmforensics.core.hashing import hash_tree
from wmforensics.core.models import ArtifactType
from wmforensics.parsers.base import ParseContext
from wmforensics.parsers.history import detect_engine, history_records, scan_history

T1 = datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc)
WEBKIT = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX = datetime(1970, 1, 1, tzinfo=timezone.utc)
us = timedelta(microseconds=1)


def chromium_history(path, wal=False):
    conn = sqlite3.connect(path)
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.executescript("""
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER,
                           typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
        CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,
                             from_visit INTEGER, transition INTEGER);
    """)
    conn.execute("INSERT INTO urls VALUES (1,'https://web.whatsapp.com/','WhatsApp',2,1,0,0)")
    conn.execute("INSERT INTO urls VALUES (2,'https://web.telegram.org/k/','Telegram Web',1,0,0,0)")
    conn.execute("INSERT INTO visits VALUES (1,1,?,0,?)", ((T1 - WEBKIT) // us, 0x30000001))  # typed + flags
    conn.execute("INSERT INTO visits VALUES (2,1,?,1,8)", ((T1 + timedelta(minutes=1) - WEBKIT) // us,))
    conn.execute("INSERT INTO visits VALUES (3,2,?,0,0)", ((T1 + timedelta(minutes=2) - WEBKIT) // us,))
    conn.commit()
    return conn


def test_engine_detection(tmp_path):
    assert detect_engine(tmp_path / "History") == "chromium"
    assert detect_engine(tmp_path / "places.sqlite") == "gecko"
    with pytest.raises(ValueError):
        detect_engine(tmp_path / "Cookies")


def test_chromium_visits(tmp_path):
    db = tmp_path / "History"
    chromium_history(db).close()
    scan = scan_history(db)
    assert [v.url for v in scan.visits] == [
        "https://web.whatsapp.com/", "https://web.whatsapp.com/", "https://web.telegram.org/k/"]
    v0, v1, _ = scan.visits
    assert v0.visit_time_utc == T1 and v0.transition == "typed" and v0.from_visit is None
    assert v1.transition == "reload" and v1.from_visit == 1 and v1.url_visit_count == 2

    ctx = ParseContext(case_id="CASE-T", run_id="RUN-00", evidence_root=tmp_path, browser="chrome")
    recs = list(history_records(scan, ctx))
    assert len(recs) == 3 and all(r.artifact_type is ArtifactType.HISTORY for r in recs)
    assert recs[0].source_path == "History" and recs[0].timestamp_utc == T1
    assert recs[2].extra["host"] == "web.telegram.org"


def test_firefox_visits(tmp_path):
    db = tmp_path / "places.sqlite"
    conn = sqlite3.connect(db)
    conn.executescript("""
        CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER);
        CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER,
                                        visit_date INTEGER, visit_type INTEGER);
    """)
    conn.execute("INSERT INTO moz_places VALUES (1,'https://web.whatsapp.com/','WhatsApp',1)")
    conn.execute("INSERT INTO moz_historyvisits VALUES (1,0,1,?,2)", ((T1 - UNIX) // us,))
    conn.commit()
    conn.close()
    (v,) = scan_history(db).visits
    assert v.engine == "gecko" and v.visit_time_utc == T1 and v.transition == "typed"


def test_wal_contents_are_read_and_evidence_untouched(tmp_path):
    """Rows that exist only in the -wal file must be found, and the evidence must not change."""
    live = tmp_path / "live"
    evidence = tmp_path / "evidence"
    live.mkdir()
    evidence.mkdir()
    conn = chromium_history(live / "History", wal=True)       # open: rows are still only in the WAL
    for name in ("History", "History-wal"):
        shutil.copy2(live / name, evidence / name)
    conn.close()

    main_only = tmp_path / "main_only"
    main_only.mkdir()
    shutil.copy2(evidence / "History", main_only / "History")
    with pytest.raises(sqlite3.OperationalError):          # without the WAL the tables don't exist yet
        scan_history(main_only / "History")

    before = hash_tree(evidence)
    scan = scan_history(evidence / "History")
    assert len(scan.visits) == 3 and scan.side_files["wal"] is True
    assert hash_tree(evidence).by_path() == before.by_path()
    assert sorted(p.name for p in evidence.iterdir()) == ["History", "History-wal"]   # no -shm created
