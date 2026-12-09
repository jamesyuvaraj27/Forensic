"""Firefox IndexedDB reader + WhatsApp plugin on synthetic SQLite databases (no real data)."""

from datetime import datetime, timezone

import pytest
from firefox_fixture import UNDEF, write_db

from wmforensics.apps.whatsapp_web import whatsapp_records
from wmforensics.cli import main
from wmforensics.core.hashing import hash_tree
from wmforensics.core.models import ArtifactType, RecordState
from wmforensics.parsers.base import ParseContext
from wmforensics.parsers.firefox_idb import CARVE_LIMITATION as LIMITATION, database_files, scan_firefox_idb

pytest.importorskip("dfindexeddb")

WA = "https://web.whatsapp.com"
CHAT = "1000000000001@lid"
TO = {"_serialized": CHAT, "server": "lid", "user": "1000000000001"}
OPAQUE = {"_scheme": "s1", "_keyId": "k1", "iv": "fake-iv", "_data": "fake-ciphertext"}
T = 1765132843.0


def msg(n: str, **kw) -> dict:
    base = {"id": f"true_{CHAT}_{n}", "type": "chat", "t": T, "ack": 2, "from": "2000000000001@c.us",
            "to": TO, "author": UNDEF, "msgRowOpaqueData": OPAQUE, "rowId": 1}
    base.update(kw)
    return base


@pytest.fixture
def origin_dir(tmp_path):
    o = tmp_path / "storage" / "default" / "https+++web.whatsapp.com"
    idb = o / "idb"
    write_db(idb / "1111model-storage.sqlite", "model-storage", WA, {
        "message": [
            (f"true_{CHAT}_A1", msg("A1")),
            (f"true_{CHAT}_A2", msg("A2", t=T + 60, type="revoked", revokeTimestamp=T + 70,
                                    protocolMessageKey=f"true_{CHAT}_A0")),
            (f"true_{CHAT}_BAD", b"\x00\x01not-structured-clone"),
        ],
        "chat": [(CHAT, {"id": CHAT, "t": T, "unreadCount": 0, "name": UNDEF})],
    })
    write_db(idb / "2222wawc.sqlite", "wawc", WA, {"user": [("u1", {"id": "u1", "n": 1})]})
    (idb / "1111model-storage.files").mkdir()
    return o


def test_database_files(origin_dir):
    files = database_files(origin_dir)
    assert [f.name for f in files] == ["1111model-storage.sqlite", "2222wawc.sqlite"]
    assert database_files(origin_dir / "idb") == files and database_files(files[0]) == files[:1]


def test_scan_decodes_values_and_reports_errors(origin_dir):
    scan = scan_firefox_idb(origin_dir)
    assert scan.damage == [LIMITATION]                       # limitation stated, not hidden
    by = {(e.database, e.object_store, e.key): e for e in scan.entries}
    a1 = by[("model-storage", "message", f"true_{CHAT}_A1")]
    assert a1.origin == WA and a1.value["type"] == "chat" and a1.value["to"]["_serialized"] == CHAT
    assert a1.state.value == "current" and a1.record_state is RecordState.LIVE
    bad = by[("model-storage", "message", f"true_{CHAT}_BAD")]
    assert bad.value is None and bad.decode_error.startswith("value:")
    assert ("wawc", "user", "u1") in by
    assert {(s["object_store"], s["versions"], s["undecoded"]) for s in scan.stores} >= {("message", 3, 1)}


def test_whatsapp_plugin_on_firefox(origin_dir):
    ctx = ParseContext(case_id="C", run_id="R", evidence_root=origin_dir, browser="firefox")
    recs = list(whatsapp_records(scan_firefox_idb(origin_dir), ctx))
    msgs = {r.extra["msg_id"]: r for r in recs if r.artifact_type is ArtifactType.MESSAGE}
    assert set(msgs) == {"A1", "A2", "BAD"}                  # the undecodable record is still reported
    a1 = msgs["A1"]
    assert a1.timestamp_utc == datetime(2025, 12, 7, 18, 40, 43, tzinfo=timezone.utc)
    assert a1.encrypted and a1.receiver == CHAT and a1.sender == "2000000000001@c.us" and a1.extra["ack"] == 2
    assert a1.source_path == "idb/1111model-storage.sqlite"
    assert msgs["A2"].extra["lifecycle"] == ["revoke_marker"] and msgs["A2"].extra["revoked_msg_key"].endswith("_A0")
    assert "decode_error" in msgs["BAD"].extra and msgs["BAD"].timestamp_utc is None
    (chat,) = [r for r in recs if r.artifact_type is ArtifactType.CHAT]
    assert chat.chat_id == CHAT and chat.content_preview is None


def test_reader_does_not_modify_evidence(origin_dir):
    before = hash_tree(origin_dir)
    scan_firefox_idb(origin_dir)
    assert hash_tree(origin_dir).by_path() == before.by_path()
    assert not list(origin_dir.rglob("*-wal")) and not list(origin_dir.rglob("*-shm"))


def test_cli_detects_firefox(origin_dir, capsys):
    assert main(["parse", "whatsapp", str(origin_dir), "--run-id", "R"]) == 0
    out = capsys.readouterr().out
    assert "WhatsApp messages: 3 keys, 3 versions" in out and LIMITATION in out
