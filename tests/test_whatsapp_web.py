"""WhatsApp Web plugin on a synthetic IndexedDB (no real data).

The scenario mirrors the lifecycle cases seen in lab run MAP-CHROME: a delivered message,
an edit, a "delete for everyone", a "delete for me", a photo sent in HD and a legacy
plaintext body. All JIDs are fake (``1000…@lid`` / ``2000…@c.us``).
"""

import json
from datetime import datetime, timezone

import pytest
from leveldb_fixture import (
    UNDEFINED,
    LogWriter,
    idb_data_key,
    idb_db_meta,
    idb_global_db_name,
    idb_store_name,
    idb_string_key,
    idb_value,
)

from wmforensics.apps.whatsapp_web import (
    parse_sync_index,
    sync_action_records,
    sync_message_key,
    chat_records,
    is_whatsapp_origin,
    jid,
    message_records,
    parse_msg_key,
    unix_to_utc,
    whatsapp_records,
)
from wmforensics.core.hashing import hash_tree
from wmforensics.core.models import ArtifactType, RecordState
from wmforensics.parsers.base import ParseContext
from wmforensics.parsers.indexeddb import scan_indexeddb

WA = "https://web.whatsapp.com"
CHAT = "1000000000001@lid"
ME = "2000000000001@c.us"
TO = {"_serialized": CHAT, "server": "lid", "user": "1000000000001"}
OPAQUE = {"_scheme": "s1", "_keyId": "k1", "iv": "fake-iv", "_data": "fake-ciphertext"}
T = 1765132843.0           # 2025-12-07 18:40:43 UTC


def mkey(n: str) -> str:
    return f"true_{CHAT}_{n}"


def msg(n: str, **kw) -> dict:
    base = {"id": mkey(n), "type": "chat", "t": T, "ack": 1, "from": ME, "to": TO,
            "author": UNDEFINED, "msgRowOpaqueData": OPAQUE, "rowId": 1}
    base.update(kw)
    return base


def put(n: str, value: dict) -> tuple:
    return ("put", idb_data_key(1, 1, idb_string_key(mkey(n))), idb_value(value))


@pytest.fixture(params=["https_web.whatsapp.com_0@1", WA])      # Chrome 158 storage key, URL form
def wa_dir(tmp_path, request):
    d = tmp_path / "IndexedDB" / "https_web.whatsapp.com_0.indexeddb.leveldb"
    w = LogWriter()
    w.batch(("put", idb_global_db_name(request.param, "model-storage"), b"\x01"),
            ("put", idb_db_meta(1, 3), b"\x02"),
            ("put", idb_store_name(1, 1), "message".encode("utf-16-be")),
            ("put", idb_store_name(1, 2), "chat".encode("utf-16-be")),
            ("put", idb_store_name(1, 3), "sync-actions".encode("utf-16-be")))
    w.batch(put("PLAIN", msg("PLAIN")))
    w.batch(put("PLAIN", msg("PLAIN", ack=3)))                                   # delivered/read
    # delete for everyone as seen in MAP-CHROME: marker under a new key, original key deleted
    w.batch(put("REVOKE", msg("REVOKE", t=T + 60)))
    w.batch(put("REVOKE", msg("REVOKE", t=T + 60, ack=2)))
    w.batch(put("REVMARK", msg("REVMARK", t=T + 60, type="revoked", revokeTimestamp=T + 72,
                               protocolMessageKey=mkey("REVOKE"))),
            ("del", idb_data_key(1, 1, idb_string_key(mkey("REVOKE")))))
    w.batch(put("SAMEKEY", msg("SAMEKEY", t=T + 90)))                            # older style: overwritten
    w.batch(put("SAMEKEY", msg("SAMEKEY", t=T + 90, type="revoked", revokeTimestamp=T + 95,
                               protocolMessageKey=mkey("SAMEKEY"))))
    w.batch(put("EDIT", msg("EDIT", t=T + 120)))
    w.batch(put("EDIT", msg("EDIT", t=T + 120, latestEditSenderTimestampMs=(T + 161) * 1000,
                            latestEditMsgKey=mkey("EDITKEY"))))
    w.batch(put("FORME", msg("FORME", t=T + 180)))
    w.batch(("del", idb_data_key(1, 1, idb_string_key(mkey("FORME")))))          # delete for me
    idx = json.dumps(["deleteMessageForMe", CHAT, "FORME", "1", "0"])
    w.batch(("put", idb_data_key(1, 3, idb_string_key(idx)),
             idb_value({"index": idx, "action": "deleteMessageForMe", "actionState": "Success",
                        "collection": "regular_high", "timestamp": (T + 200) * 1000, "version": 3})))
    w.batch(("put", idb_data_key(1, 3, idb_string_key('["setting_locale"]')),
             idb_value({"index": '["setting_locale"]', "action": "setting_locale", "timestamp": (T + 5) * 1000})))
    w.batch(put("HDP", msg("HDP", type="image", pairedMediaType="SD_IMAGE_PARENT",
                           mimetype="image/jpeg", size=127503.0, filehash="fake-hash-1")))
    w.batch(put("HDC", msg("HDC", type="image", pairedMediaType="HD_IMAGE_CHILD",
                           parentMsgKey=mkey("HDP"), size=890681.0, filehash="fake-hash-2")))
    w.batch(put("DOC", msg("DOC", type="document", filename="RUN-00-doc.pdf", mimetype="application/pdf")))
    legacy = msg("LEGACY", body="RUN-00-M1 legacy plaintext body")
    del legacy["msgRowOpaqueData"]
    w.batch(put("LEGACY", legacy))
    w.batch(("put", idb_data_key(1, 2, idb_string_key(CHAT)),
             idb_value({"id": CHAT, "t": T + 180, "unreadCount": 0, "name": UNDEFINED})))
    w.write(d)
    return d


@pytest.fixture
def ctx(wa_dir):
    return ParseContext(case_id="CASE-T", run_id="RUN-00", evidence_root=wa_dir.parent.parent, browser="chrome")


def _msgs(wa_dir, ctx):
    recs = list(message_records(scan_indexeddb(wa_dir), ctx))
    by: dict[str, list] = {}
    for r in recs:
        by.setdefault(r.extra["msg_id"], []).append(r)
    for v in by.values():
        v.sort(key=lambda r: r.extra["leveldb_seq"])
    return recs, by


def test_helpers():
    assert is_whatsapp_origin("https_web.whatsapp.com_0@1") and is_whatsapp_origin(WA) and is_whatsapp_origin(None)
    assert not is_whatsapp_origin("https_web.telegram.org_0@1") and not is_whatsapp_origin("https://evil.web.whatsapp.com.x")
    assert parse_msg_key(mkey("ABC")) == (True, CHAT, "ABC")
    assert parse_msg_key("false_x@c.us_ID") == (False, "x@c.us", "ID")
    assert parse_msg_key("garbage") == (None, None, None)
    assert jid(TO) == CHAT and jid({"user": "u", "server": "s"}) == "u@s" and jid({"$undefined": True}) is None
    assert unix_to_utc(0) is None and unix_to_utc({"$undefined": True}) is None
    assert unix_to_utc(1000.0, millis=True) == datetime(1970, 1, 1, 0, 0, 1, tzinfo=timezone.utc)


def test_message_metadata_and_encryption(wa_dir, ctx):
    recs, by = _msgs(wa_dir, ctx)
    assert all(r.artifact_type is ArtifactType.MESSAGE and r.app == "whatsapp_web" and r.verify_hash() for r in recs)
    old, cur = by["PLAIN"]
    assert (old.record_state, cur.record_state) == (RecordState.DELETED, RecordState.LIVE)
    assert (old.extra["leveldb_state"], cur.extra["leveldb_state"]) == ("superseded", "current")
    assert (old.extra["ack"], cur.extra["ack"]) == (1, 3)
    assert cur.timestamp_utc == datetime(2025, 12, 7, 18, 40, 43, tzinfo=timezone.utc)
    assert cur.sender == ME and cur.receiver == CHAT and cur.chat_id == CHAT and cur.extra["from_me"] is True
    assert cur.encrypted is True and cur.decrypted is False and cur.content_preview is None
    assert cur.extra["opaque"]["scheme"] == "s1" and "fake-ciphertext" not in str(cur.to_dict())
    assert cur.extra["versions_of_key"] == 2 and cur.extra["lifecycle"] == []


def test_delete_for_everyone_keeps_original(wa_dir, ctx):
    _, by = _msgs(wa_dir, ctx)
    (marker,) = by["REVMARK"]
    assert marker.extra["msg_type"] == "revoked" and marker.record_state is RecordState.LIVE
    assert marker.extra["revoke_time_utc"] == "2025-12-07T18:41:55+00:00"
    assert marker.extra["revoked_msg_key"] == mkey("REVOKE") and marker.extra["lifecycle"] == ["revoke_marker"]
    first, last = by["REVOKE"]                       # both versions of the original survive as deleted
    assert {first.record_state, last.record_state} == {RecordState.DELETED}
    assert (first.extra["leveldb_state"], last.extra["leveldb_state"]) == ("superseded", "deleted")
    for r in (first, last):
        assert r.extra["lifecycle"] == ["pre_revoke_copy", "removed", "revoked"]
        assert r.extra["revoke_marker_key"] == mkey("REVMARK") and r.extra["msg_type"] == "chat"


def test_delete_for_everyone_same_key_style(wa_dir, ctx):
    _, by = _msgs(wa_dir, ctx)
    original, revoked = by["SAMEKEY"]
    assert revoked.extra["msg_type"] == "revoked" and "pre_revoke_copy" not in revoked.extra["lifecycle"]
    assert original.extra["lifecycle"] == ["pre_revoke_copy", "revoked"] and original.record_state is RecordState.DELETED


def test_edit_and_delete_for_me(wa_dir, ctx):
    _, by = _msgs(wa_dir, ctx)
    pre, post = by["EDIT"]
    assert "edited" in pre.extra["lifecycle"] and pre.record_state is RecordState.DELETED
    assert post.extra["edit_time_utc"] == "2025-12-07T18:43:24+00:00" and post.extra["edit_msg_key"] == mkey("EDITKEY")
    (gone,) = by["FORME"]                                   # tombstone itself is not emitted
    assert gone.record_state is RecordState.DELETED and gone.extra["leveldb_state"] == "deleted"
    assert "removed" in gone.extra["lifecycle"] and gone.extra["versions_of_key"] == 2


def test_delete_for_me_sync_action(wa_dir, ctx):
    _, by = _msgs(wa_dir, ctx)
    (gone,) = by["FORME"]
    assert "deleted_for_me" in gone.extra["lifecycle"]
    assert gone.extra["delete_for_me_time_utc"] == "2025-12-07T18:44:03+00:00"
    events = list(sync_action_records(scan_indexeddb(wa_dir), ctx))
    assert {e.extra["action"] for e in events} == {"deleteMessageForMe", "setting_locale"}
    (dfm,) = [e for e in events if e.extra["action"] == "deleteMessageForMe"]
    assert dfm.artifact_type is ArtifactType.APP_EVENT and dfm.extra["msg_key"] == mkey("FORME")
    assert dfm.extra["from_me"] is True and dfm.chat_id == CHAT and dfm.verify_hash()
    assert dfm.timestamp_utc == datetime(2025, 12, 7, 18, 44, 3, tzinfo=timezone.utc)
    (loc,) = [e for e in events if e.extra["action"] == "setting_locale"]
    assert "msg_key" not in loc.extra
    assert parse_sync_index("not json") is None and parse_sync_index('["a"]') == ["a"]
    assert sync_message_key(["x", CHAT]) == (None, None)


def test_hd_photo_is_two_records_and_media_fields(wa_dir, ctx):
    _, by = _msgs(wa_dir, ctx)
    (parent,), (child,) = by["HDP"], by["HDC"]
    assert parent.extra["lifecycle"] == ["hd_parent"] and child.extra["lifecycle"] == ["hd_child"]
    assert child.extra["parent_msg_key"] == mkey("HDP") and child.extra["media"]["size"] == 890681
    (doc,) = by["DOC"]
    assert doc.extra["media"]["filename"] == "RUN-00-doc.pdf" and doc.extra["msg_type"] == "document"


def test_legacy_plaintext_body(wa_dir, ctx):
    _, by = _msgs(wa_dir, ctx)
    (legacy,) = by["LEGACY"]
    assert legacy.content_preview == "RUN-00-M1 legacy plaintext body" and legacy.encrypted is False


def test_chats_and_combined_output(wa_dir, ctx):
    (chat,) = chat_records(scan_indexeddb(wa_dir), ctx)
    assert chat.artifact_type is ArtifactType.CHAT and chat.chat_id == CHAT and chat.content_preview is None
    assert chat.extra["unread_count"] == 0 and chat.timestamp_utc is not None
    all_recs = list(whatsapp_records(scan_indexeddb(wa_dir), ctx))
    assert len(all_recs) == 17 and sum(r.artifact_type is ArtifactType.CHAT for r in all_recs) == 1


def test_other_origins_are_ignored(tmp_path, ctx):
    d = tmp_path / "https_example.org_0.indexeddb.leveldb"
    w = LogWriter()
    w.batch(("put", idb_global_db_name("https://example.org", "model-storage"), b"\x01"),
            ("put", idb_db_meta(1, 3), b"\x01"),
            ("put", idb_store_name(1, 1), "message".encode("utf-16-be")))
    w.batch(put("X", msg("X")))
    w.write(d)
    assert list(whatsapp_records(scan_indexeddb(d), ctx)) == []


def test_plugin_does_not_modify_evidence(wa_dir, ctx):
    before = hash_tree(wa_dir)
    list(whatsapp_records(scan_indexeddb(wa_dir), ctx))
    assert hash_tree(wa_dir).by_path() == before.by_path()


def test_cli_parse_whatsapp(wa_dir, tmp_path, capsys):
    import json

    from wmforensics.cli import main

    out = tmp_path / "wa.jsonl"
    assert main(["parse", "whatsapp", str(wa_dir), "--run-id", "RUN-00", "--browser", "chrome", "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "WhatsApp messages: 10 keys, 14 versions, 13 encrypted" in text
    assert "revoked=2" in text and "revoke_marker=1" in text and "removed=2" in text and "hd_child=1" in text
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 17 and {r["app"] for r in rows} == {"whatsapp_web"}
