"""WhatsApp Web plugin: messages and chats from the ``model-storage`` IndexedDB database.

Input is an :class:`~wmforensics.parsers.indexeddb.IdbScan` of
``https_web.whatsapp.com_0.indexeddb.leveldb`` (Chrome, Edge, Brave, or the WebView2
profile of WhatsApp Desktop). Every *version* of every record becomes one evidence record,
so deleted, superseded (pre-edit / pre-revoke) and removed messages are reported too.

What is recovered and what is not (lab run MAP-CHROME, WhatsApp Web Dec 2026):

* the message **text and captions are encrypted at rest** (``msgRowOpaqueData``: AES with a
  key that WhatsApp Web keeps server-side). This module does not decrypt and never contacts
  a server (PRECAUTIONS §0); such records are ``encrypted=True, decrypted=False``;
* the metadata is plaintext: message key (direction, chat, id), type, sender/receiver JIDs,
  send time ``t``, delivery state ``ack``, revoke and edit timestamps, media type, size,
  file hash and document file name.

Lifecycle flags are derived per message key from all its versions (``extra["lifecycle"]``):

``revoked``          the message was deleted for everyone: either a ``revoked`` marker points at
                     this key (current WhatsApp Web), or the key itself became ``revoked``
``revoke_marker``    this key is the ``revoked`` record that replaced another key
``pre_revoke_copy``  this version is the original content of a revoked message
``edited``           a version carries an edit timestamp / edit key
``removed``          the key's newest version is a tombstone ("deleted for me", or cleared)
``database_deleted`` the whole database was deleted (e.g. logout); records survive on disk
``hd_parent`` / ``hd_child``  the two records WhatsApp stores for one photo sent in HD
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta, timezone
from typing import Any

from wmforensics.core.hashing import sha256_bytes
from wmforensics.core.models import ArtifactType, EvidenceRecord
from wmforensics.parsers.base import ParseContext, SourceHasher, build_record, json_text, preview, to_jsonable
from wmforensics.parsers.indexeddb import IdbEntry, IdbScan
from wmforensics.parsers.leveldb_versions import VersionState

APP = "whatsapp_web"
EXTRACTOR = "wmforensics.apps.whatsapp_web"
ORIGIN = "https://web.whatsapp.com"
DATABASE = "model-storage"

_UNIX = datetime(1970, 1, 1, tzinfo=timezone.utc)
_PAIRED = {"SD_IMAGE_PARENT": "hd_parent", "HD_IMAGE_CHILD": "hd_child"}


# --- value helpers ----------------------------------------------------------------------
def _val(x: Any) -> Any:
    """Plain JSON value; JS ``undefined`` and null become None."""
    x = to_jsonable(x)
    if isinstance(x, dict) and x.get("$undefined") is True:
        return None
    return x


def jid(x: Any) -> str | None:
    """A WhatsApp JID from a string or a serialised Wid object (``{"_serialized": ...}``)."""
    x = _val(x)
    if isinstance(x, str):
        return x or None
    if isinstance(x, dict):
        s = x.get("_serialized")
        if isinstance(s, str) and s:
            return s
        user, server = x.get("user"), x.get("server")
        if isinstance(user, str) and isinstance(server, str):
            return f"{user}@{server}"
    return None


def parse_msg_key(key: Any) -> tuple[bool | None, str | None, str | None]:
    """``"true_<chat jid>_<id>"`` → ``(from_me, chat_jid, id)``; unknown shapes give Nones."""
    key = jid(key) if not isinstance(key, str) else key
    if not isinstance(key, str):
        return None, None, None
    head, sep, rest = key.partition("_")
    if not sep or head not in ("true", "false"):
        return None, None, None
    chat, sep, msg_id = rest.rpartition("_")
    if not sep:
        return head == "true", rest or None, None
    return head == "true", chat or None, msg_id or None


def unix_to_utc(value: Any, *, millis: bool = False) -> datetime | None:
    v = _val(value)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0:
        return None
    seconds = v / 1000 if millis else v
    try:
        return _UNIX + timedelta(seconds=seconds)
    except OverflowError:
        return None


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def is_whatsapp_origin(origin: str | None) -> bool:
    """URL form (``https://web.whatsapp.com``) or Chromium storage-key form (``https_web.whatsapp.com_0@1``,
    as stored by Chrome 158). None = name not recoverable; the caller passes only the WhatsApp folder."""
    if origin is None:
        return True
    return origin.rstrip("/") == ORIGIN or origin.split("@", 1)[0] == "https_web.whatsapp.com_0"


def _is_whatsapp(e: IdbEntry, store: str) -> bool:
    return e.object_store == store and e.database == DATABASE and is_whatsapp_origin(e.origin)


# --- lifecycle --------------------------------------------------------------------------
def _key_id(e: IdbEntry) -> str:
    return json_text(e.key)


def revoke_links(entries: Iterable[IdbEntry]) -> dict[str, str]:
    """``{original key id: revoke-marker msg key}``.

    WhatsApp Web (Dec 2026) does not overwrite a message deleted for everyone: it deletes the
    original key and writes a new ``type == "revoked"`` record under a *new* key whose
    ``protocolMessageKey`` names the original (lab run MAP-CHROME: 3 of 3 revokes).
    """
    links: dict[str, str] = {}
    for e in entries:
        value = e.value if isinstance(e.value, dict) else {}
        if _val(value.get("type")) != "revoked":
            continue
        target = jid(value.get("protocolMessageKey"))
        if target and json_text(target) != _key_id(e):
            links[json_text(target)] = jid(value.get("id")) or str(e.key)
    return links


def message_lifecycle(entries: Iterable[IdbEntry]) -> dict[str, set[str]]:
    """Flags per message key (see module docstring), from all versions of the key."""
    entries = list(entries)
    by_key: dict[str, list[IdbEntry]] = defaultdict(list)
    for e in entries:
        by_key[_key_id(e)].append(e)
    targets = revoke_links(entries)
    out: dict[str, set[str]] = {}
    for k, versions in by_key.items():
        flags: set[str] = set()
        newest = max(versions, key=lambda v: v.seq)
        if newest.state is VersionState.TOMBSTONE or (
                newest.state is VersionState.DELETED
                and not any(v.state is VersionState.CURRENT for v in versions)):
            flags.add("removed")      # tombstoned, or only deleted copies remain (e.g. carved)
        if not newest.database_live:
            flags.add("database_deleted")
        if k in targets:
            flags.add("revoked")
        for v in versions:
            value = v.value if isinstance(v.value, dict) else {}
            if _val(value.get("type")) == "revoked":
                pointer = jid(value.get("protocolMessageKey"))
                flags.add("revoke_marker" if pointer and json_text(pointer) != k else "revoked")
            if _val(value.get("latestEditMsgKey")) or unix_to_utc(value.get("latestEditSenderTimestampMs"), millis=True):
                flags.add("edited")
            paired = _PAIRED.get(_val(value.get("pairedMediaType")))
            if paired:
                flags.add(paired)
        out[k] = flags
    return out


# --- records ----------------------------------------------------------------------------

SYNC_STORE = "sync-actions"


def parse_sync_index(index: Any) -> list[Any] | None:
    """The JSON array a sync action is indexed by, e.g. ``["deleteMessageForMe", chat, id, "1", "0"]``."""
    import json
    index = _val(index)
    if isinstance(index, str):
        try:
            index = json.loads(index)
        except ValueError:
            return None
    return index if isinstance(index, list) and index and isinstance(index[0], str) else None


def sync_message_key(parts: list[Any]) -> tuple[str | None, bool | None]:
    """``(msg key, from_me)`` for a message-level sync action (index ``[action, chat, id, fromMe, ...]``)."""
    if len(parts) >= 4 and all(isinstance(x, str) for x in parts[1:4]) and parts[3] in ("0", "1"):
        from_me = parts[3] == "1"
        return f"{'true' if from_me else 'false'}_{parts[1]}_{parts[2]}", from_me
    return None, None


def deleted_for_me(entries: Iterable[IdbEntry]) -> dict[str, datetime | None]:
    """``{msg key: action time}`` of ``deleteMessageForMe`` sync actions (any stored version)."""
    out: dict[str, datetime | None] = {}
    for e in entries:
        if not _is_whatsapp(e, SYNC_STORE) or e.state is VersionState.TOMBSTONE:
            continue
        value = e.value if isinstance(e.value, dict) else {}
        parts = parse_sync_index(value.get("index")) or parse_sync_index(e.key)
        if not parts or (_val(value.get("action")) or parts[0]) != "deleteMessageForMe":
            continue
        key, _ = sync_message_key(parts)
        if key:
            t = unix_to_utc(value.get("timestamp"), millis=True)
            if key not in out or (t and (out[key] is None or t < out[key])):  # type: ignore[operator]
                out[key] = t
    return out

def _opaque_info(value: dict[str, Any]) -> dict[str, Any] | None:
    """Describe the encrypted blob without copying it (scheme, key id, sizes, hash)."""
    blob = _val(value.get("msgRowOpaqueData"))
    if not isinstance(blob, dict):
        return None
    info: dict[str, Any] = {"scheme": blob.get("_scheme"), "key_id": blob.get("_keyId")}
    data = blob.get("_data")
    if isinstance(data, dict) and "len" in data:
        info["data_len"] = data["len"]
        info["data_sha256"] = sha256_bytes(json_text(data).encode("utf-8"))
    return info


_MEDIA_FIELDS = ("mimetype", "size", "filehash", "encFilehash", "filename", "width", "height",
                 "pageCount", "isViewOnce", "isForwarded", "forwardingScore", "isStarred", "subtype")


def message_records(
    scan: IdbScan,
    ctx: ParseContext,
    hasher: SourceHasher | None = None,
) -> Iterator[EvidenceRecord]:
    """One ``message`` evidence record per stored version of a WhatsApp Web message."""
    hasher = hasher or SourceHasher(ctx.evidence_root)
    entries = [e for e in scan.entries if _is_whatsapp(e, "message")]
    lifecycle = message_lifecycle(entries)
    for_me = deleted_for_me(scan.entries)
    revoked_keys = {k for k, f in lifecycle.items() if "revoked" in f}
    markers = revoke_links(entries)
    versions_per_key: dict[str, int] = defaultdict(int)
    for e in entries:
        versions_per_key[_key_id(e)] += 1

    for e in entries:
        if e.state is VersionState.TOMBSTONE:
            continue      # counted in lifecycle ("removed"); a tombstone has no content
        k = _key_id(e)
        value = to_jsonable(e.value) if isinstance(e.value, dict) else {}
        from_me, chat, msg_id = parse_msg_key(value.get("id") if value.get("id") is not None else e.key)
        msg_type = _val(value.get("type"))
        flags = set(lifecycle.get(k, set()))
        if k in revoked_keys and msg_type != "revoked" and value:
            flags.add("pre_revoke_copy")
        body = _val(value.get("body"))
        caption = _val(value.get("caption"))
        text = body if isinstance(body, str) else caption if isinstance(caption, str) else None
        opaque = _opaque_info(value)
        sent = unix_to_utc(value.get("t"))

        extra: dict[str, Any] = {
            "msg_key": jid(value.get("id")) or (e.key if isinstance(e.key, str) else to_jsonable(e.key)),
            "msg_id": msg_id,
            "from_me": from_me,
            "msg_type": msg_type,
            "ack": _val(value.get("ack")),
            "lifecycle": sorted(flags),
            "versions_of_key": versions_per_key[k],
            "leveldb_seq": e.seq,
            "leveldb_state": e.state.value,
            "database_state": "live" if e.database_live else "deleted",
            "row_id": _val(value.get("rowId")),
            "server_store_time_us": _val(value.get("serverStoreTimeMicros")),
        }
        if k in markers:
            extra["revoke_marker_key"] = markers[k]
        if extra["msg_key"] in for_me:
            extra["lifecycle"] = sorted(set(extra["lifecycle"]) | {"deleted_for_me"})
            if for_me[extra["msg_key"]]:
                extra["delete_for_me_time_utc"] = _iso(for_me[extra["msg_key"]])
        revoke_at = unix_to_utc(value.get("revokeTimestamp"))
        if revoke_at:
            extra["revoke_time_utc"] = _iso(revoke_at)
            extra["revoked_msg_key"] = jid(value.get("protocolMessageKey"))
        edit_at = unix_to_utc(value.get("latestEditSenderTimestampMs"), millis=True)
        if edit_at:
            extra["edit_time_utc"] = _iso(edit_at)
        if _val(value.get("latestEditMsgKey")):
            extra["edit_msg_key"] = jid(value.get("latestEditMsgKey"))
        if _val(value.get("pairedMediaType")):
            extra["paired_media_type"] = _val(value.get("pairedMediaType"))
            extra["parent_msg_key"] = jid(value.get("parentMsgKey"))
        media = {f: _val(value[f]) for f in _MEDIA_FIELDS if f in value and _val(value[f]) is not None}
        if media:
            extra["media"] = media
        if opaque:
            extra["opaque"] = opaque
        if e.decode_error:
            extra["decode_error"] = e.decode_error

        yield build_record(
            ctx, hasher, e.origin_file,
            artifact_type=ArtifactType.MESSAGE,
            record_state=e.record_state,
            extractor=EXTRACTOR,
            timestamp_utc=sent,
            timestamp_source="model-storage.message.t (sender clock, s)" if sent else None,
            sender=jid(value.get("author")) or jid(value.get("from")),
            receiver=jid(value.get("to")),
            chat_id=chat,
            content_preview=preview(text),
            encrypted=opaque is not None and text is None,
            decrypted=False,
            app=APP,
            extra=extra,
        )


def chat_records(
    scan: IdbScan,
    ctx: ParseContext,
    hasher: SourceHasher | None = None,
) -> Iterator[EvidenceRecord]:
    """One ``chat`` evidence record per stored version of a WhatsApp Web chat entry."""
    hasher = hasher or SourceHasher(ctx.evidence_root)
    for e in scan.entries:
        if not _is_whatsapp(e, "chat") or e.state is VersionState.TOMBSTONE:
            continue
        value = to_jsonable(e.value) if isinstance(e.value, dict) else {}
        last = unix_to_utc(value.get("t"))
        name = _val(value.get("name"))
        yield build_record(
            ctx, hasher, e.origin_file,
            artifact_type=ArtifactType.CHAT,
            record_state=e.record_state,
            extractor=EXTRACTOR,
            timestamp_utc=last,
            timestamp_source="model-storage.chat.t (last activity, s)" if last else None,
            chat_id=jid(value.get("id")) or (e.key if isinstance(e.key, str) else None),
            content_preview=preview(name) if isinstance(name, str) else None,
            app=APP,
            extra={
                "unread_count": _val(value.get("unreadCount")),
                "archived": _val(value.get("archive")),
                "leveldb_seq": e.seq,
                "leveldb_state": e.state.value,
                "database_state": "live" if e.database_live else "deleted",
            },
        )


def sync_action_records(
    scan: IdbScan,
    ctx: ParseContext,
    hasher: SourceHasher | None = None,
) -> Iterator[EvidenceRecord]:
    """One ``app_event`` record per stored WhatsApp sync action (app-state mutation).

    ``deleteMessageForMe`` actions keep the message key and the action time after the message
    itself is gone, so a delete-for-me leaves dated evidence (lab run R4: same time in all clients).
    """
    hasher = hasher or SourceHasher(ctx.evidence_root)
    for e in scan.entries:
        if not _is_whatsapp(e, SYNC_STORE) or e.state is VersionState.TOMBSTONE:
            continue
        value = to_jsonable(e.value) if isinstance(e.value, dict) else {}
        parts = parse_sync_index(value.get("index")) or parse_sync_index(e.key)
        if not parts:
            continue
        action = _val(value.get("action")) or parts[0]
        msg_key, from_me = sync_message_key(parts)
        when = unix_to_utc(value.get("timestamp"), millis=True)
        extra: dict[str, Any] = {
            "action": action,
            "action_state": _val(value.get("actionState")),
            "collection": _val(value.get("collection")),
            "leveldb_seq": e.seq,
            "leveldb_state": e.state.value,
            "database_state": "live" if e.database_live else "deleted",
        }
        if msg_key:
            extra.update(msg_key=msg_key, from_me=from_me)
        if e.decode_error:
            extra["decode_error"] = e.decode_error
        yield build_record(
            ctx, hasher, e.origin_file,
            artifact_type=ArtifactType.APP_EVENT,
            record_state=e.record_state,
            extractor=EXTRACTOR,
            timestamp_utc=when,
            timestamp_source="model-storage.sync-actions.timestamp (action time, ms)" if when else None,
            chat_id=parts[1] if len(parts) > 1 and isinstance(parts[1], str) else None,
            app=APP,
            extra=extra,
        )


def whatsapp_records(scan: IdbScan, ctx: ParseContext, hasher: SourceHasher | None = None) -> Iterator[EvidenceRecord]:
    """All WhatsApp Web records (messages, chats, sync actions) of one IndexedDB scan."""
    hasher = hasher or SourceHasher(ctx.evidence_root)
    yield from message_records(scan, ctx, hasher)
    yield from chat_records(scan, ctx, hasher)
    yield from sync_action_records(scan, ctx, hasher)
