"""Unified Evidence Record: the single normalised format every parser and plugin emits.

Records are immutable (frozen dataclass) and carry ``record_sha256``, a hash of
their canonical content, so any later modification can be detected.
All timestamps must be timezone-aware and are stored in UTC.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from wmforensics.core.errors import IntegrityError
from wmforensics.core.hashing import canonical_json, sha256_bytes

_HEX64 = re.compile(r"[0-9a-f]{64}")


class ArtifactType(str, Enum):
    MESSAGE = "message"
    MEDIA = "media"
    CONTACT = "contact"
    CHAT = "chat"
    SESSION = "session"
    CACHE = "cache"
    HISTORY = "history"
    OS_EVENT = "os_event"
    APP_EVENT = "app_event"  # app-level action stored by the client (e.g. a WhatsApp sync action)
    STORAGE = "storage"    # raw web-storage entry (Local Storage / IndexedDB) not yet interpreted by an app plugin


class RecordState(str, Enum):
    LIVE = "live"          # present in active storage
    DELETED = "deleted"    # recovered from deleted/stale storage entries
    CARVED = "carved"      # carved from unallocated space
    MEMORY = "memory"      # recovered from a RAM image


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(value: datetime | str | None) -> datetime | None:
    """Convert to an aware UTC datetime. Naive datetimes are rejected (ambiguous time zone)."""
    if value is None:
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if not isinstance(value, datetime):
        raise TypeError(f"expected datetime or ISO string, got {type(value).__name__}")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("naive datetime rejected: timestamps must be timezone-aware")
    return value.astimezone(timezone.utc)


def _check_sha256(name: str, value: str | None, required: bool) -> str | None:
    if value is None:
        if required:
            raise ValueError(f"{name} is required")
        return None
    value = value.lower()
    if not _HEX64.fullmatch(value):
        raise ValueError(f"{name} must be a 64-character hex SHA-256")
    return value


_BOOL_FIELDS = ("private_mode", "encrypted", "decrypted")
_TIME_FIELDS = ("timestamp_utc", "extracted_at_utc")
_REQUIRED_TEXT = ("case_id", "run_id", "source_path", "extractor", "extractor_version")


@dataclass(frozen=True)
class EvidenceRecord:
    # provenance (required)
    case_id: str
    run_id: str
    source_path: str
    source_sha256: str
    artifact_type: ArtifactType
    record_state: RecordState
    extractor: str
    extractor_version: str
    # context
    browser: str | None = None
    browser_version: str | None = None
    profile: str | None = None
    app: str | None = None
    app_version: str | None = None
    private_mode: bool | None = None
    # content
    timestamp_utc: datetime | None = None
    timestamp_source: str | None = None
    sender: str | None = None
    receiver: str | None = None
    chat_id: str | None = None
    content_preview: str | None = None
    media_path: str | None = None
    media_sha256: str | None = None
    encrypted: bool = False
    decrypted: bool = False
    extra: dict[str, Any] = field(default_factory=dict)
    # identity & integrity
    artifact_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    extracted_at_utc: datetime = field(default_factory=utc_now)
    record_sha256: str | None = None

    def __post_init__(self) -> None:
        set_ = lambda k, v: object.__setattr__(self, k, v)  # noqa: E731 (frozen dataclass)
        for name in _REQUIRED_TEXT:
            if not getattr(self, name):
                raise ValueError(f"{name} is required")
        set_("artifact_type", ArtifactType(self.artifact_type))
        set_("record_state", RecordState(self.record_state))
        set_("source_sha256", _check_sha256("source_sha256", self.source_sha256, True))
        set_("media_sha256", _check_sha256("media_sha256", self.media_sha256, False))
        set_("timestamp_utc", ensure_utc(self.timestamp_utc))
        set_("extracted_at_utc", ensure_utc(self.extracted_at_utc))
        if self.decrypted and not self.encrypted:
            raise ValueError("decrypted=True requires encrypted=True")
        canonical_json(self.extra)  # must be JSON-serialisable
        if self.record_sha256 is None:
            set_("record_sha256", self.compute_hash())
        else:
            set_("record_sha256", self.record_sha256.lower())

    # --- serialisation -------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for f in fields(self):
            v = getattr(self, f.name)
            if isinstance(v, Enum):
                v = v.value
            elif isinstance(v, datetime):
                v = v.isoformat()
            elif isinstance(v, dict):
                v = json.loads(canonical_json(v))
            out[f.name] = v
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, verify: bool = True) -> "EvidenceRecord":
        data = dict(data)
        for name in _BOOL_FIELDS:
            if data.get(name) is not None:
                data[name] = bool(data[name])
        if isinstance(data.get("extra"), str):
            data["extra"] = json.loads(data["extra"])
        record = cls(**data)
        if verify and not record.verify_hash():
            raise IntegrityError(f"record {record.artifact_id}: record_sha256 mismatch")
        return record

    # --- integrity -----------------------------------------------------
    def compute_hash(self) -> str:
        payload = self.to_dict()
        payload.pop("record_sha256")
        return sha256_bytes(canonical_json(payload))

    def verify_hash(self) -> bool:
        return self.record_sha256 == self.compute_hash()


EVIDENCE_FIELDS: tuple[str, ...] = tuple(f.name for f in fields(EvidenceRecord))
