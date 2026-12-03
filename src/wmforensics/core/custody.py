"""Tamper-evident chain-of-custody log.

Each entry is one JSON line. Its ``entry_hash`` is the SHA-256 of the entry's
canonical JSON (without ``entry_hash``) and includes ``prev_hash``, the hash of
the previous entry. Editing, deleting or reordering any entry breaks the chain.

Limitation: removing entries from the *end* of the log cannot be detected from
the log alone. Record :meth:`CustodyLog.head` in the case report (or another
independent place) so truncation can be detected against that anchor.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wmforensics.core.hashing import canonical_json, sha256_bytes

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class CustodyEntry:
    seq: int
    timestamp_utc: str
    actor: str
    action: str
    target: str
    sha256: str | None
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str = ""

    def payload(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("entry_hash")
        return data

    def compute_hash(self) -> str:
        return sha256_bytes(canonical_json(self.payload()))


@dataclass
class CustodyVerification:
    ok: bool
    count: int
    head: str
    error: str | None = None
    line: int | None = None


class CustodyLog:
    """Append-only JSONL custody log stored at ``path``."""

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)

    def _read(self) -> list[CustodyEntry]:
        if not self.path.exists():
            return []
        entries = []
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    entries.append(CustodyEntry(**json.loads(line)))
        return entries

    def entries(self) -> list[CustodyEntry]:
        return self._read()

    def head(self) -> tuple[int, str]:
        """(sequence number, hash) of the last entry; (0, GENESIS_HASH) when empty."""
        entries = self._read()
        if not entries:
            return 0, GENESIS_HASH
        return entries[-1].seq, entries[-1].entry_hash

    def append(
        self,
        actor: str,
        action: str,
        target: str,
        sha256: str | None = None,
        details: dict[str, Any] | None = None,
        *,
        timestamp: datetime | None = None,
    ) -> CustodyEntry:
        if not actor or not action or not target:
            raise ValueError("actor, action and target are required")
        ts = timestamp or datetime.now(timezone.utc)
        if ts.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        seq, prev = self.head()
        draft = CustodyEntry(
            seq=seq + 1,
            timestamp_utc=ts.astimezone(timezone.utc).isoformat(),
            actor=actor,
            action=action,
            target=target,
            sha256=sha256.lower() if sha256 else None,
            details=dict(details or {}),
            prev_hash=prev,
        )
        canonical_json(draft.details)  # fail early if details are not JSON-serialisable
        entry = CustodyEntry(**{**asdict(draft), "entry_hash": draft.compute_hash()})
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(asdict(entry), ensure_ascii=False, sort_keys=True) + "\n")
        return entry

    def verify(self, expected_head: str | None = None) -> CustodyVerification:
        prev = GENESIS_HASH
        count = 0
        try:
            entries = self._read()
        except (json.JSONDecodeError, TypeError) as exc:
            return CustodyVerification(False, 0, prev, f"unparseable log: {exc}")
        for i, entry in enumerate(entries, start=1):
            if entry.seq != i:
                return CustodyVerification(False, count, prev, f"sequence gap: expected {i}, got {entry.seq}", i)
            if entry.prev_hash != prev:
                return CustodyVerification(False, count, prev, "prev_hash does not match previous entry", i)
            if entry.compute_hash() != entry.entry_hash:
                return CustodyVerification(False, count, prev, "entry_hash mismatch (entry modified)", i)
            prev = entry.entry_hash
            count += 1
        if expected_head is not None and expected_head != prev:
            return CustodyVerification(False, count, prev, "head does not match expected anchor (log truncated or replaced)")
        return CustodyVerification(True, count, prev)
