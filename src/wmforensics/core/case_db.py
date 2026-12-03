"""SQLite case database holding acquired sources and normalised evidence records."""

from __future__ import annotations

import csv
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

from wmforensics import __version__
from wmforensics.core.errors import CaseMismatchError, IntegrityError
from wmforensics.core.models import EVIDENCE_FIELDS, EvidenceRecord

SCHEMA_VERSION = 1

_BOOL_COLUMNS = {"private_mode", "encrypted", "decrypted"}

_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sources (
    source_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    path             TEXT NOT NULL,
    sha256           TEXT NOT NULL CHECK (length(sha256) = 64),
    size             INTEGER,
    acquired_at_utc  TEXT NOT NULL,
    description      TEXT,
    UNIQUE (path, sha256)
);
CREATE TABLE IF NOT EXISTS collections (
    collection_id     TEXT PRIMARY KEY,
    run_id            TEXT NOT NULL,
    phase             TEXT NOT NULL,
    browser           TEXT,
    mode              TEXT,
    countermeasure    TEXT,
    collected_at_utc  TEXT,
    ingested_at_utc   TEXT NOT NULL,
    path              TEXT NOT NULL,
    manifest_sha256   TEXT NOT NULL CHECK (length(manifest_sha256) = 64),
    file_count        INTEGER NOT NULL,
    total_bytes       INTEGER NOT NULL,
    run_info          TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
    {", ".join(
        f"{name} INTEGER" if name in _BOOL_COLUMNS
        else ("artifact_id TEXT PRIMARY KEY" if name == "artifact_id"
              else (f"{name} TEXT NOT NULL" if name == "record_sha256" else f"{name} TEXT"))
        for name in EVIDENCE_FIELDS
    )}
);
CREATE INDEX IF NOT EXISTS idx_evidence_time ON evidence (timestamp_utc);
CREATE INDEX IF NOT EXISTS idx_evidence_app_type ON evidence (app, artifact_type);
CREATE INDEX IF NOT EXISTS idx_evidence_run ON evidence (run_id);
"""


def _to_row(record: EvidenceRecord) -> tuple:
    d = record.to_dict()
    row = []
    for name in EVIDENCE_FIELDS:
        v = d[name]
        if name == "extra":
            v = json.dumps(v, ensure_ascii=False, sort_keys=True)
        elif name in _BOOL_COLUMNS and v is not None:
            v = int(v)
        row.append(v)
    return tuple(row)


class CaseDB:
    """One SQLite file per case. Use as a context manager."""

    def __init__(self, path: str | os.PathLike[str], case_id: str):
        if not case_id:
            raise ValueError("case_id is required")
        self.path = Path(path)
        self.case_id = case_id
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(_SCHEMA)
        self._init_meta()

    def _init_meta(self) -> None:
        meta = self.meta()
        if not meta:
            with self.conn:
                self.conn.executemany(
                    "INSERT INTO meta(key, value) VALUES (?, ?)",
                    [
                        ("case_id", self.case_id),
                        ("schema_version", str(SCHEMA_VERSION)),
                        ("created_at_utc", datetime.now(timezone.utc).isoformat()),
                        ("tool_version", __version__),
                    ],
                )
        elif meta.get("case_id") != self.case_id:
            self.conn.close()
            raise CaseMismatchError(
                f"{self.path} belongs to case {meta.get('case_id')!r}, not {self.case_id!r}"
            )

    # --- lifecycle -------------------------------------------------------
    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "CaseDB":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def meta(self) -> dict[str, str]:
        return {r["key"]: r["value"] for r in self.conn.execute("SELECT key, value FROM meta")}

    # --- sources ---------------------------------------------------------
    def add_source(
        self, path: str, sha256: str, size: int | None = None, description: str | None = None
    ) -> int:
        with self.conn:
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO sources(path, sha256, size, acquired_at_utc, description) "
                "VALUES (?, ?, ?, ?, ?)",
                (path, sha256.lower(), size, datetime.now(timezone.utc).isoformat(), description),
            )
            if cur.rowcount:
                return int(cur.lastrowid)
        row = self.conn.execute(
            "SELECT source_id FROM sources WHERE path = ? AND sha256 = ?", (path, sha256.lower())
        ).fetchone()
        return int(row["source_id"])

    def sources(self) -> list[dict]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM sources ORDER BY source_id")]

    # --- collections (one acquisition = one run phase) -------------------
    def add_collection(
        self,
        *,
        collection_id: str,
        run_id: str,
        phase: str,
        path: str,
        manifest_sha256: str,
        file_count: int,
        total_bytes: int,
        run_info: dict,
        browser: str | None = None,
        mode: str | None = None,
        countermeasure: str | None = None,
        collected_at_utc: str | None = None,
    ) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO collections (collection_id, run_id, phase, browser, mode, countermeasure, "
                "collected_at_utc, ingested_at_utc, path, manifest_sha256, file_count, total_bytes, run_info) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    collection_id, run_id, phase, browser, mode, countermeasure, collected_at_utc,
                    datetime.now(timezone.utc).isoformat(), path, manifest_sha256.lower(),
                    file_count, total_bytes, json.dumps(run_info, ensure_ascii=False, sort_keys=True),
                ),
            )

    def has_collection(self, collection_id: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM collections WHERE collection_id = ?", (collection_id,)
        ).fetchone()
        return row is not None

    def collections(self) -> list[dict]:
        rows = []
        for r in self.conn.execute("SELECT * FROM collections ORDER BY run_id, phase"):
            d = dict(r)
            d["run_info"] = json.loads(d["run_info"])
            rows.append(d)
        return rows

    # --- evidence --------------------------------------------------------
    def add_records(self, records: Iterable[EvidenceRecord]) -> int:
        """Insert records atomically. Fails (and inserts nothing) on a bad hash, wrong case or duplicate id."""
        rows = []
        for rec in records:
            if rec.case_id != self.case_id:
                raise CaseMismatchError(f"record {rec.artifact_id} belongs to case {rec.case_id!r}")
            if not rec.verify_hash():
                raise IntegrityError(f"record {rec.artifact_id}: record_sha256 mismatch")
            rows.append(_to_row(rec))
        placeholders = ", ".join("?" for _ in EVIDENCE_FIELDS)
        with self.conn:
            self.conn.executemany(
                f"INSERT INTO evidence ({', '.join(EVIDENCE_FIELDS)}) VALUES ({placeholders})", rows
            )
        return len(rows)

    def count(self) -> int:
        return int(self.conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0])

    def get(self, artifact_id: str, *, verify: bool = True) -> EvidenceRecord | None:
        row = self.conn.execute("SELECT * FROM evidence WHERE artifact_id = ?", (artifact_id,)).fetchone()
        return EvidenceRecord.from_dict(dict(row), verify=verify) if row else None

    def iter_records(
        self,
        *,
        app: str | None = None,
        artifact_type: str | None = None,
        run_id: str | None = None,
        verify: bool = True,
    ) -> Iterator[EvidenceRecord]:
        clauses, params = [], []
        for col, val in (("app", app), ("artifact_type", artifact_type), ("run_id", run_id)):
            if val is not None:
                clauses.append(f"{col} = ?")
                params.append(getattr(val, "value", val))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM evidence {where} ORDER BY timestamp_utc IS NULL, timestamp_utc, artifact_id"
        for row in self.conn.execute(sql, params):
            yield EvidenceRecord.from_dict(dict(row), verify=verify)

    def verify_records(self) -> list[str]:
        """Return artifact_ids whose stored content no longer matches record_sha256."""
        return [r.artifact_id for r in self.iter_records(verify=False) if not r.verify_hash()]

    # --- export ----------------------------------------------------------
    def export_jsonl(self, out: str | os.PathLike[str]) -> int:
        n = 0
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            for rec in self.iter_records():
                fh.write(json.dumps(rec.to_dict(), ensure_ascii=False, sort_keys=True) + "\n")
                n += 1
        return n

    def export_csv(self, out: str | os.PathLike[str]) -> int:
        n = 0
        with open(out, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(EVIDENCE_FIELDS))
            writer.writeheader()
            for rec in self.iter_records():
                d = rec.to_dict()
                d["extra"] = json.dumps(d["extra"], ensure_ascii=False, sort_keys=True)
                writer.writerow(d)
                n += 1
        return n
