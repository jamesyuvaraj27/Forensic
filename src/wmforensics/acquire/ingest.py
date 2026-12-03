"""Ingest a collection pulled from the lab VM into a case.

A collection folder (written by ``tools/lab/guest/Collect-Artifacts.ps1``) contains::

    collection.json     guest-side metadata (run id, phase, OS/browser versions, ...)
    manifest.json       guest-side SHA-256 manifest of every collected file
    browsers/<id>/...   copied browser data
    os/...              Prefetch, Jump Lists, exported event logs, SRUM

Ingest re-hashes every file on the host and compares it with the guest manifest.
This proves the transfer out of the VM changed nothing. Only a fully verified
collection is registered in the case database and the chain-of-custody log;
a failed verification is logged to custody as well and then raised.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wmforensics.core.case_db import CaseDB
from wmforensics.core.custody import CustodyLog
from wmforensics.core.errors import IntegrityError
from wmforensics.core.hashing import Manifest, VerificationResult, sha256_file, verify_manifest

METADATA_FILES = {"manifest.json", "collection.json"}
REQUIRED_RUN_KEYS = ("run_id", "phase")


@dataclass
class IngestResult:
    collection_id: str
    file_count: int
    total_bytes: int
    manifest_sha256: str
    verification: VerificationResult
    custody_head: str


def _load_collection_meta(folder: Path) -> dict[str, Any]:
    meta_path = folder / "collection.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"{meta_path} missing: not a lab collection folder")
    meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
    missing = [k for k in REQUIRED_RUN_KEYS if not meta.get(k)]
    if missing:
        raise ValueError(f"collection.json lacks required keys: {missing}")
    return meta


def _evidence_only(result: VerificationResult) -> VerificationResult:
    """Metadata files are written next to the evidence; they are not part of the manifest."""
    result.added = [p for p in result.added if p not in METADATA_FILES]
    return result


def ingest_collection(
    folder: str | Path,
    db: CaseDB,
    custody: CustodyLog,
    actor: str,
) -> IngestResult:
    folder = Path(folder).resolve()
    meta = _load_collection_meta(folder)
    manifest_path = folder / "manifest.json"
    manifest = Manifest.load(manifest_path)
    manifest_sha = sha256_file(manifest_path)
    collection_id = f"{meta['run_id']}:{meta['phase']}"
    if db.has_collection(collection_id):
        raise ValueError(f"{collection_id} is already ingested in this case")

    result = _evidence_only(verify_manifest(manifest, folder))
    details = {
        "collection_id": collection_id,
        "summary": result.summary(),
        "guest_root": manifest.root,
        "file_count": manifest.file_count,
    }
    if not result.ok:
        details["problems"] = {
            "modified": result.modified[:50],
            "missing": result.missing[:50],
            "added": result.added[:50],
        }
        custody.append(actor, "ingest_failed", str(folder), manifest_sha, details)
        raise IntegrityError(f"{collection_id}: host re-hash does not match guest manifest ({result.summary()})")

    for fh in manifest.files:
        db.add_source(f"{collection_id}/{fh.path}", fh.sha256, fh.size, "lab collection")
    db.add_collection(
        collection_id=collection_id,
        run_id=meta["run_id"],
        phase=meta["phase"],
        browser=meta.get("browser"),
        mode=meta.get("mode"),
        countermeasure=meta.get("countermeasure"),
        collected_at_utc=meta.get("collected_at_utc"),
        path=str(folder),
        manifest_sha256=manifest_sha,
        file_count=manifest.file_count,
        total_bytes=manifest.total_bytes,
        run_info=meta,
    )
    entry = custody.append(actor, "ingest_verified", str(folder), manifest_sha, details)
    return IngestResult(
        collection_id, manifest.file_count, manifest.total_bytes, manifest_sha, result, entry.entry_hash
    )
