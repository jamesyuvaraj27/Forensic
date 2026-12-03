"""Core services: SHA-256 hashing, chain-of-custody log, evidence data model, case database."""

from wmforensics.core.case_db import CaseDB
from wmforensics.core.custody import CustodyLog
from wmforensics.core.errors import CaseMismatchError, IntegrityError, WmForensicsError
from wmforensics.core.hashing import hash_tree, sha256_bytes, sha256_file, verify_manifest
from wmforensics.core.models import ArtifactType, EvidenceRecord, RecordState

__all__ = [
    "ArtifactType",
    "CaseDB",
    "CaseMismatchError",
    "CustodyLog",
    "EvidenceRecord",
    "IntegrityError",
    "RecordState",
    "WmForensicsError",
    "hash_tree",
    "sha256_bytes",
    "sha256_file",
    "verify_manifest",
]
