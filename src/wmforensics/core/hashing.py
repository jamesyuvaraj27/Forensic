"""SHA-256 hashing of evidence: single files, byte strings and whole directory trees.

All source files are opened strictly read-only (``"rb"``). A directory manifest
records every file's relative path, size, modification time and SHA-256 so that
the same tree can later be re-verified (before/after analysis, ISO/IEC 27037).
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ALGORITHM = "sha256"
CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming reads; memory use is constant
MANIFEST_VERSION = 1


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding used whenever a structure is hashed."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | os.PathLike[str], chunk_size: int = CHUNK_SIZE) -> str:
    """Stream a file read-only and return its lowercase hex SHA-256."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class FileHash:
    path: str  # relative to the manifest root, POSIX separators
    size: int
    mtime_utc: str
    sha256: str


@dataclass
class Manifest:
    root: str
    created_at_utc: str
    algorithm: str = ALGORITHM
    version: int = MANIFEST_VERSION
    files: list[FileHash] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)  # symlinks / unreadable entries

    @property
    def file_count(self) -> int:
        return len(self.files)

    @property
    def total_bytes(self) -> int:
        return sum(f.size for f in self.files)

    def by_path(self) -> dict[str, FileHash]:
        return {f.path: f for f in self.files}

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def save(self, path: str | os.PathLike[str]) -> None:
        Path(path).write_text(
            json.dumps(self.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8"
        )

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> "Manifest":
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))  # tolerate a BOM
        if data.get("algorithm") != ALGORITHM:
            raise ValueError(f"unsupported manifest algorithm: {data.get('algorithm')!r}")
        files = [FileHash(**f) for f in data.pop("files", [])]
        return cls(files=files, **data)


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def hash_tree(root: str | os.PathLike[str]) -> Manifest:
    """Hash every regular file below ``root`` (symlinks are recorded as skipped, not followed)."""
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise NotADirectoryError(str(root_path))
    manifest = Manifest(root=str(root_path), created_at_utc=datetime.now(timezone.utc).isoformat())

    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root_path).as_posix()
            if full.is_symlink():
                manifest.skipped.append(rel)
                continue
            try:
                st = full.stat()
                digest = sha256_file(full)
            except OSError:
                manifest.skipped.append(rel)
                continue
            manifest.files.append(FileHash(rel, st.st_size, _iso_utc(st.st_mtime), digest))
    manifest.files.sort(key=lambda f: f.path)
    return manifest


@dataclass
class VerificationResult:
    matched: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not (self.modified or self.missing or self.added)

    def summary(self) -> str:
        return (
            f"matched={len(self.matched)} modified={len(self.modified)} "
            f"missing={len(self.missing)} added={len(self.added)}"
        )


def verify_manifest(
    manifest: Manifest, root: str | os.PathLike[str] | None = None
) -> VerificationResult:
    """Re-hash the tree and compare it with ``manifest`` (content hash only, not mtime)."""
    current = hash_tree(root if root is not None else manifest.root).by_path()
    expected = manifest.by_path()
    result = VerificationResult()
    for rel, fh in expected.items():
        now = current.get(rel)
        if now is None:
            result.missing.append(rel)
        elif now.sha256 != fh.sha256:
            result.modified.append(rel)
        else:
            result.matched.append(rel)
    result.added = sorted(set(current) - set(expected))
    return result
