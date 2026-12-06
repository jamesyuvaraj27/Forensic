"""Version-state classification for LevelDB (Chromium Local Storage, IndexedDB, ...).

LevelDB never edits data in place. A write appends a new version of the key with a
higher sequence number; a delete appends a *tombstone*. Old versions stay in ``.log``
and ``.ldb`` files until compaction removes them, which is why deleted messages can be
recovered for a while after deletion (base paper §4; PRECAUTIONS §6 on timing).

ccl_chromium_reader returns every version it finds, but its ``is_live`` /
``KeyState.Live`` flag only means "this entry is a put, not a tombstone": an old value
that was later overwritten or deleted is still ``Live``. This module works out the real
state of each version from the sequence numbers of all versions of the same key:

=============  =====================================================================
``current``    newest version of the key, and it is a value     → RecordState.LIVE
``deleted``    value immediately followed by a tombstone          → RecordState.DELETED
``superseded`` value later overwritten by another value           → RecordState.DELETED
``tombstone``  the delete marker itself (key known, no value)     → RecordState.DELETED
=============  =====================================================================

"deleted" vs "superseded" matters for the paper: a deleted message and an edited one
leave different traces.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable, Iterable, Iterator
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Generic, TypeVar

from wmforensics.core.models import RecordState

T = TypeVar("T")


class VersionState(str, Enum):
    CURRENT = "current"
    DELETED = "deleted"
    SUPERSEDED = "superseded"
    TOMBSTONE = "tombstone"

    @property
    def record_state(self) -> RecordState:
        return RecordState.LIVE if self is VersionState.CURRENT else RecordState.DELETED


@dataclass(frozen=True)
class Classified(Generic[T]):
    item: T
    state: VersionState
    duplicates: int = 0   # other copies of the same (key, seq) seen in other files, ignored


def classify_versions(
    items: Iterable[T],
    *,
    key: Callable[[T], Hashable],
    seq: Callable[[T], int],
    is_put: Callable[[T], bool],
) -> list[Classified[T]]:
    """Classify every version of every key. Returns all versions, ordered by sequence number.

    The same (key, seq) can appear twice (e.g. in a ``.log`` and in the ``.ldb`` it was
    compacted into); the first one is kept and the extra copies are counted.
    """
    groups: dict[Hashable, dict[int, T]] = {}
    dupes: dict[tuple[Hashable, int], int] = {}
    for it in items:
        k, s = key(it), seq(it)
        versions = groups.setdefault(k, {})
        if s in versions:
            dupes[(k, s)] = dupes.get((k, s), 0) + 1
            continue
        versions[s] = it

    out: list[tuple[int, Classified[T]]] = []
    for k, versions in groups.items():
        ordered = sorted(versions.items())
        for i, (s, it) in enumerate(ordered):
            if not is_put(it):
                state = VersionState.TOMBSTONE
            elif i == len(ordered) - 1:
                state = VersionState.CURRENT
            elif not is_put(ordered[i + 1][1]):
                state = VersionState.DELETED
            else:
                state = VersionState.SUPERSEDED
            out.append((s, Classified(it, state, dupes.get((k, s), 0))))
    out.sort(key=lambda pair: pair[0])
    return [c for _, c in out]


@dataclass(frozen=True)
class RawVersion:
    """One LevelDB entry, independent of what the database stores."""

    user_key: bytes
    value: bytes
    seq: int
    is_put: bool
    origin_file: Path
    file_type: str      # "log" or "ldb"
    offset: int


def read_raw_versions(leveldb_dir: str | Path) -> tuple[list[RawVersion], list[str]]:
    """Read every entry from every ``.log``/``.ldb`` file of a LevelDB folder.

    Returns ``(versions, damage)``: ``damage`` lists the regions the reader had to skip
    (corruption, a write cut short), so a partial read is never silent.
    """
    from ccl_chromium_reader.storage_formats import ccl_leveldb

    out: list[RawVersion] = []
    with ccl_leveldb.RawLevelDb(Path(leveldb_dir)) as db:
        for r in db.iterate_records_raw():
            out.append(RawVersion(
                user_key=r.user_key,
                value=r.value,
                seq=r.seq,
                is_put=r.state != ccl_leveldb.KeyState.Deleted,
                origin_file=Path(r.origin_file),
                file_type="ldb" if r.file_type == ccl_leveldb.FileType.Ldb else "log",
                offset=r.offset,
            ))
        damage = [f"file {d.file_no:06d} @{d.offset}+{d.length}: {d.reason}" for d in db.damage]
    return out, damage


def classify_raw(versions: Iterable[RawVersion]) -> list[Classified[RawVersion]]:
    return classify_versions(versions, key=lambda v: v.user_key, seq=lambda v: v.seq, is_put=lambda v: v.is_put)


def iter_states(leveldb_dir: str | Path) -> Iterator[Classified[RawVersion]]:
    """Convenience: every raw version of a LevelDB folder with its version state."""
    versions, _ = read_raw_versions(leveldb_dir)
    yield from classify_raw(versions)
