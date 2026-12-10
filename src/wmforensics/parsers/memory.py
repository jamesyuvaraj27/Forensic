"""Read-only RAM / Hyper-V .VMRS marker scanner for private-mode forensics.

Scans raw memory dumps (``.raw``, ``.mem``, ``.dmp``, ``.vmem``) and Hyper-V
saved-state / checkpoint memory files (``.vmrs``) in fixed-size streaming
chunks so multi-gigabyte images never load fully into RAM and evidence files
are opened strictly read-only (``rb``).

Never exports surrounding memory context or key bytes: emits only marker hit
counts, encodings and byte offsets as ``EvidenceRecord`` entries with
``record_state = RecordState.MEMORY``.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Sequence

from wmforensics.core.models import ArtifactType, EvidenceRecord, RecordState
from wmforensics.parsers.base import ParseContext, SourceHasher, build_record

EXTRACTOR = "wmforensics.parsers.memory"
DEFAULT_CHUNK_BYTES = 4 * 1024 * 1024
MAX_OFFSET_SAMPLES = 16

DEFAULT_INDICATORS: tuple[tuple[str, str], ...] = (
    ("origin_whatsapp", "web.whatsapp.com"),
    ("idb_model_storage", "model-storage"),
    ("idb_wawc_db_enc", "wawc_db_enc"),
    ("msg_ciphertext_field", "msgRowOpaqueData"),
    ("ls_key_salt", "WebEncKeySalt"),
)


@dataclass(frozen=True)
class MemoryMarker:
    """One plaintext search target (scanned in UTF-8 and optionally UTF-16LE)."""

    label: str
    text: str
    category: str = "marker"
    utf16: bool = True


@dataclass(frozen=True)
class MemoryHit:
    """Aggregated match statistics for one marker + encoding inside a memory file."""

    label: str
    category: str
    encoding: str
    hit_count: int
    sample_offsets: tuple[int, ...]


def _compile_patterns(
    markers: Sequence[MemoryMarker],
) -> list[tuple[MemoryMarker, str, bytes]]:
    compiled: list[tuple[MemoryMarker, str, bytes]] = []
    seen: set[tuple[str, str, bytes]] = set()
    for m in markers:
        if not m.text:
            continue
        variants: list[tuple[str, bytes]] = [("utf-8", m.text.encode("utf-8"))]
        if m.utf16:
            variants.append(("utf-16le", m.text.encode("utf-16le")))
        for enc, raw in variants:
            key = (m.label, enc, raw)
            if raw and key not in seen:
                seen.add(key)
                compiled.append((m, enc, raw))
    return compiled


def scan_memory_file(
    path: str | Path,
    markers: Sequence[MemoryMarker] | None = None,
    *,
    include_defaults: bool = True,
    chunk_bytes: int = DEFAULT_CHUNK_BYTES,
) -> list[MemoryHit]:
    """Scan ``path`` read-only for marker byte sequences across chunk boundaries.

    Returns one :class:`MemoryHit` per ``(marker, encoding)`` that had at least
    one match, ordered deterministically by marker order then encoding.
    """
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"memory image not found: {p}")
    if chunk_bytes <= 0:
        raise ValueError("chunk_bytes must be positive")

    all_markers: list[MemoryMarker] = []
    if include_defaults:
        all_markers.extend(
            MemoryMarker(label=lbl, text=txt, category="app_indicator", utf16=False)
            for lbl, txt in DEFAULT_INDICATORS
        )
    if markers:
        all_markers.extend(markers)

    compiled = _compile_patterns(all_markers)
    if not compiled:
        return []

    max_len = max(len(pat) for _, _, pat in compiled)
    overlap = max(0, max_len - 1)
    counts = [0] * len(compiled)
    offsets: list[list[int]] = [[] for _ in compiled]

    prev = b""
    file_offset = 0
    with p.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_bytes)
            if not chunk:
                break
            buf = prev + chunk
            buf_base = file_offset - len(prev)
            for i, (_, _, pat) in enumerate(compiled):
                start = max(0, len(prev) - len(pat) + 1)
                idx = buf.find(pat, start)
                while idx != -1:
                    counts[i] += 1
                    if len(offsets[i]) < MAX_OFFSET_SAMPLES:
                        offsets[i].append(buf_base + idx)
                    idx = buf.find(pat, idx + 1)
            file_offset += len(chunk)
            prev = buf[-overlap:] if overlap else b""

    return [
        MemoryHit(
            label=m.label,
            category=m.category,
            encoding=enc,
            hit_count=counts[i],
            sample_offsets=tuple(offsets[i]),
        )
        for i, (m, enc, _) in enumerate(compiled)
        if counts[i] > 0
    ]


def markers_from_ground_truth(csv_path: str | Path) -> list[MemoryMarker]:
    """Build :class:`MemoryMarker` entries from a ground-truth seed CSV.

    Extracts ``actual_text_sent`` / ``content_to_send`` and any ``EDIT to: ...``
    replacement text so both pre-edit and post-edit phrases are searched.
    """
    p = Path(csv_path)
    out: list[MemoryMarker] = []
    with p.open("r", encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            item_id = (row.get("id") or "").strip()
            if not item_id:
                continue
            sent = (row.get("actual_text_sent") or row.get("content_to_send") or "").strip()
            if sent and not sent.lower().startswith("stock photo"):
                prefix = sent.split()[0]
                if "-" in prefix and len(prefix) >= 5:
                    out.append(MemoryMarker(label=f"{item_id}:tag", text=prefix, category="ground_truth_tag"))
                out.append(MemoryMarker(label=f"{item_id}:sent", text=sent, category="ground_truth_text"))
            action = (row.get("action_after_sending") or "").strip()
            if action.upper().startswith("EDIT TO:"):
                edited = action.split(":", 1)[1].strip()
                if edited:
                    out.append(MemoryMarker(label=f"{item_id}:edited", text=edited, category="ground_truth_text"))
    return out


def memory_records(
    path: str | Path,
    ctx: ParseContext,
    hasher: SourceHasher | None = None,
    *,
    markers: Sequence[MemoryMarker] | None = None,
    include_defaults: bool = True,
    chunk_bytes: int = DEFAULT_CHUNK_BYTES,
) -> Iterator[EvidenceRecord]:
    """Yield one :class:`EvidenceRecord` per matched ``(marker, encoding)``."""
    p = Path(path)
    hasher = hasher or SourceHasher(ctx.evidence_root)
    hits = scan_memory_file(
        p,
        markers=markers,
        include_defaults=include_defaults,
        chunk_bytes=chunk_bytes,
    )
    for hit in hits:
        art_type = ArtifactType.STORAGE if hit.category == "app_indicator" else ArtifactType.MESSAGE
        yield build_record(
            ctx,
            hasher,
            p,
            artifact_type=art_type,
            record_state=RecordState.MEMORY,
            extractor=EXTRACTOR,
            encrypted=False,
            decrypted=False,
            extra={
                "source": "memory",
                "category": hit.category,
                "marker": hit.label,
                "encoding": hit.encoding,
                "hit_count": hit.hit_count,
                "first_offset": hit.sample_offsets[0] if hit.sample_offsets else None,
                "sample_offsets": list(hit.sample_offsets),
            },
        )
