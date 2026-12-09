"""Score parsed WhatsApp records against a ground-truth seed file.

Ground truth (CSV, kept outside the repository) has one row per seeded message: ``id``, ``from``
(``A`` = the account linked in the lab VM, ``B`` = the chat partner), ``type`` (text/image/document),
``action_after_sending`` (keep / DELETE FOR EVERYONE / DELETE FOR ME / EDIT ...), ``sent_time_IST_HH:MM``,
``sent_date`` (YYYY-MM-DD) and ``done_Y/N``. Send times have minute precision and are local times;
``tz_offset`` converts them to UTC.

Matching: a ground-truth item matches a message key whose records have the same direction
(``from_me`` = sent by A), a compatible message type, and a sender-clock timestamp inside the item's
minute, widened by ``tolerance_s`` on both sides for phone clock skew. Each key matches at most one
item; items are matched in send order and the closest key wins.

Metrics per run (see IMPLEMENTATION_PLAN.md section 4):

* **ARR** artifact recovery rate: items with any evidence (the message, or for a delete-for-everyone
  item at least its revoke marker) / all items.
* **Deleted recovery**: delete items (for everyone or for me) whose ORIGINAL message record was
  recovered / all delete items.
* **Pre-edit recovery**: edited items with at least two distinct message bodies (ciphertexts or
  plaintexts) among the key's versions / all edited items.
* **DSR** decryption success rate: decrypted / encrypted message records of matched items.
* **Timeline MAE**: mean absolute distance (s) between the recovered timestamp and the ground-truth
  minute (0 when inside it).
* **ESR** evidence survival rate (:func:`survival`): items present in a later or countermeasure run /
  items present in the baseline run.

No message content is read or printed: only ids, states and times.
"""
from __future__ import annotations

import csv
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

TYPE_MAP = {"text": {"chat"}, "image": {"image"}, "document": {"document"}, "video": {"video"},
            "audio": {"audio", "ptt"}}
ACTIONS = ("keep", "delete_everyone", "delete_me", "edit")


@dataclass(frozen=True)
class GroundTruthItem:
    item_id: str
    from_me: bool
    kind: str
    action: str
    sent_utc: datetime          # start of the ground-truth minute, UTC

    @property
    def is_delete(self) -> bool:
        return self.action in ("delete_everyone", "delete_me")


@dataclass
class ItemOutcome:
    item_id: str
    action: str
    kind: str
    present: bool = False
    original_recovered: bool = False
    marker_found: bool = False
    deletion_evidenced: bool = False
    edit_evidenced: bool = False
    pre_edit_recovered: bool = False
    versions: int = 0
    encrypted: int = 0
    decrypted: int = 0
    record_utc: str | None = None
    ts_error_s: float | None = None
    msg_key: str | None = None


@dataclass
class RunScore:
    label: str
    items: list[ItemOutcome] = field(default_factory=list)

    def _rate(self, num: int, den: int) -> float | None:
        return num / den if den else None

    @property
    def arr(self) -> float | None:
        return self._rate(sum(i.present for i in self.items), len(self.items))

    @property
    def deleted_recovery(self) -> float | None:
        d = [i for i in self.items if i.action in ("delete_everyone", "delete_me")]
        return self._rate(sum(i.original_recovered for i in d), len(d))

    @property
    def pre_edit_recovery(self) -> float | None:
        e = [i for i in self.items if i.action == "edit"]
        return self._rate(sum(i.pre_edit_recovered for i in e), len(e))

    @property
    def dsr(self) -> float | None:
        return self._rate(sum(i.decrypted for i in self.items), sum(i.encrypted for i in self.items))

    @property
    def mae_s(self) -> float | None:
        errs = [i.ts_error_s for i in self.items if i.ts_error_s is not None]
        return sum(errs) / len(errs) if errs else None

    @property
    def max_err_s(self) -> float | None:
        errs = [i.ts_error_s for i in self.items if i.ts_error_s is not None]
        return max(errs) if errs else None

    def summary(self) -> dict[str, Any]:
        return {"run": self.label, "items": len(self.items),
                "present": sum(i.present for i in self.items), "arr": self.arr,
                "deleted_items": sum(i.action in ("delete_everyone", "delete_me") for i in self.items),
                "deleted_recovery": self.deleted_recovery,
                "edit_items": sum(i.action == "edit" for i in self.items),
                "pre_edit_recovery": self.pre_edit_recovery,
                "dsr": self.dsr, "mae_s": self.mae_s, "max_err_s": self.max_err_s}


# --- ground truth -------------------------------------------------------------------------
def parse_tz(offset: str) -> timezone:
    m = re.fullmatch(r"([+-])(\d{1,2}):?(\d{2})", offset.strip())
    if not m:
        raise ValueError(f"bad time-zone offset {offset!r}, expected e.g. +05:30")
    delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
    return timezone(delta if m.group(1) == "+" else -delta)


def parse_action(text: str) -> str:
    t = (text or "").upper()
    if "DELETE FOR EVERYONE" in t:
        return "delete_everyone"
    if "DELETE FOR ME" in t:
        return "delete_me"
    if t.startswith("EDIT"):
        return "edit"
    return "keep"


def load_ground_truth(path: str | Path, tz_offset: str = "+05:30", account: str = "A") -> list[GroundTruthItem]:
    tz = parse_tz(tz_offset)
    items: list[GroundTruthItem] = []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if (row.get("done_Y/N") or "").strip().upper() != "Y":
                continue
            hhmm = (row.get("sent_time_IST_HH:MM") or "").strip()
            day = (row.get("sent_date") or "").strip()
            if not re.fullmatch(r"\d{1,2}:\d{2}", hhmm) or not day:
                raise ValueError(f"ground-truth row {row.get('id')}: missing sent date/time")
            local = datetime.strptime(f"{day} {hhmm}", "%Y-%m-%d %H:%M").replace(tzinfo=tz)
            items.append(GroundTruthItem(
                item_id=row["id"].strip(),
                from_me=row["from"].strip().upper() == account.upper(),
                kind=(row.get("type") or "text").strip().lower(),
                action=parse_action(row.get("action_after_sending", "")),
                sent_utc=local.astimezone(timezone.utc)))
    return sorted(items, key=lambda i: (i.sent_utc, i.item_id))


# --- records ------------------------------------------------------------------------------
def load_records(path: str | Path) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _ts(rec: dict[str, Any]) -> datetime | None:
    v = rec.get("timestamp_utc")
    return datetime.fromisoformat(v) if v else None


def _minute_error(ts: datetime, start: datetime) -> float:
    end = start + timedelta(seconds=60)
    if ts < start:
        return (start - ts).total_seconds()
    if ts >= end:
        return (ts - end).total_seconds()
    return 0.0


def _body_id(rec: dict[str, Any]) -> str | None:
    opaque = (rec.get("extra") or {}).get("opaque") or {}
    return opaque.get("data_sha256") or rec.get("content_preview")


def score_run(label: str, items: Sequence[GroundTruthItem], records: Iterable[dict[str, Any]],
              tolerance_s: float = 60.0) -> RunScore:
    by_key: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        if r.get("artifact_type") != "message" or not r.get("timestamp_utc"):
            continue
        key = (r.get("extra") or {}).get("msg_key")
        if key:
            by_key[key].append(r)

    def key_info(recs: list[dict[str, Any]]) -> tuple[set[str], bool | None, datetime]:
        types = {(x.get("extra") or {}).get("msg_type") for x in recs}
        return types, (recs[0].get("extra") or {}).get("from_me"), _ts(recs[0])

    info = {k: key_info(v) for k, v in by_key.items()}
    used: set[str] = set()
    score = RunScore(label)
    tol = timedelta(seconds=tolerance_s)
    for item in items:
        out = ItemOutcome(item.item_id, item.action, item.kind)
        lo, hi = item.sent_utc - tol, item.sent_utc + timedelta(seconds=60) + tol
        mid = item.sent_utc + timedelta(seconds=30)
        wanted = TYPE_MAP.get(item.kind, {item.kind})

        def candidates(types_ok) -> list[str]:
            c = [k for k, (types, fm, ts) in info.items()
                 if k not in used and fm == item.from_me and ts and lo <= ts < hi and types_ok(types)]
            return sorted(c, key=lambda k: abs((info[k][2] - mid).total_seconds()))

        content = candidates(lambda t: bool(t & wanted))
        if content:
            k = content[0]
            used.add(k)
            recs = by_key[k]
            ts = info[k][2]
            flags = {f for x in recs for f in (x.get("extra") or {}).get("lifecycle") or []}
            out.present = out.original_recovered = True
            out.msg_key, out.versions = k, len(recs)
            out.record_utc = ts.isoformat()
            out.ts_error_s = _minute_error(ts, item.sent_utc)
            out.encrypted = sum(bool(x.get("encrypted")) for x in recs)
            out.decrypted = sum(bool(x.get("decrypted")) for x in recs)
            out.edit_evidenced = "edited" in flags
            bodies = {b for x in recs if (x.get("extra") or {}).get("msg_type") in wanted
                      for b in [_body_id(x)] if b}
            out.pre_edit_recovered = item.action == "edit" and len(bodies) >= 2
            out.deletion_evidenced = bool(flags & {"revoked", "removed", "deleted_for_me"})
        if item.action == "delete_everyone":
            markers = candidates(lambda t: "revoked" in t)
            if markers:
                used.add(markers[0])
                out.marker_found = out.deletion_evidenced = out.present = True
                if out.record_utc is None:
                    ts = info[markers[0]][2]
                    out.record_utc = ts.isoformat()
                    out.ts_error_s = _minute_error(ts, item.sent_utc)
        score.items.append(out)
    return score


def survival(baseline: RunScore, later: RunScore) -> dict[str, float | None]:
    """ESR of ``later`` relative to ``baseline``: overall, for deleted originals, for pre-edit bodies."""
    after = {i.item_id: i for i in later.items}

    def rate(attr: str, only_deleted: bool = False) -> float | None:
        base = [i.item_id for i in baseline.items if getattr(i, attr)
                and (not only_deleted or i.action in ("delete_everyone", "delete_me"))]
        if not base:
            return None
        return sum(bool(after.get(x) and getattr(after[x], attr)) for x in base) / len(base)

    return {"esr": rate("present"), "esr_deleted": rate("original_recovered", only_deleted=True),
            "esr_pre_edit": rate("pre_edit_recovered")}


def write_items_csv(scores: Sequence[RunScore], path: str | Path) -> None:
    cols = list(ItemOutcome.__dataclass_fields__)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["run", *cols])
        for s in scores:
            for i in s.items:
                w.writerow([s.label, *[getattr(i, c) for c in cols]])
