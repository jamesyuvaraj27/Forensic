"""One-command analysis of a lab collection: verify -> working copy -> parse -> timeline -> score -> report.

Integrity rules (PRECAUTIONS.md section 3):
* the collection is re-hashed against its manifest first; a mismatch stops the analysis;
* nothing is parsed in the collection itself: the needed files are copied to ``<out>/work``, that copy is
  hashed, parsed read-only, and re-hashed at the end (the report states the result);
* the output folder may not lie inside the collection.

Outputs in ``<out>``: ``records/*.jsonl`` (Unified Evidence Records), ``timeline.csv``,
``correlation.csv``, ``scores.csv`` / ``score_items.csv`` (with ground truth), ``summary.json`` and
``report.html``. No message content is exported (WhatsApp bodies are encrypted at rest anyway) and
WebCrypto key material is never exported (only the presence of the key database is reported).
"""
from __future__ import annotations

import collections
import csv
import html
import json
import shutil
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from wmforensics import __version__
from wmforensics.acquire.ingest import METADATA_FILES, _load_collection_meta
from wmforensics.core.errors import IntegrityError
from wmforensics.core.hashing import Manifest, hash_tree, sha256_file, verify_manifest
from wmforensics.discover import discover_profiles
from wmforensics.parsers.base import ParseContext, SourceHasher

WHATSAPP_IDB = {"chromium": "IndexedDB/https_web.whatsapp.com_0.indexeddb.leveldb",
                "webview2": "IndexedDB/https_web.whatsapp.com_0.indexeddb.leveldb",
                "gecko": "storage/default/https+++web.whatsapp.com"}
HISTORY_FILES = {"chromium": ("History", "History-journal", "History-wal"),
                 "webview2": ("History", "History-journal", "History-wal"),
                 "gecko": ("places.sqlite", "places.sqlite-wal")}
OS_DIRS = ("os/prefetch", "os/evtx")
TIMELINE_ROWS_IN_HTML = 400


@dataclass
class ClientSummary:
    browser: str
    profile: str
    databases: list[dict[str, Any]] = field(default_factory=list)
    message_keys: int = 0
    message_versions: int = 0
    encrypted: int = 0
    lifecycle: dict[str, int] = field(default_factory=dict)
    first_message_utc: str | None = None
    last_message_utc: str | None = None
    history_visits: int = 0
    whatsapp_visits: int = 0
    damage: list[str] = field(default_factory=list)


@dataclass
class AnalysisResult:
    collection_id: str
    out_dir: Path
    manifest_sha256: str
    files_verified: int
    work_copy_unchanged: bool
    clients: list[ClientSummary]
    record_files: dict[str, str]
    timeline_events: int
    correlation: dict[str, dict[str, Any]]
    scores: list[dict[str, Any]]
    notes: list[str]
    report_path: Path


# --- step 1: verify + working copy ------------------------------------------------------
def verify_collection(folder: Path) -> tuple[dict[str, Any], str, int]:
    meta = _load_collection_meta(folder)
    manifest_path = folder / "manifest.json"
    manifest = Manifest.load(manifest_path)
    result = verify_manifest(manifest, folder)
    result.added = [p for p in result.added if p not in METADATA_FILES]
    if not result.ok:
        raise IntegrityError(f"collection does not match its manifest ({result.summary()})")
    return meta, sha256_file(manifest_path), manifest.file_count


def _copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(src, dst, copy_function=shutil.copy2)
    else:
        shutil.copy2(src, dst)


def make_working_copy(folder: Path, work: Path) -> list[tuple[Any, Path | None, Path | None]]:
    """Copy WhatsApp stores, history files and OS artifacts; return ``(profile, idb, history)`` in work."""
    if work.exists():
        raise FileExistsError(f"{work} already exists: use a new output folder")
    work.mkdir(parents=True)
    plan = []
    for prof in discover_profiles(folder):
        rel = prof.path.relative_to(folder)
        idb = hist = None
        sub = WHATSAPP_IDB.get(prof.engine)
        if sub and (prof.path / sub).is_dir():
            _copy(prof.path / sub, work / rel / sub)
            idb = work / rel / sub
        for name in HISTORY_FILES.get(prof.engine, ()):
            if (prof.path / name).is_file():
                _copy(prof.path / name, work / rel / name)
                if hist is None:
                    hist = work / rel / name
        if idb or hist:
            plan.append((prof, idb, hist))
    for d in OS_DIRS:
        if (folder / d).is_dir():
            _copy(folder / d, work / d)
    return plan


# --- step 2: parse ----------------------------------------------------------------------
def _scan_idb(path: Path):
    if (path / "idb").is_dir() or any(path.glob("*.sqlite")):
        from wmforensics.parsers.firefox_idb import scan_firefox_idb
        return scan_firefox_idb(path)
    from wmforensics.parsers.indexeddb import scan_indexeddb
    return scan_indexeddb(path)


def _write_jsonl(records: Iterable[Any], path: Path) -> list[dict[str, Any]]:
    out = []
    with open(path, "w", encoding="utf-8") as fh:
        for r in records:
            d = r.to_dict()
            out.append(d)
            fh.write(json.dumps(d, ensure_ascii=False) + "\n")
    return out


def _summarise_client(cs: ClientSummary, msgs: list[dict[str, Any]], scan: Any) -> None:
    for st in getattr(scan, "stores", []) or []:
        if st.get("database") in ("model-storage", "wawc_db_enc"):
            cs.databases.append({"database": st["database"], "object_store": st.get("object_store"),
                                 "versions": st.get("versions"), "live": st.get("database_live")})
    cs.damage.extend(getattr(scan, "damage", []) or [])
    keys: dict[str, set[str]] = collections.defaultdict(set)
    times = []
    for m in msgs:
        if m.get("artifact_type") != "message":
            continue
        e = m.get("extra") or {}
        keys[str(e.get("msg_key"))].update(e.get("lifecycle") or [])
        cs.message_versions += 1
        cs.encrypted += bool(m.get("encrypted"))
        if m.get("timestamp_utc"):
            times.append(m["timestamp_utc"])
    cs.message_keys = len(keys)
    cs.lifecycle = dict(sorted(collections.Counter(f for fl in keys.values() for f in fl).items()))
    if times:
        cs.first_message_utc, cs.last_message_utc = min(times), max(times)


# --- step 3: report ---------------------------------------------------------------------
def _e(x: Any) -> str:
    return html.escape("" if x is None else str(x))


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{_e(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _pct(v: Any) -> str:
    return "n/a" if v is None else f"{v * 100:.0f}%"


CSS = """body{font:14px/1.45 system-ui,Segoe UI,sans-serif;margin:2em auto;max-width:1100px;color:#1d2433}
h1{font-size:1.5em}h2{font-size:1.15em;margin-top:1.8em;border-bottom:1px solid #d6dae2;padding-bottom:.2em}
table{border-collapse:collapse;margin:.6em 0;font-size:13px}td,th{border:1px solid #d6dae2;padding:3px 8px;
text-align:left;vertical-align:top}th{background:#f2f4f8}.ok{color:#18794e;font-weight:600}
.bad{color:#b42318;font-weight:600}.muted{color:#5b6475}code{font-size:12px}"""


def render_html(res: AnalysisResult, meta: dict[str, Any], tz_label: str,
                timeline_rows: list[Any]) -> str:
    ok = '<span class="ok">verified</span>'
    bad = '<span class="bad">FAILED</span>'
    parts = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>wmforensics report "
             f"{_e(res.collection_id)}</title><style>{CSS}</style></head><body>",
             f"<h1>Forensic analysis report: {_e(res.collection_id)}</h1>",
             f"<p class='muted'>wmforensics {_e(__version__)} &middot; generated "
             f"{_e(datetime.now(timezone.utc).isoformat(timespec='seconds'))} &middot; offline analysis; this "
             f"tool never contacts messaging servers. Message bodies are encrypted at rest and are not "
             f"exported; key material is never exported.</p>",
             "<h2>1. Integrity</h2>",
             _table(["Check", "Result"], [
                 ["Collection re-hashed against manifest", f"{res.files_verified} files verified"],
                 ["Manifest SHA-256", res.manifest_sha256],
                 ["Working copy unchanged after parsing", "yes" if res.work_copy_unchanged else "NO"],
             ]).replace(">yes<", f">{ok}<").replace(">NO<", f">{bad}<"),
             "<h2>2. Collection</h2>",
             _table(["Field", "Value"], [
                 ["Run / phase", f"{meta.get('run_id')} / {meta.get('phase')}"],
                 ["Collected (UTC)", meta.get("collected_at_utc")],
                 ["Mode / countermeasure", f"{meta.get('mode')} / {meta.get('countermeasure')}"],
                 ["OS", f"{meta.get('os')} build {meta.get('os_build')}"],
                 ["Time zone", meta.get("time_zone")],
                 ["Client versions", ", ".join(f"{k} {v}" for k, v in (meta.get("browser_versions") or {}).items())],
             ]),
             "<h2>3. WhatsApp evidence per client</h2>",
             _table(["Client", "Profile", "Message keys", "Versions", "Encrypted", "Lifecycle (keys)",
                     "First / last message (UTC)", "Key DB present", "History visits (WhatsApp)"],
                    [[c.browser, c.profile, c.message_keys, c.message_versions, c.encrypted,
                      ", ".join(f"{k}={v}" for k, v in c.lifecycle.items()) or "-",
                      f"{c.first_message_utc or '-'} / {c.last_message_utc or '-'}",
                      "yes" if any(d["database"] == "wawc_db_enc" for d in c.databases) else "no",
                      f"{c.history_visits} ({c.whatsapp_visits})"] for c in res.clients]),
             "<p class='muted'>Lifecycle: <i>edited</i> = edit record and earlier versions; <i>revoked</i> = "
             "original of a delete-for-everyone recovered; <i>revoke_marker</i> = the marker itself; "
             "<i>removed</i> = deleted key (e.g. delete-for-me) whose versions were recovered. A key database "
             "(wawc_db_enc) is present, but the remaining key-derivation value is held by the server, so "
             "offline decryption is not possible.</p>"]
    if res.scores:
        parts += ["<h2>4. Scores against ground truth</h2>",
                  _table(["Client", "Items", "ARR", "Deleted recovery", "Pre-edit recovery", "DSR",
                          "Timeline MAE (s)"],
                         [[s["run"], s["items"], _pct(s["arr"]), _pct(s["deleted_recovery"]),
                           _pct(s["pre_edit_recovery"]), _pct(s["dsr"]),
                           "n/a" if s["mae_s"] is None else f"{s['mae_s']:.1f}"] for s in res.scores])]
    if res.correlation:
        parts += ["<h2>5. Corroboration by Windows activity</h2>",
                  _table(["Client", "Message keys", "Inside an activity span", "Median gap to a process start (s)",
                          "Clock-change flags"],
                         [[a, s["messages"], f"{s['corroborated']} ({_pct(s['rate'])})",
                           "n/a" if s["median_gap_s"] is None else f"{s['median_gap_s']:.0f}", s["clock_flags"]]
                          for a, s in sorted(res.correlation.items())]),
                  "<p class='muted'>Messages synced from the phone's older history fall outside the activity "
                  "spans by design; low values for Firefox/Brave reflect that they start few processes once "
                  "running.</p>"]
    parts += [f"<h2>6. Timeline (last {len(timeline_rows)} events; full list in timeline.csv)</h2>",
              _table(["UTC", tz_label, "Source", "Client", "Event", "Detail", "State"],
                     [[t.time_utc, t.time_local, t.source, t.app, t.event, t.detail, t.record_state]
                      for t in timeline_rows])]
    if res.notes:
        parts += ["<h2>7. Notes and limitations</h2><ul>"
                  + "".join(f"<li>{_e(n)}</li>" for n in res.notes) + "</ul>"]
    parts.append("</body></html>")
    return "\n".join(parts)


# --- main entry -------------------------------------------------------------------------
def analyze_collection(collection: str | Path, out_dir: str | Path, *, case_id: str = "WMF-2026",
                       ground_truth: str | Path | None = None, tz: str = "+05:30", account: str = "A",
                       custody: Any = None, actor: str | None = None) -> AnalysisResult:
    from wmforensics.apps.whatsapp_web import whatsapp_records
    from wmforensics.eval.score import load_ground_truth, parse_tz, score_run, write_items_csv
    from wmforensics.os_artifacts.evtx import evtx_records
    from wmforensics.os_artifacts.prefetch import prefetch_records
    from wmforensics.parsers.history import history_records, scan_history
    from wmforensics.timeline.build import build_timeline, correlate, correlation_summary, write_timeline_csv

    folder = Path(collection).resolve()
    out = Path(out_dir).resolve()
    if out == folder or folder in out.parents:
        raise ValueError("the output folder must not be inside the collection")
    tzinfo = parse_tz(tz)
    meta, manifest_sha, n_files = verify_collection(folder)
    collection_id = f"{meta['run_id']}:{meta['phase']}"
    work = out / "work"
    plan = make_working_copy(folder, work)
    before = hash_tree(work)
    rec_dir = out / "records"
    rec_dir.mkdir(parents=True, exist_ok=True)
    hasher = SourceHasher(work)
    all_records: list[dict[str, Any]] = []
    record_files: dict[str, str] = {}
    clients: list[ClientSummary] = []
    notes: list[str] = []
    wa_files: dict[str, list[dict[str, Any]]] = {}

    for prof, idb, hist in plan:
        ctx = ParseContext(case_id=case_id, run_id=collection_id, evidence_root=work, browser=prof.browser,
                           browser_version=(meta.get("browser_versions") or {}).get(prof.browser),
                           profile=prof.profile, private_mode=meta.get("mode") == "private" or None)
        cs = ClientSummary(prof.browser, prof.profile)
        tag = f"{prof.browser}-{prof.profile}".replace(" ", "_").replace("/", "_")
        if idb is not None:
            scan = _scan_idb(idb)
            path = rec_dir / f"{tag}_whatsapp.jsonl"
            msgs = _write_jsonl(whatsapp_records(scan, ctx, hasher), path)
            record_files[f"{tag} whatsapp"] = str(path)
            wa_files[prof.browser] = msgs
            all_records += msgs
            _summarise_client(cs, msgs, scan)
        if hist is not None:
            path = rec_dir / f"{tag}_history.jsonl"
            try:
                visits = _write_jsonl(history_records(scan_history(hist), ctx, hasher), path)
            except Exception as exc:          # noqa: BLE001 (a damaged history file must not stop the case)
                notes.append(f"{tag}: history not parsed ({type(exc).__name__}: {exc})")
                visits = []
            record_files[f"{tag} history"] = str(path)
            all_records += visits
            cs.history_visits = len(visits)
            cs.whatsapp_visits = sum("whatsapp" in json.dumps(v.get("extra", {})) + str(v.get("content_preview"))
                                     for v in visits)
        if cs.message_keys or cs.history_visits:
            clients.append(cs)

    os_ctx = ParseContext(case_id=case_id, run_id=collection_id, evidence_root=work)
    if (work / "os/prefetch").is_dir():
        damage: list[str] = []
        path = rec_dir / "os_prefetch.jsonl"
        all_records += _write_jsonl(prefetch_records(work / "os/prefetch", os_ctx, hasher, damage=damage), path)
        record_files["prefetch"] = str(path)
        notes += [f"prefetch: {d}" for d in damage]
    else:
        notes.append("no Prefetch folder in the collection")
    if (work / "os/evtx").is_dir():
        damage = []
        path = rec_dir / "os_evtx.jsonl"
        all_records += _write_jsonl(evtx_records(work / "os/evtx", os_ctx, hasher, damage=damage), path)
        record_files["evtx"] = str(path)
        notes += [f"evtx: {d}" for d in damage]
    else:
        notes.append("no event logs in the collection")

    events = build_timeline(all_records, tzinfo)
    write_timeline_csv(events, out / "timeline.csv")
    corr = correlate(all_records)
    if corr:
        with open(out / "correlation.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(asdict(corr[0])))
            w.writeheader()
            w.writerows(asdict(c) for c in corr)
    corr_summary = correlation_summary(corr)

    scores: list[dict[str, Any]] = []
    if ground_truth:
        items = load_ground_truth(ground_truth, tz, account)
        runs = [score_run(f"{b}@{meta['phase']}", items, msgs) for b, msgs in sorted(wa_files.items())]
        scores = [r.summary() for r in runs]
        if scores:
            with open(out / "scores.csv", "w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=list(scores[0]))
                w.writeheader()
                w.writerows(scores)
            write_items_csv(runs, out / "score_items.csv")

    unchanged = verify_manifest(before, work).ok
    for c in clients:
        notes += [f"{c.browser}: {d}" for d in c.damage]
    if any(c.browser == "firefox" and c.message_keys for c in clients):
        notes.append("Firefox: live records only (deleted SQLite pages / WAL frames are not yet recovered).")
    notes.append("Process-end events are usually not audited; corroboration uses process starts (activity spans).")

    res = AnalysisResult(collection_id, out, manifest_sha, n_files, unchanged, clients, record_files,
                         len(events), corr_summary, scores, notes, out / "report.html")
    tz_label = f"Local ({tz})"
    res.report_path.write_text(render_html(res, meta, tz_label, events[-TIMELINE_ROWS_IN_HTML:]), encoding="utf-8")
    summary = {**asdict(res), "out_dir": str(out), "report_path": str(res.report_path),
               "clients": [asdict(c) for c in clients]}
    (out / "summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    if custody is not None and actor:
        custody.append(actor, "analysis_completed", str(folder), manifest_sha,
                       {"collection_id": collection_id, "out_dir": str(out), "work_copy_unchanged": unchanged,
                        "report_sha256": sha256_file(res.report_path)})
    if not unchanged:
        raise IntegrityError("working copy changed during parsing (see report)")
    return res
