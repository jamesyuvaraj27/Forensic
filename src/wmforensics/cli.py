"""Command-line entry point for wmforensics."""

from __future__ import annotations

import argparse
import importlib
import sys
from typing import Sequence

from wmforensics import MODULES, __version__

SCOPE_NOTICE = (
    "Research use only. Offline analysis of artifacts from systems you are "
    "authorised to examine. This tool never contacts messaging-platform servers."
)


def _cmd_info(_: argparse.Namespace) -> int:
    print(f"wmforensics {__version__}")
    print(SCOPE_NOTICE)
    print("\nModules:")
    for name in MODULES:
        mod = importlib.import_module(f"wmforensics.{name}")
        summary = (mod.__doc__ or "").strip().splitlines()[0] if mod.__doc__ else ""
        print(f"  {name:<13} {summary}")
    return 0


def _cmd_hash(args: argparse.Namespace) -> int:
    from pathlib import Path

    from wmforensics.core.hashing import hash_tree, sha256_file

    target = Path(args.path)
    if target.is_file():
        print(f"{sha256_file(target)}  {target}")
        return 0
    if not target.is_dir():
        print(f"error: not found: {target}", file=sys.stderr)
        return 2
    manifest = hash_tree(target)
    print(f"hashed {manifest.file_count} files ({manifest.total_bytes} bytes) under {manifest.root}")
    if manifest.skipped:
        print(f"skipped {len(manifest.skipped)} entries (symlinks/unreadable)")
    if args.output:
        manifest.save(args.output)
        print(f"manifest written: {args.output}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    from wmforensics.core.hashing import Manifest, verify_manifest

    manifest = Manifest.load(args.manifest)
    result = verify_manifest(manifest, args.root)
    print(result.summary())
    for label, items in (("MODIFIED", result.modified), ("MISSING", result.missing), ("ADDED", result.added)):
        for item in items:
            print(f"  {label}: {item}")
    print("OK: integrity verified" if result.ok else "FAIL: integrity check failed")
    return 0 if result.ok else 1


def _cmd_discover(args: argparse.Namespace) -> int:
    import json

    from wmforensics.discover import discover_profiles

    try:
        profiles = discover_profiles(args.root)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([p.to_dict() for p in profiles], indent=2))
        return 0
    print(f"{len(profiles)} profile(s) found")
    for p in profiles:
        flags = [n for n, v in (("IDB", p.has_indexeddb), ("LS", p.has_local_storage),
                                ("HIST", p.has_history), ("CACHE", p.has_cache)) if v]
        apps = ",".join(p.origins) or "-"
        user = f"{p.user}/" if p.user else ""
        print(f"  {user}{p.browser:<17} {p.profile:<24} apps={apps:<26} [{' '.join(flags)}]")
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    from wmforensics.acquire import ingest_collection
    from wmforensics.core import CaseDB, CustodyLog, IntegrityError

    custody = CustodyLog(args.custody)
    try:
        with CaseDB(args.case_db, args.case_id) as db:
            res = ingest_collection(args.folder, db, custody, args.actor)
    except IntegrityError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"OK: {res.collection_id} verified ({res.file_count} files, {res.total_bytes} bytes)")
    print(f"manifest sha256: {res.manifest_sha256}")
    print(f"custody head:    {res.custody_head}")
    return 0


def _cmd_parse(args: argparse.Namespace) -> int:
    """Run one parser on a working copy and write evidence records as JSONL."""
    import collections
    import json
    from pathlib import Path

    from wmforensics.parsers.base import ParseContext, SourceHasher

    src = Path(args.path)
    if not src.exists():
        print(f"error: not found: {src}", file=sys.stderr)
        return 2
    ctx = ParseContext(case_id=args.case_id, run_id=args.run_id,
                       evidence_root=Path(args.evidence_root) if args.evidence_root else None,
                       browser=args.browser, profile=args.profile)
    hasher = SourceHasher(ctx.evidence_root)
    notes: list[str] = []
    if args.kind == "localstorage":
        from wmforensics.parsers.localstorage import local_storage_records, scan_local_storage
        scan = scan_local_storage(src)
        records = local_storage_records(scan, ctx, hasher)
        notes += scan.damage
    elif args.kind == "indexeddb":
        from wmforensics.parsers.indexeddb import indexeddb_records
        scan = _scan_idb(src)
        records = indexeddb_records(scan, ctx, hasher)
        notes += scan.damage
        for st in scan.stores:
            live = "live" if st["database_live"] else "DELETED db"
            print(f"  db {st['db_id']:>3} {st['database'] or '?':<22} {live:<10} "
                  f"store {st['object_store'] or '?':<28} versions={st['versions']} undecoded={st['undecoded']}")
    elif args.kind == "whatsapp":
        from wmforensics.apps.whatsapp_web import whatsapp_records
        scan = _scan_idb(src)
        records = _whatsapp_summary(whatsapp_records(scan, ctx, hasher))
        notes += scan.damage
    else:
        from wmforensics.parsers.history import history_records, scan_history
        records = history_records(scan_history(src), ctx, hasher)

    states: collections.Counter = collections.Counter()
    n = 0
    out = open(args.out, "w", encoding="utf-8") if args.out else None
    try:
        for r in records:
            n += 1
            states[r.extra.get("leveldb_state") or r.record_state.value] += 1
            if out:
                out.write(json.dumps(r.to_dict(), ensure_ascii=False) + "\n")
    finally:
        if out:
            out.close()
    print(f"{n} record(s): " + ", ".join(f"{k}={v}" for k, v in sorted(states.items())))
    for note in notes:
        print(f"  DAMAGE: {note}")
    if args.out:
        print(f"written: {args.out}")
    return 0


def _fmt(v, pct=True):
    if v is None:
        return "n/a"
    return f"{v * 100:.0f}%" if pct else f"{v:.1f}"


def _cmd_score(args: argparse.Namespace) -> int:
    """Score parsed WhatsApp JSONL files against a ground-truth seed CSV (no content printed)."""
    import csv
    from pathlib import Path

    from wmforensics.eval.score import load_ground_truth, load_records, score_run, survival, write_items_csv

    items = load_ground_truth(args.ground_truth, args.tz, args.account)
    runs = []
    for spec in args.runs:
        label, sep, path = spec.partition("=")
        if not sep:
            label, path = Path(spec).stem, spec
        if not Path(path).is_file():
            print(f"error: not found: {path}", file=sys.stderr)
            return 2
        runs.append(score_run(label, items, load_records(path), tolerance_s=args.tolerance))
    by_label = {r.label: r for r in runs}

    def baseline_for(label: str):
        """``--baseline LABEL`` = one run for all; ``--baseline PHASE`` with labels GROUP@PHASE = same group."""
        if not args.baseline:
            return None
        if args.baseline in by_label:
            return by_label[args.baseline]
        group = label.rsplit("@", 1)[0]
        return by_label.get(f"{group}@{args.baseline}")

    if args.baseline and not any(baseline_for(r.label) for r in runs):
        print(f"error: baseline {args.baseline!r} matches no run (use a label, or a phase with GROUP@PHASE labels)",
              file=sys.stderr)
        return 2
    rows = []
    for r in runs:
        row = r.summary()
        b = baseline_for(r.label)
        row.update(survival(b, r) if b else {"esr": None, "esr_deleted": None, "esr_pre_edit": None})
        rows.append(row)
    base = bool(args.baseline)
    print(f"ground truth: {len(items)} item(s) from {args.ground_truth}")
    head = f"{'run':<28}{'ARR':>6}{'Deleted':>9}{'PreEdit':>9}{'DSR':>6}{'MAE s':>7}{'max s':>7}"
    if base:
        head += f"{'ESR':>6}{'ESR-del':>9}"
    print(head)
    for row in rows:
        line = (f"{row['run']:<28}{_fmt(row['arr']):>6}{_fmt(row['deleted_recovery']):>9}"
                f"{_fmt(row['pre_edit_recovery']):>9}{_fmt(row['dsr']):>6}"
                f"{_fmt(row['mae_s'], False):>7}{_fmt(row['max_err_s'], False):>7}")
        if base:
            line += f"{_fmt(row['esr']):>6}{_fmt(row['esr_deleted']):>9}"
        print(line)
    for r in runs:
        missing = [i.item_id for i in r.items if not i.present]
        if missing:
            print(f"  {r.label}: not found: {', '.join(missing)}")
    if args.out:
        with open(args.out, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        print(f"written: {args.out}")
    if args.items_out:
        write_items_csv(runs, args.items_out)
        print(f"written: {args.items_out}")
    return 0


def _is_firefox_idb(path) -> bool:
    """Firefox origin folder / idb folder / .sqlite file (Chromium IndexedDB is a *.leveldb folder)."""
    if path.is_file():
        return path.suffix == ".sqlite"
    return (path / "idb").is_dir() or any(path.glob("*.sqlite"))


def _scan_idb(path):
    if _is_firefox_idb(path):
        from wmforensics.parsers.firefox_idb import scan_firefox_idb
        return scan_firefox_idb(path)
    from wmforensics.parsers.indexeddb import scan_indexeddb
    return scan_indexeddb(path)


def _whatsapp_summary(records):
    """Pass records through and print WhatsApp counts (no content) when exhausted."""
    import collections

    types: collections.Counter = collections.Counter()
    key_flags: dict[str, set] = collections.defaultdict(set)      # lifecycle counted once per message key
    encrypted = 0
    for r in records:
        if r.artifact_type.value == "message":
            types[r.extra.get("msg_type") or "?"] += 1
            key_flags[str(r.extra.get("msg_key"))].update(r.extra.get("lifecycle") or [])
            encrypted += r.encrypted
        yield r
    flags = collections.Counter(f for fs in key_flags.values() for f in fs)
    print(f"  WhatsApp messages: {len(key_flags)} keys, {sum(types.values())} versions, {encrypted} encrypted (metadata only)")
    print("  types:     " + ", ".join(f"{k}={v}" for k, v in sorted(types.items())))
    print("  lifecycle: " + (", ".join(f"{k}={v}" for k, v in sorted(flags.items())) or "-"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wmforensics",
        description="Offline forensic framework for web-based messaging applications.",
        epilog=SCOPE_NOTICE,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p_info = sub.add_parser("info", help="show version, scope and available modules")
    p_info.set_defaults(func=_cmd_info)

    p_hash = sub.add_parser("hash", help="SHA-256 a file, or build a manifest for a directory")
    p_hash.add_argument("path", help="file or directory (opened read-only)")
    p_hash.add_argument("-o", "--output", help="write directory manifest JSON here")
    p_hash.set_defaults(func=_cmd_hash)

    p_verify = sub.add_parser("verify", help="re-hash a directory and compare it with a manifest")
    p_verify.add_argument("manifest", help="manifest JSON produced by 'hash -o'")
    p_verify.add_argument("--root", help="directory to verify (default: root stored in manifest)")
    p_verify.set_defaults(func=_cmd_verify)

    p_disc = sub.add_parser("discover", help="list browser profiles in a collection or image folder")
    p_disc.add_argument("root", help="collection folder (has browsers/) or image root (has Users/)")
    p_disc.add_argument("--json", action="store_true", help="machine-readable output")
    p_disc.set_defaults(func=_cmd_discover)

    p_ing = sub.add_parser("ingest", help="verify a lab collection and register it in a case")
    p_ing.add_argument("folder", help="collection folder pulled from the lab VM")
    p_ing.add_argument("--case-db", required=True, help="case SQLite file (created if missing)")
    p_ing.add_argument("--case-id", required=True, help="case identifier, e.g. WMF-2026")
    p_ing.add_argument("--custody", required=True, help="chain-of-custody JSONL log")
    p_ing.add_argument("--actor", required=True, help="examiner name for the custody log")
    p_ing.set_defaults(func=_cmd_ingest)

    p_parse = sub.add_parser("parse", help="run one parser on a WORKING COPY and export records as JSONL")
    p_parse.add_argument("kind", choices=["localstorage", "indexeddb", "history", "whatsapp"],
                         help="whatsapp = WhatsApp Web messages/chats from the web.whatsapp.com IndexedDB")
    p_parse.add_argument("path", help="LevelDB folder (Local Storage/leveldb, *.indexeddb.leveldb), Firefox origin/idb folder, "
                         "or History/places.sqlite")
    p_parse.add_argument("--run-id", required=True)
    p_parse.add_argument("--case-id", default="WMF-2026")
    p_parse.add_argument("--browser")
    p_parse.add_argument("--profile")
    p_parse.add_argument("--evidence-root", help="store source paths relative to this folder")
    p_parse.add_argument("-o", "--out", help="JSONL output file (keep it outside the repository)")
    p_parse.set_defaults(func=_cmd_parse)

    p_score = sub.add_parser("score", help="score parsed WhatsApp JSONL runs against a ground-truth seed CSV")
    p_score.add_argument("runs", nargs="+", help="LABEL=records.jsonl (or just the path; label = file stem), e.g. chrome@T0=...")
    p_score.add_argument("--ground-truth", required=True, help="seed CSV (kept outside the repository)")
    p_score.add_argument("--tz", default="+05:30", help="UTC offset of the ground-truth times (default +05:30)")
    p_score.add_argument("--account", default="A", help="ground-truth sender id of the lab account (default A)")
    p_score.add_argument("--tolerance", type=float, default=60.0, help="clock-skew tolerance in seconds")
    p_score.add_argument("--baseline", help="run label that ESR is measured against, or a phase when labels are GROUP@PHASE "
                         "(each run is compared with the same group at that phase)")
    p_score.add_argument("-o", "--out", help="per-run summary CSV")
    p_score.add_argument("--items-out", help="per-item CSV (ids, states, times; no content)")
    p_score.set_defaults(func=_cmd_score)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
