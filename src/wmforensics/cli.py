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
