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
