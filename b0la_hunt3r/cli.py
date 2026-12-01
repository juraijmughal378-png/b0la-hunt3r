"""B0LA-HUNT3R command-line entry point (skeleton)."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .scope import OutOfScopeError, Scope

BANNER = r"""
 ____   ___  _        _       _   _ _   _ _   _ _____ _____ ____
| __ ) / _ \| |      / \     | | | | | | | \ | |_   _|___ /|  _ \
|  _ \| | | | |     / _ \    | |_| | | | |  \| | | |   |_ \| |_) |
| |_) | |_| | |___ / ___ \   |  _  | |_| | |\  | | |  ___) |  _ <
|____/ \___/|_____/_/   \_\  |_| |_|\___/|_| \_| |_| |____/|_| \_\
        verification-first BOLA hunter — no finding without proof
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="b0la-hunt3r", description=__doc__)
    parser.add_argument("--version", action="version", version=f"B0LA-HUNT3R {__version__}")
    parser.add_argument("target", nargs="?", help="Target base URL (must be in scope)")
    args = parser.parse_args(argv)

    print(BANNER)
    if not args.target:
        print("Status: skeleton build. Identity engine lands in Week 2 (see DESIGN.md).")
        print("Usage: b0la-hunt3r <target-url>  (target must be on the scope allowlist)")
        return 0

    try:
        Scope().check(args.target)
    except OutOfScopeError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    print(f"Target in scope: {args.target}")
    print("Engine not wired yet — this is the Week 1 skeleton.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
