"""Module entry point: ``python -m b0la_hunt3r``.

Parity with the console script declared in pyproject.toml
(``b0la-hunt3r = b0la_hunt3r.cli:main``) and with the Go
binary's bare invocation, so the Python reference can be
run from a bare clone without installing it first
(wave3 lane D, 2026-12-31).
"""
from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
