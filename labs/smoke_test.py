#!/usr/bin/env python3
"""Smoke-test the B0LA-HUNT3R lab targets (OWASP crAPI + Juice Shop).

Checks that each lab service answers HTTP on its loopback port. This is
lab tooling, not part of the agent: it makes no authenticated requests and
touches no application data. Run after `docker compose up -d` in `labs/`:

    python3 labs/smoke_test.py

Exit code 0 means every service answered; 1 means at least one did not.
"""
from __future__ import annotations

import sys
import urllib.error
import urllib.request

SERVICES = [
    ("crAPI web", "http://127.0.0.1:8888/"),
    ("crAPI identity", "http://127.0.0.1:8080/identity/health_check"),
    ("crAPI community", "http://127.0.0.1:8087/community/home"),
    # No token: 401 "JWT Token required" still proves the service is up.
    ("crAPI workshop", "http://127.0.0.1:8000/workshop/api/shop/products"),
    ("crAPI mail (MailHog API)", "http://127.0.0.1:8025/api/v2/messages"),
    ("Juice Shop", "http://127.0.0.1:3000/"),
]


def check_service(name: str, url: str, timeout: float = 5.0) -> tuple[bool, str]:
    """GET one URL; return (ok, human-readable detail)."""
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return True, f"HTTP {response.status}"
    except urllib.error.HTTPError as exc:
        # Any HTTP response proves the service is up and listening.
        return True, f"HTTP {exc.code} (service up, unexpected status)"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, f"unreachable: {exc}"


def main() -> int:
    print("B0LA-HUNT3R lab smoke test")
    all_ok = True
    for name, url in SERVICES:
        ok, detail = check_service(name, url)
        all_ok = all_ok and ok
        print(f"  [{'OK ' if ok else 'FAIL'}] {name:<28} {url} — {detail}")
    print("All lab services up." if all_ok else "Some lab services are DOWN — see labs/README.md.")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
