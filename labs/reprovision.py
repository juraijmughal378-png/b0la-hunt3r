#!/usr/bin/env python3
"""Re-provision the lab accounts after a lab reset.

A VM restart wipes both lab databases: the Postgres cluster comes
back without the `crapi` database (the crAPI accounts vanish), and
Juice Shop reseeds a fresh SQLite database (the stored JWTs point
at user rows that no longer exist). This script restores the two
provisioned identities on each target:

- crAPI: try login with the password kept in the gitignored
  ``labs/.seed-state.json``; if the account is missing (401 /
  "Given Email is not registered!"), re-register it via
  ``POST /identity/api/auth/signup`` with the same password, then
  log in and write fresh JWTs to the gitignored
  ``labs/identities.lab.yaml``.
- Juice Shop: the same, via ``POST /api/Users`` + ``POST
  /rest/user/login``, writing ``labs/identities.juice.lab.yaml``.
  Juice passwords are stored in the seed state too (added on
  first run when absent).

Nothing here is recorded by the Recorder and no credential is ever
printed: only HTTP status codes are shown.

Usage:  .venv/bin/python labs/reprovision.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
STATE_PATH = ROOT / "labs" / ".seed-state.json"
IDENTITIES_PATH = ROOT / "labs" / "identities.lab.yaml"
CRAPI_BASE = "http://127.0.0.1:8888"
IDENTITY_BASE = "http://127.0.0.1:8080"

EMAILS = {"alice": "alice@lab.local", "bob": "bob@lab.local"}


def login(email: str, password: str) -> str | None:
    """Return a fresh JWT, or None when login fails."""
    with httpx.Client(trust_env=False, timeout=15) as client:
        resp = client.post(
            f"{IDENTITY_BASE}/identity/api/auth/login",
            json={"email": email, "password": password},
        )
        print(f"  login {email} -> {resp.status_code}")
        if resp.status_code != 200:
            return None
        token = resp.json().get("token")
        return token or None


def signup(email: str, password: str, number: str) -> bool:
    with httpx.Client(trust_env=False, timeout=15) as client:
        resp = client.post(
            f"{IDENTITY_BASE}/identity/api/auth/signup",
            json={"email": email, "password": password,
                  "name": email.split("@")[0],
                  # crAPI's SignUpForm requires a phone number, unique per
                  # account; a dummy lab value — never used by the lab.
                  "number": number},
        )
        print(f"  signup {email} -> {resp.status_code}")
        return resp.status_code in (200, 201)


JUICE_BASE = "http://127.0.0.1:3000"
JUICE_IDENTITIES_PATH = ROOT / "labs" / "identities.juice.lab.yaml"


def juice_login(email: str, password: str) -> str | None:
    with httpx.Client(trust_env=False, timeout=15) as client:
        resp = client.post(
            f"{JUICE_BASE}/rest/user/login",
            json={"email": email, "password": password},
        )
        print(f"  juice login {email} -> {resp.status_code}")
        if resp.status_code != 200:
            return None
        return resp.json().get("authentication", {}).get("token")


def juice_register(email: str, password: str) -> bool:
    with httpx.Client(trust_env=False, timeout=15) as client:
        resp = client.post(
            f"{JUICE_BASE}/api/Users",
            json={"email": email, "password": password,
                  "passwordRepeat": password},
        )
        print(f"  juice register {email} -> {resp.status_code}")
        return resp.status_code == 201


def provision_juice(state: dict) -> int:
    """Re-register the Juice Shop accounts when the lab DB was reset.

    Juice Shop reseeds a fresh SQLite DB when its data file is lost, so
    the stored JWTs point at user rows that no longer exist (address
    creation then fails with a foreign-key error). Passwords live only
    in the gitignored seed state.
    """
    juice_tokens: dict[str, str] = {}
    changed = False
    for label, email in EMAILS.items():
        entry = state.setdefault("juice", {}).setdefault(label, {})
        password = entry.get("password")
        if not password:
            password = f"B0la!Juice#26-{label}"
            entry["password"] = password
            changed = True
        token = juice_login(email, password)
        if token is None:
            print(f"  juice {label}: account missing — re-registering")
            if not juice_register(email, password):
                print(f"  juice {label}: registration failed")
                return 1
            token = juice_login(email, password)
        if token is None:
            print(f"  juice {label}: login still failing after registration")
            return 1
        juice_tokens[label] = token
        print(f"  juice {label}: token refreshed")
    if changed:
        save_state(state)
    lines = ["# Juice Shop lab identities — LOCAL ONLY, gitignored. "
             "Re-login when JWTs expire."]
    lines.append("identities:")
    for label in ("alice", "bob"):
        lines.append(f"- label: {label}")
        lines.append("  auth_headers:")
        lines.append(f"    Authorization: Bearer {juice_tokens[label]}")
    # Preserve extra identity blocks already in the file
    # (e.g. the seeded admin added 2026-12-17 for BFLA
    # proof): refreshing alice/bob must not silently
    # drop them. Blocks are copied verbatim, never printed.
    if JUICE_IDENTITIES_PATH.exists():
        block = []
        keep = False
        for line in JUICE_IDENTITIES_PATH.read_text(encoding="utf-8").splitlines():
            if line.startswith("- label:"):
                if keep and block:
                    lines.extend(block)
                label = line.split(":", 1)[1].strip()
                keep = label not in ("alice", "bob")
                block = [line] if keep else []
            elif keep:
                block.append(line)
        if keep and block:
            lines.extend(block)
    JUICE_IDENTITIES_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {JUICE_IDENTITIES_PATH}")
    return 0


def save_state(state: dict) -> None:
    STATE_PATH.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    if "--juice-only" in sys.argv[1:]:
        return provision_juice(state)
    tokens: dict[str, str] = {}
    numbers = {"alice": "03001234567", "bob": "03001234568"}
    for label, email in EMAILS.items():
        password = state["crapi"][label]["password"]
        token = login(email, password)
        if token is None:
            print(f"  {label}: account missing or password stale — re-registering")
            if not signup(email, password, numbers[label]):
                print(f"  {label}: signup failed; cannot provision")
                return 1
            token = login(email, password)
        if token is None:
            print(f"  {label}: login still failing after signup")
            return 1
        tokens[label] = token
        print(f"  {label}: token refreshed")

    lines = ["# crAPI lab identities — LOCAL ONLY, gitignored. "
             "Re-login when JWTs expire."]
    lines.append("identities:")
    for label in ("alice", "bob"):
        lines.append(f"- label: {label}")
        lines.append("  auth_headers:")
        lines.append(f"    Authorization: Bearer {tokens[label]}")
    IDENTITIES_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {IDENTITIES_PATH}")
    return provision_juice(state)


if __name__ == "__main__":
    sys.exit(main())
