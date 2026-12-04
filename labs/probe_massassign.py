#!/usr/bin/env python3
"""Live mass-assignment (BOPLA) re-check against the running labs.

Repeats the live checks documented in DESIGN.md
(`massassign.py`): the 17 default property probes plus an owner
reassignment probe, run as alice against her own objects only.

- Juice Shop: `PUT /api/Addresss/{id}` on alice's own canary
  address, verified by re-reading the address. (`PUT
  /api/Users/:id` is `denyAll` by design — see DESIGN.md — so it
  is not a probe surface; the address update is the genuine
  self-update surface.)
- crAPI: `PUT /community/api/v2/community/posts/{postId}` on
  alice's own canary post, verified by re-reading the post.
  (The community route answers PUT with 405; the check confirms
  that refusal, not a stored value.)

LIVE traffic against the lab targets only, through the Recorder
(scope-checked, recorded under alice). Every probe plants a
unique run-marked value; nothing is written to another identity's
objects. Run it after a lab reset to confirm the documented
verdicts still hold on the fresh databases.

Usage: .venv/bin/python labs/probe_massassign.py
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from b0la_hunt3r.identities import load_identities
from b0la_hunt3r.massassign import (
    MassAssignProber,
    PropertyProbe,
    default_probes,
    new_run_marker,
)
from b0la_hunt3r.models import Exchange
from b0la_hunt3r.recorder import Recorder
from b0la_hunt3r.scope import Scope

ROOT = Path(__file__).resolve().parent.parent
CRAPI_BASE = "http://127.0.0.1:8888"
JUICE_BASE = "http://127.0.0.1:3000"

# Server-managed fields stripped from a re-read body before it is
# reused as the base update body.
STRIP_FIELDS = {"id", "UserId", "userId", "createdAt", "updatedAt", "deletedAt"}


def _juice_address_update(alice) -> tuple[Exchange, str] | None:
    """Build alice's own address update exchange from a live re-read.

    Returns (update exchange, re-read URL), or None when alice owns
    no canary address in the running lab.
    """
    state = json.loads((ROOT / "labs" / ".seed-state.json").read_text())
    marker = state["juice"]["alice"]["marker"]
    recorder = Recorder(alice, Scope())
    listing = recorder.request("GET", f"{JUICE_BASE}/api/Addresss")
    addresses = json.loads(listing.response_body).get("data", [])
    address = next(
        (a for a in addresses if marker in json.dumps(a)), None
    )
    if address is None:
        print("  juice: no canary address found for alice — run seed_and_record.py first")
        return None
    address_id = address["id"]
    base = {k: v for k, v in address.items() if k not in STRIP_FIELDS}
    update = Exchange(
        identity_label="alice",
        method="PUT",
        url=f"{JUICE_BASE}/api/Addresss/{address_id}",
        status=200,
        request_body=json.dumps(base),
    )
    return update, f"{JUICE_BASE}/api/Addresss/{address_id}"


def _crapi_post_update(alice) -> tuple[Exchange, str] | None:
    """Build alice's own community-post update exchange.

    The post body is the canary post's own title/content, read live.
    """
    state = json.loads((ROOT / "labs" / ".seed-state.json").read_text())
    post_id = state["crapi"]["alice"]["post_id"]
    marker = state["crapi"]["alice"]["marker"]
    recorder = Recorder(alice, Scope())
    read = recorder.request(
        "GET", f"{CRAPI_BASE}/community/api/v2/community/posts/{post_id}"
    )
    if read.status != 200:
        print(f"  crapi: canary post {post_id} did not re-read ({read.status})")
        return None
    body = json.loads(read.response_body)
    update = Exchange(
        identity_label="alice",
        method="PUT",
        url=f"{CRAPI_BASE}/community/api/v2/community/posts/{post_id}",
        status=200,
        request_body=json.dumps(
            {"title": body.get("title", marker), "content": body.get("content", marker)}
        ),
    )
    return update, f"{CRAPI_BASE}/community/api/v2/community/posts/{post_id}"


def _run(label: str, built, alice) -> Counter:
    if built is None:
        return Counter()
    update, reread_url = built
    marker = new_run_marker()
    probes = default_probes(marker)
    probes.append(PropertyProbe("UserId", 999999))
    recorder = Recorder(alice, Scope())
    results = MassAssignProber(recorder).probe(update, reread_url, probes)
    counts = Counter(result.verdict for result in results)
    print(f"  {label}: {len(results)} probes -> {dict(counts)}")
    for result in results:
        if result.verdict == "stored":
            print(f"    STORED: {result.field} (update {result.update_status})")
    stored = [r for r in results if r.verdict == "stored"]
    if not stored:
        print(f"  {label}: no stored verdict — the surface defended correctly")
    return counts


def main() -> int:
    crapi = load_identities(ROOT / "labs" / "identities.lab.yaml")
    juice = load_identities(ROOT / "labs" / "identities.juice.lab.yaml")
    alice_crapi = next(i for i in crapi if i.label == "alice")
    alice_juice = next(i for i in juice if i.label == "alice")
    print("== Juice Shop: PUT /api/Addresss/:id (alice's own address) ==")
    juice_counts = _run("juice address", _juice_address_update(alice_juice), alice_juice)
    print("== crAPI: PUT /community/posts/:id (alice's own post) ==")
    crapi_counts = _run("crapi post", _crapi_post_update(alice_crapi), alice_crapi)
    total = sum(juice_counts.values()) + sum(crapi_counts.values())
    stored = juice_counts.get("stored", 0) + crapi_counts.get("stored", 0)
    print(f"TOTAL: {total} probes, {stored} stored")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
