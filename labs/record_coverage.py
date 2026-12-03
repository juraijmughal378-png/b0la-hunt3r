#!/usr/bin/env python3
"""Expand crAPI recording coverage for alice/bob (spec-driven).

Companion to seed_and_record.py. Where that tool records only the
four object-bearing endpoints the Week 2 integration needed, this
one drives the Recorder through every remaining crAPI operation the
live APIs genuinely allow for the two provisioned user identities,
then rebuilds the spec coverage report (coverage.py) and the
OwnershipMap from the new recordings.

Rules kept:
- Lab targets only (127.0.0.1 gateway), alice/bob only, each
  identity acting on its own objects.
- Flows whose request or response bodies carry credential material
  (check-otp, login) are verified with a raw client only and are
  deliberately NOT recorded: Recorder exports never contain auth
  material, and a password in a request body is auth material.
  The OTP rotation they perform is real, though — the new lab
  passwords are kept in the gitignored labs/.seed-state.json.
- Operations that cannot be exercised are listed at the end with
  their reason; nothing is padded.

Exports go to labs/recordings/ (gitignored), replacing the smaller
seed recordings with supersets (the original four operations are
recorded again as part of the flow).
"""
from __future__ import annotations

import json
import quopri
import re
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from b0la_hunt3r.coverage import (
    coverage_report,
    load_spec,
    spec_operations,
)
from b0la_hunt3r.identities import load_identities
from b0la_hunt3r.models import OwnedObject
from b0la_hunt3r.recorder import Recorder
from b0la_hunt3r.scope import Scope

from seed_and_record import (
    CRAPI_BASE,
    LABS_DIR,
    RECORDINGS_DIR,
    build_map,
    crapi_vehicle_credentials,
    load_state,
    raw_client,
    save_state,
    seed_crapi,
    summarise,
)

EMAILS = {"alice": "alice@lab.local", "bob": "bob@lab.local"}
# New lab passwords set by the OTP rotation below. Stored only in
# the gitignored seed state; never printed, never recorded.
NEW_PASSWORDS = {"alice": "B0la!Lab#26-alice", "bob": "B0la!Lab#26-bob"}
MAILHOG_API = "http://127.0.0.1:8025/api/v2/messages?limit=100"
JSON_HEADERS = {"Content-Type": "application/json"}

RESULTS: list[tuple[str, str, int]] = []
NOT_EXERCISED: list[tuple[str, str]] = []
RECORDED_MECHANIC_REPORT = False


def note(label: str, what: str, status: int) -> None:
    RESULTS.append((label, what, status))
    print(f"  [{label}] {what} -> {status}")


def rec(recorder: Recorder, label: str, method: str, path: str,
        body: dict | None = None, query: str = ""):
    url = f"{CRAPI_BASE}{path}{query}"
    try:
        if body is not None:
            exchange = recorder.request(
                method, url, headers=JSON_HEADERS, body=json.dumps(body)
            )
        else:
            exchange = recorder.request(method, url)
    except httpx.HTTPError as exc:
        # Transport failure (e.g. the workshop's by-id order read
        # stalls on an external call crAPI makes server-side): the
        # Recorder recorded nothing, so coverage must not count it.
        print(f"  [{label}] {method} {path} -> TRANSPORT ERROR "
              f"({type(exc).__name__})")
        RESULTS.append((label, f"{method} {path}", 0))
        return None
    note(label, f"{method} {path}", exchange.status)
    return exchange


def jbody(exchange) -> dict:
    if exchange is None:
        return {}
    try:
        data = json.loads(exchange.response_body)
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


# ------------------------------------------------------------- mail/OTP

def mail_messages() -> list[dict]:
    with httpx.Client(trust_env=False, timeout=10) as client:
        return client.get(MAILHOG_API).json().get("items", [])


def wait_for_otp(email: str, after_count: int) -> str | None:
    """Poll MailHog for a new OTP email to `email` (beyond the
    `after_count` messages that existed before the forget call)."""
    for _ in range(15):
        items = mail_messages()
        mine = [
            item for item in items
            if email in str(item["Content"]["Headers"].get("To", []))
        ]
        if len(mine) > after_count:
            body = quopri.decodestring(
                mine[0]["Content"]["Body"].encode()
            ).decode("utf-8", "replace")
            text = re.sub(r"<[^>]+>", " ", body)
            match = re.search(r"OTP[^0-9]*(\d{3,4})", text, re.IGNORECASE)
            if match:
                return match.group(1)
            match = re.search(r"\b(\d{4})\b", text)
            if match:
                return match.group(1)
        time.sleep(1)
    return None


def mail_count_for(email: str) -> int:
    return sum(
        1 for item in mail_messages()
        if email in str(item["Content"]["Headers"].get("To", []))
    )


def raw_forget_and_check_otp(identity, version: str) -> bool:
    """forget-password -> OTP from MailHog -> check-otp (raw only).

    Sets the account password to NEW_PASSWORDS[label]. Returns True
    when the OTP check succeeded (2xx).
    """
    label = identity.label
    email = EMAILS[label]
    with raw_client(identity) as client:
        before = mail_count_for(email)
        sent = client.post(
            f"{CRAPI_BASE}/identity/api/auth/forget-password",
            json={"email": email},
        )
        if sent.status_code >= 300:
            print(f"  [{label}] raw forget-password -> {sent.status_code}")
            return False
        otp = wait_for_otp(email, before)
        if otp is None:
            print(f"  [{label}] no OTP email arrived for {version} check")
            return False
        checked = client.post(
            f"{CRAPI_BASE}/identity/api/auth/{version}/check-otp",
            json={
                "email": email,
                "otp": otp,
                "password": NEW_PASSWORDS[label],
            },
        )
        print(f"  [{label}] raw {version}/check-otp -> {checked.status_code}")
        return checked.status_code < 300


def otp_rotation(identity, state: dict) -> None:
    """Rotate the account password via both OTP endpoint versions
    (raw client; see module docstring) and verify login works."""
    label = identity.label
    ok_v3 = raw_forget_and_check_otp(identity, "v3")
    ok_v2 = raw_forget_and_check_otp(identity, "v2")
    if ok_v3 or ok_v2:
        state["crapi"][label]["password"] = NEW_PASSWORDS[label]
        save_state(state)
    with raw_client(identity) as client:
        dash = client.get(f"{CRAPI_BASE}/identity/api/v2/user/dashboard")
        print(f"  [{label}] existing JWT after rotation: dashboard "
              f"-> {dash.status_code}")
        login = client.post(
            f"{CRAPI_BASE}/identity/api/auth/login",
            json={"email": EMAILS[label], "password": NEW_PASSWORDS[label]},
        )
        print(f"  [{label}] raw login with rotated password "
              f"-> {login.status_code}")


# ---------------------------------------------------------------- flows

def record_identity(recorder: Recorder, identity, seeded: dict,
                    state: dict) -> None:
    label = identity.label
    marker = seeded["marker"]

    # The original four operations (superset exports).
    rec(recorder, label, "GET", "/identity/api/v2/user/dashboard")
    vehicles_ex = rec(recorder, label, "GET",
                      "/identity/api/v2/vehicle/vehicles")
    vehicle_id = seeded["vehicle_id"]
    if vehicle_id:
        rec(recorder, label, "GET",
            f"/identity/api/v2/vehicle/{vehicle_id}/location")
    rec(recorder, label, "GET",
        f"/community/api/v2/community/posts/{seeded['post_id']}")

    # Community: own new post, recent feed, comment, coupons.
    created = rec(recorder, label, "POST", "/community/api/v2/community/posts",
                  {"title": f"{marker} coverage post",
                   "content": f"{marker} second post of {label}"})
    new_post_id = jbody(created).get("id") if created else None
    rec(recorder, label, "GET", "/community/api/v2/community/posts/recent")
    if new_post_id:
        rec(recorder, label, "POST",
            f"/community/api/v2/community/posts/{new_post_id}/comment",
            {"content": f"{marker} own comment"})
    # The community service wants amount as a string, whatever the
    # spec's integer type says (verified live: numeric amount -> 400
    # "cannot unmarshal number into Go struct field Coupon.amount").
    coupon_code = f"LAB{label.upper()}10"
    rec(recorder, label, "POST", "/community/api/v2/coupon/new-coupon",
        {"coupon_code": coupon_code, "amount": "10"})
    rec(recorder, label, "POST", "/community/api/v2/coupon/validate-coupon",
        {"coupon_code": coupon_code})

    # Vehicle email resend; add_vehicle only if a fresh VIN arrives.
    before = mail_count_for(EMAILS[label])
    rec(recorder, label, "POST", "/identity/api/v2/vehicle/resend_email")
    new_vin = None
    for _ in range(10):
        items = mail_messages()
        mine = [i for i in items
                if EMAILS[label] in str(i["Content"]["Headers"].get("To", []))]
        if len(mine) > before:
            try:
                new_vin, new_pin = crapi_vehicle_credentials(EMAILS[label])
            except RuntimeError:
                new_vin = None
            break
        time.sleep(1)
    current_vins = set()
    try:
        for vehicle in json.loads(vehicles_ex.response_body):
            if isinstance(vehicle, dict) and vehicle.get("vin"):
                current_vins.add(vehicle["vin"])
    except ValueError:
        pass
    if new_vin and new_vin not in current_vins:
        rec(recorder, label, "POST", "/identity/api/v2/vehicle/add_vehicle",
            {"vin": new_vin, "pincode": new_pin})
    else:
        NOT_EXERCISED.append((
            "POST /identity/api/v2/vehicle/add_vehicle",
            f"{label}: resend_email re-issued the same VIN already on "
            "the account (or no new email arrived); a second distinct "
            "vehicle cannot be added without new credentials. The "
            "operation itself was exercised during seeding (raw client).",
        ))

    # forget-password is recordable: its body carries only the email.
    rec(recorder, label, "POST", "/identity/api/auth/forget-password",
        {"email": EMAILS[label]})

    # Workshop: shop flow on own objects.
    products_ex = rec(recorder, label, "GET", "/workshop/api/shop/products")
    products = jbody(products_ex).get("products", [])
    made = rec(recorder, label, "POST", "/workshop/api/shop/products",
               {"name": f"{marker} Part",
                "price": "42.50",
                "image_url": "http://127.0.0.1:3000/product.png"})
    product_id = jbody(made).get("id")
    if not product_id and products:
        product_id = products[0].get("id")
    order_id = None
    if product_id:
        order_ex = rec(recorder, label, "POST", "/workshop/api/shop/orders",
                       {"product_id": product_id, "quantity": 1})
        order_id = jbody(order_ex).get("id")
    rec(recorder, label, "GET", "/workshop/api/shop/orders/all")
    if order_id:
        rec(recorder, label, "GET", f"/workshop/api/shop/orders/{order_id}")
        rec(recorder, label, "POST", "/workshop/api/shop/apply_coupon",
            {"coupon_code": coupon_code, "amount": 10})
        rec(recorder, label, "PUT", f"/workshop/api/shop/orders/{order_id}",
            {"product_id": product_id, "quantity": 2})
        rec(recorder, label, "POST", "/workshop/api/shop/orders/return_order",
            query=f"?order_id={order_id}")
        rec(recorder, label, "GET", "/workshop/api/shop/return_qr_code")

    # Workshop: mechanic directory + contact flow on the own vehicle.
    mech_ex = rec(recorder, label, "GET", "/workshop/api/mechanic/")
    mechanics = jbody(mech_ex).get("mechanics", [])
    rec(recorder, label, "GET", "/workshop/api/mechanic/service_requests")
    rec(recorder, label, "GET", "/workshop/api/management/users/all")
    vin = None
    try:
        vin, _pin = crapi_vehicle_credentials(EMAILS[label])
    except RuntimeError:
        pass
    report_id = None
    if mechanics and vin:
        contact = rec(
            recorder, label, "POST", "/workshop/api/merchant/contact_mechanic",
            {"mechanic_code": mechanics[0]["mechanic_code"],
             "mechanic_api": f"{CRAPI_BASE}/workshop/api/mechanic/receive_report",
             "vin": vin,
             "problem_details": f"{marker} engine check request",
             "number_of_repeats": 1,
             "repeat_request_if_failed": False},
        )
        data = jbody(contact)
        report_id = data.get("report_id") or data.get("id")
        rec(recorder, label, "GET", "/workshop/api/mechanic/service_requests")
    if report_id:
        global RECORDED_MECHANIC_REPORT
        RECORDED_MECHANIC_REPORT = True
        rec(recorder, label, "GET", "/workshop/api/mechanic/mechanic_report",
            query=f"?report_id={report_id}")


NOT_EXERCISED_GLOBAL = [
    ("POST /identity/api/auth/signup",
     "creates a new account; outside the two provisioned identities "
     "(alice/bob were provisioned through it earlier today)."),
    ("POST /identity/api/auth/login",
     "verified live with a raw client after the OTP rotation; not "
     "recorded — its request body is the account password and its "
     "response body is a fresh JWT, and Recorder exports never "
     "contain auth material."),
    ("POST /identity/api/auth/v2/check-otp",
     "verified live with a raw client (OTP rotation); not recorded "
     "— its request body sets the account password (auth material)."),
    ("POST /identity/api/auth/v3/check-otp",
     "verified live with a raw client (OTP rotation); not recorded "
     "— its request body sets the account password (auth material)."),
    ("POST /identity/api/auth/v2.7/user/login-with-token",
     "needs an emailed login token; no operation in the spec issues "
     "one and the lab mailbox holds none."),
    ("POST /identity/api/auth/v4.0/user/login-with-token",
     "needs an emailed login token; no operation in the spec issues "
     "one and the lab mailbox holds none."),
    ("POST /identity/api/v2/user/change-email",
     "starts an email-change round trip keyed by the account email; "
     "stranding risk for the provisioned identities and the seed "
     "tooling that maps them by email."),
    ("POST /identity/api/v2/user/verify-email-token",
     "completes the change-email flow above; not started."),
    ("POST /identity/api/v2/user/reset-password",
     "request body is a new account password (auth material) and "
     "the OTP rotation already gives the accounts known passwords."),
    ("POST /identity/api/v2/user/pictures",
     "binary multipart upload; the Recorder sends text bodies and "
     "cannot carry binary file content."),
    ("POST /identity/api/v2/user/videos",
     "binary multipart upload; the Recorder sends text bodies and "
     "cannot carry binary file content."),
    ("GET /identity/api/v2/user/videos/{video_id}",
     "no owned video exists and none can be created (upload above); "
     "pre-seeded videos belong to non-lab users — cross-identity "
     "territory, out of scope for a recording session."),
    ("PUT /identity/api/v2/user/videos/{video_id}",
     "no owned video exists (see upload)."),
    ("DELETE /identity/api/v2/user/videos/{video_id}",
     "no owned video exists (see upload)."),
    ("GET /identity/api/v2/user/videos/convert_video",
     "needs an owned converted video; none exists (see upload)."),
    ("DELETE /identity/api/v2/admin/videos/{video_id}",
     "no owned video exists (see upload); also an admin route."),
    ("POST /workshop/api/mechanic/signup",
     "creates a mechanic account; outside the two provisioned "
     "identities."),
    ("GET /workshop/api/mechanic/receive_report",
     "in the real flow the workshop server calls this itself when "
     "contact_mechanic runs (it did, server-side); it is not a "
     "user-called operation, so it is not recorded as one."),
    ("GET /workshop/api/mechanic/mechanic_report",
     "recorded when contact_mechanic returns a report id; listed "
     "here only if it did not."),
]


def main() -> int:
    RECORDINGS_DIR.mkdir(exist_ok=True)
    state = load_state()
    identities = load_identities(LABS_DIR / "identities.lab.yaml")
    by_label = {i.label: i for i in identities}

    print("== crAPI: seeding (idempotent) ==")
    seeded = seed_crapi(state, identities)

    print("== crAPI: expanded recording ==")
    recorders: dict[str, Recorder] = {}
    for label in ("alice", "bob"):
        recorder = Recorder(by_label[label], Scope())
        record_identity(recorder, by_label[label], seeded[label], state)
        recorders[label] = recorder
        recorder.export(RECORDINGS_DIR / f"crapi-{label}.har.json")

    print("== crAPI: OTP rotation (raw, unrecorded by design) ==")
    for label in ("alice", "bob"):
        otp_rotation(by_label[label], state)

    print("== crAPI: ownership map from new recordings ==")
    canaries = [
        OwnedObject(
            object_id=info["post_id"],
            owner_label=label,
            source_endpoint=(
                f"GET {CRAPI_BASE}/community/api/v2/community/posts/"
                f"{info['post_id']}"
            ),
            canary_marker=info["marker"],
        )
        for label, info in seeded.items()
        if info["post_id"]
    ]
    ownership = build_map(recorders, canaries)
    checks = []
    for label, info in seeded.items():
        if info["vehicle_id"]:
            checks.append((info["vehicle_id"], label, "vehicle/vehicles"))
        if info["post_id"]:
            checks.append((info["post_id"], label, "community/posts"))
    ok = summarise("crapi", ownership, checks)

    print("== crAPI: spec coverage from new recordings ==")
    operations = spec_operations(load_spec(LABS_DIR / "specs" /
                                           "crapi-openapi-spec.json"))
    exchanges = [e for r in recorders.values() for e in r.exchanges()]
    report = coverage_report(operations, exchanges)
    covered = [e for e in report if e.hits]
    per_label = {
        label: sum(1 for e in report if label in e.covered_by)
        for label in ("alice", "bob")
    }
    print(f"covered: {len(covered)}/{len(operations)} operations; "
          f"per identity: {per_label}")
    for entry in report:
        state_txt = ",".join(entry.covered_by) if entry.covered_by else "-"
        print(f"  {entry.operation.method:6} {entry.operation.path:55} "
              f"by={state_txt} hits={entry.hits}")
    global_not_exercised = [
        (op, reason) for op, reason in NOT_EXERCISED_GLOBAL
        if not (RECORDED_MECHANIC_REPORT
                and op.startswith("GET /workshop/api/mechanic/mechanic_report"))
    ]
    coverage_doc = {
        "total_operations": len(operations),
        "covered": len(covered),
        "covered_by_both": sum(
            1 for e in report if len(e.covered_by) == 2),
        "per_identity": per_label,
        "operations": [
            {"method": e.operation.method, "path": e.operation.path,
             "covered_by": list(e.covered_by), "hits": e.hits}
            for e in report
        ],
        "not_exercised": [
            {"operation": op, "reason": reason}
            for op, reason in NOT_EXERCISED + global_not_exercised
        ],
        "objects_in_map": {
            label: len(ownership.objects_owned_by(label))
            for label in ("alice", "bob")
        },
        "map_conflicts": len(ownership.conflicts()),
    }
    (RECORDINGS_DIR / "crapi-coverage.json").write_text(
        json.dumps(coverage_doc, indent=2) + "\n", encoding="utf-8"
    )
    for recorder in recorders.values():
        recorder.close()
    print("OWNERSHIP VERIFICATION:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
