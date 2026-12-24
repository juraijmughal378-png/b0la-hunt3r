# DVGA operator runbook (preparation only)

**Status: no real DVGA run has happened.** DVGA (Damn
Vulnerable GraphQL Application) is the identified
third-party GraphQL candidate; the probe
(`gql-live --dvga-url`, `go/internal/dvgaprobe`) is
fake-server verified only. This runbook is the single
operator-facing page for the day the operator approves
the run: what must be true before traffic, how the
anonymous leg decides each label, and how the result is
recorded. Background: `docs/graphql-live-lab.md`
(probe design), `docs/graphql-confirmation-prep.md`
(confirmation checklist), `docs/security.md` (gate).

**Hard gate.** Do not download, build or start DVGA
without the operator's explicit go-ahead for that step.
DVGA carries command injection by design; the tool
never starts it, and this runbook does not authorise
starting it. Preparation (this page, identities shape,
marker file) needs no target and sends no traffic.

## 1. What the probe judges

Five paste paths, each reproduced twice on fresh
private canary pastes planted as the owner (verified
private and owner-readable before judging; a paste that
reads back public refuses the run):

| Path (as printed) | Kind | Proof |
|---|---|---|
| `paste(id) read` | read | canary marker in the leg's response, bound to the planted paste id |
| `pastes(public:false) listing` | read | marker in the private listing |
| `pastes default listing` | read | marker in the default listing |
| `editPaste write` | write | owner read-back shows the leg's edit |
| `deletePaste delete` | delete | owner read-back explicit null, control paste intact |

Introspection runs first and is recon only: if the
schema lacks the paste fields on the correct root
types, the probe refuses before planting. Redirects are
never followed. Cleanup deletes planted pastes as the
owner and every row carries `cleanup_verified`.

## 2. Preflight checklist

`ValidatePreflight` (`go/internal/dvgaprobe/preflight.go`)
evaluates twelve items without traffic; the CLI sets
`RequirePreflight`, so an incomplete checklist refuses
before any request with the missing item IDs named.
Seven items are derived from the config, five are
operator attestations carried by `--dvga-operator-ack`
plus `--allow-writes` — passing those flags *is* the
attestation, so only pass them when every row is true.

Config-derived (the probe checks these itself):

- [ ] `endpoint_well_formed` — http(s) URL with a
      hostname, a valid port if spelled (1–65535), and
      no userinfo, query or fragment.
- [ ] `endpoint_loopback_or_allowlisted` — host is
      loopback (`127.0.0.1`, `::1`, `localhost`). A
      non-loopback host is accepted only via an exact
      allowlist override and is flagged as such; for
      DVGA, loopback is the expected shape — treat an
      allowlist pass as a stop-and-recheck, not a pass.
- [ ] `marker_well_formed` — the registered canary
      marker in `--marker-file` is well-formed (planted
      pastes mint fresh markers in-run; leftovers from
      earlier runs cannot satisfy a listing leg).
- [ ] `identities_distinct_named` — owner and
      accessed-as labels are distinct as rendered
      (invisible format characters and confusable
      spellings do not manufacture distinction).
- [ ] `identities_distinct_auth` — both identities
      carry distinct, non-empty auth material as it
      reaches the wire. Two labels for one account
      prove nothing and refuse.
- [ ] `anonymous_label_reserved` — neither identity is
      labelled `anonymous` (confusable spellings
      included); that label belongs to the
      unauthenticated leg.
- [ ] `anonymous_leg_planned` — always true by
      construction: every path is also judged with no
      auth headers (cookie jar stripped), so disclosure
      is never mislabelled cross-account BOLA.

Operator-attested (true before the ack is passed):

- [ ] `authorised_lab` — authorisation/lab terms cover
      this target, both identities, the anonymous leg
      and state-changing mutations. Read-only scope
      means no run: edit/delete legs are writes.
- [ ] `operator_started_loopback` — the operator
      started DVGA themselves, bound to loopback only,
      not exposed to any network. Verify the bind
      before the run, not after.
- [ ] `writes_in_scope` — `editPaste`/`deletePaste`
      legs are explicitly in scope.
- [ ] `disposable_accounts` — owner and accessed-as
      are provisioned test accounts holding no real
      user data; only fresh canary pastes are planted,
      and no IDs beyond the planted pastes are touched.
- [ ] `cleanup_accepted` — planted pastes are deleted
      as owner after judging, `cleanup_verified` is
      checked in the output, and any leftovers are
      removed by the operator.

Operator-side preparation the probe cannot check:

- [ ] Identities file at a gitignored path
      (`labs/identities*.yaml`), mode `0600`, shape as
      in `examples/identities.example.yaml` (labels
      `alice`/`bob` or the operator's own; never
      `anonymous`). `validate-config <file>` prints
      labels and auth-material names only.
- [ ] Marker file present and `0600`; its raw value
      never appears in notes, packs or reports
      (hash-only in artefacts).
- [ ] Stop conditions agreed: 429/block is a hard
      stop, unexpected real-user data is stop-and-report,
      and a schema/introspection refusal ends the run
      rather than inviting a workaround.

## 3. Anonymous-leg labelling

Every path is judged on two legs — cross-account (the
accessed-as identity) and anonymous (no auth headers) —
and the anonymous leg decides the label. The per-leg
verdicts stay on the record (`cross_account_verdict`,
`anonymous_verdict`) beside the folded `verdict`,
`class`, `classification` and `reportable`.

| Cross-account | Anonymous | Verdict | Classification | Class | Reportable |
|---|---|---|---|---|---|
| CONFIRMED | CONFIRMED | CONFIRMED | `unauthenticated_disclosure` | `unauthenticated_read/write/delete` | yes |
| NOT_CONFIRMED | CONFIRMED | CONFIRMED | `unauthenticated_disclosure` | `unauthenticated_read/write/delete` | yes |
| INCONCLUSIVE | CONFIRMED | CONFIRMED | `unauthenticated_disclosure` | `unauthenticated_read/write/delete` | yes |
| CONFIRMED | NOT_CONFIRMED | CONFIRMED | `cross_account_bola` | `object_read/write/delete` | yes |
| CONFIRMED | INCONCLUSIVE | INCONCLUSIVE | `candidate_inconclusive` | — (withheld) | no |
| NOT_CONFIRMED | NOT_CONFIRMED | NOT_CONFIRMED | `defended` | — | no |
| anything else | anything else | INCONCLUSIVE | `candidate_inconclusive` | — (withheld) | no |

Rules the table encodes:

- **Anonymous CONFIRMED is never BOLA.** If no account
  is needed, the exposure is unauthenticated disclosure
  — broader than cross-account access, with a different
  fix (authentication first, then ownership scoping).
  A cross-account confirmation beside it is subsumed,
  and the reason string says so.
- **BOLA needs a clean anonymous refusal.** Cross-
  account CONFIRMED beside an unjudgeable anonymous leg
  (e.g. the anonymous leg 500s) is a candidate only:
  the control separating the two labels never ran
  clean, so the label is withheld, not guessed.
- **Defended is a result.** Both legs refused is
  `NOT_CONFIRMED`/`defended` and is reported as such,
  per path — a defended listing beside a confirmed
  direct read is reported exactly that way.
- **No class beside a non-confirmation.** Candidate
  and defended rows carry no `class`; only a CONFIRMED
  row earns one, and the unauthenticated classes never
  merge with the `object_*` BOLA classes when grouped.

Worked examples (illustrative fixture rows in the exact
`--json` shape, not a run):
`examples/dvga-anonymous-leg-labelling-sample.json` —
both-legs-confirmed read, cross-account-only listing,
defended default listing, anonymous-only write,
candidate delete (anonymous leg unjudgeable), and
both-legs-confirmed delete. Read each row's `reason`:
it names both legs and the labelling rule that fired.

Expected vulnerable shape, stated before the run so it
cannot be retrofitted: DVGA's beginner shape is
expected to confirm on the anonymous leg, i.e. five
paths `unauthenticated_disclosure` if the anonymous leg
reaches the private pastes, `cross_account_bola` only
where anonymous is refused. Anything else is reported
as observed, never rounded up to the expectation.

## 4. Run (only after the gate in the header)

```sh
b0la-hunt3r gql-live \
  --dvga-url http://127.0.0.1:<port>/graphql \
  --identities labs/identities.dvga.yaml \
  --owner alice --as bob \
  --allow-writes --dvga-operator-ack \
  --marker-file <path> --json
```

Exit codes: `1` when any path is reportable, `0` when
none is (all defended/candidate), `2` on setup failure
(missing flags, identities/marker load, preflight
refusal, schema refusal) — a `2` sends no judging
traffic and is fixed by correcting the named item, not
by retrying blindly. The run is time-boxed (120s CLI
context, 15s per request); a timeout mid-run leaves
rows unjudged, not confirmed.

## 5. Record before claiming

No third-party GraphQL claim is made from terminal
output alone. Before any wording stronger than
"candidate", record `labs/verification/dvga-<date>.md`
with:

- date, DVGA version/source, bind address and port,
  and who started it;
- the preflight outcome (all twelve items, any
  allowlist override named);
- per-path rows verbatim from `--json` (verdict,
  class, classification, both leg verdicts,
  `cleanup_verified`) — no raw marker, token or cookie;
- defended and candidate paths listed with the same
  prominence as confirmed ones;
- the claim sentence the evidence supports, using the
  classification words exactly: "unauthenticated
  disclosure of private pastes" and "cross-account
  BOLA" are different sentences and are never swapped.

Until that record exists, the honest label everywhere
(README, pitch, demo) stays: DVGA probe fake-server
verified, real DVGA not yet run, third-party GraphQL
proof open.
