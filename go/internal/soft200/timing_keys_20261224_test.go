package soft200

// Lane H 2026-12-24: should soft200 mask pure timing keys
// (duration_ms, elapsed, took_ms, response_time, server_time)
// in identical-body proof, as docs/week5-fp-audit.md leaves
// open? Verdict: NO code change. Evidence:
//
//  1. server_time needs nothing: foldKey("server_time") is
//     "servertime", already in volatileKeys. The other names
//     (durationms, elapsed, tookms, responsetime) are not.
//  2. Masking cannot hide canary proof: JudgeEnforcement
//     scans the raw cross body for the canary (step 1) before
//     identicalPrivateBody, whatever key the marker sits
//     under and whatever the timing values do. Pinned below.
//  3. But volatileKeys is triple-use, not just the canonical
//     mask in writeCanonical: distinctiveValue's walk skips
//     volatile keys, and ownerStringValues skips them too.
//     Adding timing names there would therefore (a) drop
//     distinctiveness that a timing-named field currently
//     supplies, losing identical-body proof on an exactly
//     identical body, and (b) remove an owner string stored
//     under a timing name from the partial-leak refusal scan,
//     turning Inconclusive/owner_data_in_refusal_body into
//     Enforced. Both hide real proof; both pinned below as
//     current behaviour that must not regress.
//  4. Even a canonical-only, numeric-only mask cannot be
//     proven safe: duration_ms/elapsed are not per-request
//     by definition the way request_id/nonce/csrf are. They
//     are commonly object attributes (call/media/workout
//     duration, watch progress, trial days elapsed), and
//     response_time can be a ticket/SLA attribute — the same
//     reason created_at/view_count are deliberately unmasked.
//     Masking a differing object attribute beside shared-but-
//     distinctive fields (city+region) would manufacture
//     identical-body equality between different identities'
//     objects: a false bypass, the one direction this
//     package must never err in. A private value can also
//     simply sit under a timing name (string, number, or
//     nested object); key name alone does not prove the
//     value is a measurement.
//  5. The cost of not masking is the safe direction only:
//     a genuinely leaked body differing solely in a timing
//     value reads Inconclusive/unproven_2xx, never Enforced,
//     and a planted canary beside the timing key still
//     proves the leak outright. differ's opt-in profiles
//     already mask these names for triage; proof-grade
//     normalisation stays narrower on purpose.

import "testing"

func judgeTimingKeys(ownerBody, crossBody string, crossStatus int, canary string) Result {
	return JudgeEnforcement(Input{
		Owner:  Response{Status: 200, Body: ownerBody},
		Cross:  Response{Status: crossStatus, Body: crossBody},
		Canary: canary,
	})
}

func wantTimingKeys(t *testing.T, name string, res Result, verdict Verdict, rule string) {
	t.Helper()
	if res.Verdict != verdict || res.Rule != rule {
		t.Errorf("%s: verdict/rule = %s/%s, want %s/%s (reason %q)",
			name, res.Verdict, res.Rule, verdict, rule, res.Reason)
	}
}

// Current behaviour: a leaked-looking body differing only in
// a timing value is inconclusive (safe false negative), for
// every unmasked timing name and folded spelling — never
// enforced, never a manufactured bypass.
func TestTimingKeysDifferenceIsInconclusiveNotEnforced(t *testing.T) {
	owner := `{"note":"alice private diary entry","duration_ms":12}`
	for name, cross := range map[string]string{
		"duration_ms":   `{"note":"alice private diary entry","duration_ms":987}`,
		"durationMs":    `{"note":"alice private diary entry","durationMs":987}`,
		"elapsed":       `{"note":"alice private diary entry","elapsed":987}`,
		"took_ms":       `{"note":"alice private diary entry","took_ms":987}`,
		"response_time": `{"note":"alice private diary entry","response_time":987}`,
		"numeric str":   `{"note":"alice private diary entry","duration_ms":"987"}`,
		"nested":        `{"note":"alice private diary entry","meta":{"duration_ms":987}}`,
		"absent":        `{"note":"alice private diary entry"}`,
	} {
		ownerBody := owner
		if name == "nested" {
			ownerBody = `{"note":"alice private diary entry","meta":{"duration_ms":12}}`
		}
		if name == "numeric str" {
			ownerBody = `{"note":"alice private diary entry","duration_ms":"12"}`
		}
		wantTimingKeys(t, name,
			judgeTimingKeys(ownerBody, cross, 200, ""),
			Inconclusive, RuleUnproven2xx)
	}
}

// server_time is already masked via folded "servertime":
// differing values beside an identical private field prove
// identical-body, exactly like timestamp/request_id.
func TestTimingKeysServerTimeAlreadyMasked(t *testing.T) {
	wantTimingKeys(t, "server_time numeric",
		judgeTimingKeys(
			`{"note":"alice private diary entry","server_time":1735000000}`,
			`{"note":"alice private diary entry","server_time":1735000099}`,
			200, ""),
		Bypassed, RuleIdenticalBody)
}

// Adversarial: a private value hiding under a timing name.
// Identical private values prove the leak; differing ones
// (the other identity's own value) must not be masked into
// equality beside shared distinctive fields.
func TestTimingKeysPrivateValueUnderTimingName(t *testing.T) {
	shared := `"city":"muzaffarabad","region":"azad kashmir"`
	// String private value under duration_ms.
	wantTimingKeys(t, "identical private string",
		judgeTimingKeys(
			`{`+shared+`,"duration_ms":"alice-private-value-9f27"}`,
			`{`+shared+`,"duration_ms":"alice-private-value-9f27"}`,
			200, ""),
		Bypassed, RuleIdenticalBody)
	wantTimingKeys(t, "differing private string",
		judgeTimingKeys(
			`{`+shared+`,"duration_ms":"alice-private-value-9f27"}`,
			`{`+shared+`,"duration_ms":"bob-private-value-41cd"}`,
			200, ""),
		Inconclusive, RuleUnproven2xx)
	// Numeric private/object-attribute value (e.g. a call
	// duration or a mislabelled balance) under elapsed.
	wantTimingKeys(t, "differing numeric attribute",
		judgeTimingKeys(
			`{`+shared+`,"elapsed":3600000}`,
			`{`+shared+`,"elapsed":42000}`,
			200, ""),
		Inconclusive, RuleUnproven2xx)
	// Nested object under a timing name is content, not a
	// measurement.
	wantTimingKeys(t, "differing nested object",
		judgeTimingKeys(
			`{`+shared+`,"response_time":{"note":"alice private diary entry"}}`,
			`{`+shared+`,"response_time":{"note":"bob private diary entry"}}`,
			200, ""),
		Inconclusive, RuleUnproven2xx)
}

// A canary beside (or under) a timing key still proves the
// leak outright: the canary scan runs on the raw body before
// identical-body proof, so timing masking could never hide
// it — and not masking timing never blocks it either.
func TestTimingKeysCanaryBesideTimingStillProves(t *testing.T) {
	canary := "canary-9f27-axq"
	wantTimingKeys(t, "canary beside differing duration",
		judgeTimingKeys(
			`{"note":"`+canary+`","duration_ms":12}`,
			`{"note":"`+canary+`","duration_ms":987}`,
			200, canary),
		Bypassed, RuleCanaryMarker)
	wantTimingKeys(t, "canary under timing key in error body",
		judgeTimingKeys(
			`{"note":"`+canary+`","duration_ms":12}`,
			`{"error":"forbidden","duration_ms":"`+canary+`"}`,
			403, canary),
		Bypassed, RuleCanaryMarker)
}

// The two proof-hiding regressions adding timing names to
// volatileKeys would cause, pinned as current behaviour:
// (a) a timing-named field supplies distinctiveness for an
// exactly identical body; (b) an owner string under a timing
// name is collected for the partial-leak refusal scan.
func TestTimingKeysVolatileAdditionWouldHideProof(t *testing.T) {
	// (a) city (11 chars) + 9-digit duration_ms = two
	// substantive fields; volatile-skipping duration_ms
	// would leave one field and lose identical-body proof.
	body := `{"city":"muzaffarabad","duration_ms":123456789}`
	wantTimingKeys(t, "identical body, timing supplies distinctiveness",
		judgeTimingKeys(body, body, 200, ""),
		Bypassed, RuleIdenticalBody)
	// (b) Owner private string under duration_ms echoed in
	// a refusal body is a possible partial leak, never a
	// clean enforced; volatile-skipping it in
	// ownerStringValues would report Enforced.
	wantTimingKeys(t, "owner value under timing name in refusal",
		judgeTimingKeys(
			`{"duration_ms":"alice-private-value-9f27","id":7}`,
			`{"error":"denied alice-private-value-9f27"}`,
			403, ""),
		Inconclusive, RuleOwnerDataInRefusal)
}

// Timing keys do not turn refusals into data or generic
// bodies into proof, and a timing field beside an error is
// not a clean soft-200 refusal (duration_ms is not a meta
// key), so it fails safe to inconclusive.
func TestTimingKeysRefusalAndGenericShapes(t *testing.T) {
	wantTimingKeys(t, "error beside timing",
		judgeTimingKeys(
			`{"note":"alice private diary entry","duration_ms":12}`,
			`{"error":"forbidden","duration_ms":5}`,
			200, ""),
		Inconclusive, RuleUnproven2xx)
	wantTimingKeys(t, "empty beside nothing",
		judgeTimingKeys(
			`{"note":"alice private diary entry","duration_ms":12}`,
			`{}`,
			200, ""),
		Enforced, RuleEmptyResult)
	generic := `{"role":"user","duration_ms":5}`
	wantTimingKeys(t, "generic identical with timing",
		judgeTimingKeys(generic, generic, 200, ""),
		Inconclusive, RuleUnproven2xx)
}
