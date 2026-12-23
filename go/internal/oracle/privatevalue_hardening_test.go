package oracle

import (
	"strings"
	"testing"
)

// Hardening tests for the private-value path and the
// downgrade/combination rules around it. The canary path
// already downgrades on a reflected negative control, on
// unauthenticated visibility, and on a shared baseline;
// a private value is the same class of evidence and must
// obey the same downgrades, or it becomes the soft way
// to a false CONFIRMED.

const pvHardeningValue = "alice-private@example.com"

func pvHardeningInput(body string) Input {
	return Input{
		OwnerLabel:    "alice",
		AccessedAs:    "bob",
		PrivateValues: []PrivateValue{{Field: "email", Value: pvHardeningValue}},
		Replay:        result(200, body),
	}
}

// A private value shorter than MinPrivateValueLen is not
// distinctive evidence and must never confirm, however
// cleanly it appears in the replayed body. The value at
// exactly the minimum does confirm, so the short cases
// are failing on length alone, not on test setup.
func TestPrivateValueHardeningBelowMinLenNeverConfirms(t *testing.T) {
	for _, n := range []int{0, 1, 2, MinPrivateValueLen - 2, MinPrivateValueLen - 1} {
		value := strings.Repeat("x", n)
		for _, status := range []int{200, 403} {
			d := Judge(Input{
				OwnerLabel:    "alice",
				AccessedAs:    "bob",
				PrivateValues: []PrivateValue{{Field: "token", Value: value}},
				Replay:        result(status, `{"token":"`+value+`"}`),
			})
			if d.Verdict == Confirmed || d.Rule == RulePrivateValue || d.Reportable {
				t.Errorf("len %d status %d: short private value confirmed: %+v", n, status, d)
			}
			if _, ok := d.Finding("/api/notes/1"); ok {
				t.Errorf("len %d status %d: short private value produced a Finding", n, status)
			}
		}
	}

	// A short value must not confirm even alongside a
	// long value that is absent from the body: sorting or
	// iteration order must not let the short one decide.
	d := Judge(Input{
		OwnerLabel: "alice",
		AccessedAs: "bob",
		PrivateValues: []PrivateValue{
			{Field: "aaa_plan", Value: "pro"},
			{Field: "zzz_email", Value: pvHardeningValue},
		},
		Replay: result(200, `{"plan":"pro"}`),
	})
	if d.Verdict == Confirmed {
		t.Fatalf("short value confirmed next to absent long value: %+v", d)
	}

	// Boundary: exactly MinPrivateValueLen confirms (a
	// distinctive value; a repeated-rune placeholder at
	// the same length is filler, not proof — wave 2A).
	exact := "y7k9q2mz"[:MinPrivateValueLen]
	d = Judge(Input{
		OwnerLabel:    "alice",
		AccessedAs:    "bob",
		PrivateValues: []PrivateValue{{Field: "token", Value: exact}},
		Replay:        result(200, `{"token":"`+exact+`"}`),
	})
	if d.Verdict != Confirmed || d.Rule != RulePrivateValue {
		t.Fatalf("value at exactly MinPrivateValueLen must confirm: %+v", d)
	}
}

// If the private value also appears in the negative
// control response, the match proves nothing (the same
// reflected-input downgrade the canary path applies)
// and must not confirm.
func TestPrivateValueHardeningNegativeControlDowngrades(t *testing.T) {
	in := pvHardeningInput(`{"email":"` + pvHardeningValue + `"}`)
	// Control: without the negative control this confirms.
	if d := Judge(in); d.Verdict != Confirmed || d.Rule != RulePrivateValue {
		t.Fatalf("control case must confirm: %+v", d)
	}

	in.NegativeControlBody = `{"error":"no object for ` + pvHardeningValue + `"}`
	d := Judge(in)
	if d.Verdict != Inconclusive || d.Rule != RuleReflectedInput {
		t.Fatalf("private value in negative control must downgrade to inconclusive/reflected_input: %+v", d)
	}
	if d.Reportable || d.Class == ClassObjectRead {
		t.Fatalf("downgraded private value must not be reportable object_read: %+v", d)
	}
	if _, ok := d.Finding("/api/notes/1"); ok {
		t.Fatal("downgraded private value produced a Finding")
	}

	// A clean negative control keeps the confirmation.
	in.NegativeControlBody = `{"error":"not found"}`
	if d := Judge(in); d.Verdict != Confirmed {
		t.Fatalf("clean negative control must keep confirmation: %+v", d)
	}
}

// If the private value is visible with no credentials at
// all, that is public access / broken auth, not BOLA
// (the same public-access downgrade the canary path
// applies) and must not confirm as a BOLA finding.
func TestPrivateValueHardeningUnauthenticatedDowngrades(t *testing.T) {
	in := pvHardeningInput(`{"email":"` + pvHardeningValue + `"}`)
	if d := Judge(in); d.Verdict != Confirmed || d.Rule != RulePrivateValue {
		t.Fatalf("control case must confirm: %+v", d)
	}

	in.UnauthenticatedBody = `{"email":"` + pvHardeningValue + `"}`
	d := Judge(in)
	if d.Verdict != Inconclusive || d.Rule != RulePublicAccess {
		t.Fatalf("private value visible unauthenticated must downgrade to inconclusive/public_access: %+v", d)
	}
	if d.Reportable || d.Class == ClassObjectRead {
		t.Fatalf("downgraded private value must not be reportable object_read: %+v", d)
	}
	if _, ok := d.Finding("/api/notes/1"); ok {
		t.Fatal("downgraded private value produced a Finding")
	}

	// A clean unauthenticated response keeps the confirmation.
	in.UnauthenticatedBody = `{"error":"unauthenticated"}`
	if d := Judge(in); d.Verdict != Confirmed {
		t.Fatalf("clean unauthenticated body must keep confirmation: %+v", d)
	}
}

// Input.BaselineBodies is the accessed-as identity's own
// recorded traffic. A private value already present
// there is shared content, not a leak, and must not
// confirm — wherever in the baseline set it appears.
func TestPrivateValueHardeningOwnBaselineDoesNotConfirm(t *testing.T) {
	body := `{"email":"` + pvHardeningValue + `"}`

	// Control: clean baseline confirms.
	in := pvHardeningInput(body)
	in.BaselineBodies = []string{`{"email":"bob@example.com"}`, `{"notes":[]}`}
	if d := Judge(in); d.Verdict != Confirmed {
		t.Fatalf("clean baseline must keep confirmation: %+v", d)
	}

	for name, baselines := range map[string][]string{
		"exact baseline body":     {body},
		"embedded in a baseline":  {`{"shared_with":"` + pvHardeningValue + `"}`},
		"in a later baseline":     {`{"email":"bob@example.com"}`, `{"cc":"` + pvHardeningValue + `"}`},
		"repeated across entries": {pvHardeningValue, pvHardeningValue},
	} {
		in := pvHardeningInput(body)
		in.BaselineBodies = baselines
		d := Judge(in)
		if d.Verdict != Inconclusive || d.Rule != RuleSharedBaseline {
			t.Errorf("%s: private value in accessed-as baseline must be inconclusive/shared_baseline: %+v", name, d)
		}
		if d.Field != "email" || d.Reportable {
			t.Errorf("%s: want field=email and not reportable: %+v", name, d)
		}
		if _, ok := d.Finding("/api/notes/1"); ok {
			t.Errorf("%s: baseline-shared private value produced a Finding", name)
		}
	}
}

// A 2xx response that serialises the owner's object
// (structured id field) but carries neither the canary
// marker nor any private value is a field-stripped read:
// its own class, inconclusive, never a full object_read
// and never a plain refusal.
func TestPrivateValueHardeningFieldStrippedReadClass(t *testing.T) {
	for _, body := range []string{
		`{"id":"obj-1234","title":"hi"}`,
		`{"_id":"obj-1234","title":"hi"}`,
		`{"uuid":"obj-1234","title":"hi"}`,
		`{"object_id":"obj-1234","title":"hi"}`,
		`{"objectId":"obj-1234","title":"hi"}`,
	} {
		in := pvHardeningInput(body) // private value supplied but absent
		in.ObjectID = "obj-1234"
		d := Judge(in)
		if d.Verdict != Inconclusive || d.Rule != RuleObjectNoMarker || d.Class != ClassFieldStripped {
			t.Errorf("body %s: want inconclusive/object_without_marker/field_stripped_read: %+v", body, d)
		}
		if d.Reportable {
			t.Errorf("body %s: field-stripped read must not be reportable: %+v", body, d)
		}
		if _, ok := d.Finding("/api/notes/1"); ok {
			t.Errorf("body %s: field-stripped read produced a Finding", body)
		}
	}

	// The private value actually present wins over the
	// field-stripped class: that is a full read.
	in := pvHardeningInput(`{"id":"obj-1234","email":"` + pvHardeningValue + `"}`)
	in.ObjectID = "obj-1234"
	if d := Judge(in); d.Verdict != Confirmed || d.Class != ClassObjectRead {
		t.Fatalf("private value present must confirm as object_read, not field-stripped: %+v", d)
	}

	// A bare substring mention of the id (echoed input,
	// error text) is not a serialised object.
	in = pvHardeningInput(`{"error":"obj-1234 not found"}`)
	in.ObjectID = "obj-1234"
	if d := Judge(in); d.Class == ClassFieldStripped {
		t.Fatalf("bare id substring must not classify field-stripped: %+v", d)
	}

	// An object id already in the accessed-as baseline
	// is the caller's own object: not field-stripped.
	in = pvHardeningInput(`{"id":"obj-1234","title":"mine"}`)
	in.ObjectID = "obj-1234"
	in.BaselineBodies = []string{`{"id":"obj-1234","title":"mine"}`}
	if d := Judge(in); d.Class == ClassFieldStripped || d.Verdict == Confirmed {
		t.Fatalf("own-baseline object must not classify field-stripped/confirmed: %+v", d)
	}

	// A too-short object id is not distinctive either.
	in = pvHardeningInput(`{"id":"ab1","title":"hi"}`)
	in.ObjectID = "ab1"
	if d := Judge(in); d.Class == ClassFieldStripped {
		t.Fatalf("short object id must not classify field-stripped: %+v", d)
	}
}

// ConfirmTwice: any mismatch where exactly one run
// confirmed is inconclusive and never reportable, in
// either order and against either other verdict.
func TestPrivateValueHardeningConfirmTwiceMismatchNotReportable(t *testing.T) {
	confirmed := Judge(pvHardeningInput(`{"email":"` + pvHardeningValue + `"}`))
	if confirmed.Verdict != Confirmed {
		t.Fatalf("setup: want a confirmed decision: %+v", confirmed)
	}
	denied := Decision{Verdict: NotConfirmed, Rule: RuleRefused, Reason: "refused"}
	unclear := Decision{Verdict: Inconclusive, Rule: RuleServerError, Reason: "5xx"}

	for name, pair := range map[string][2]Decision{
		"confirmed then denied":  {confirmed, denied},
		"denied then confirmed":  {denied, confirmed},
		"confirmed then unclear": {confirmed, unclear},
		"unclear then confirmed": {unclear, confirmed},
	} {
		d := ConfirmTwice(pair[0], pair[1])
		if d.Verdict != Inconclusive || d.Reportable {
			t.Errorf("%s: mismatched runs must be inconclusive and not reportable: %+v", name, d)
		}
		if d.Reproductions != 1 {
			t.Errorf("%s: want Reproductions=1: %+v", name, d)
		}
		if _, ok := d.Finding("/api/notes/1"); ok {
			t.Errorf("%s: mismatched runs produced a Finding", name)
		}
	}

	// Contrast: two confirmations are reportable.
	if d := ConfirmTwice(confirmed, confirmed); !d.Reportable || d.Verdict != Confirmed || d.Reproductions != 2 {
		t.Fatalf("twice-confirmed must stay reportable: %+v", d)
	}
}

// ClassifyCache: a plain confirmation that a
// cache-busted fresh-session replay does not reproduce
// is a cache_leak (inconclusive, not reportable as
// BOLA); both confirming keeps the original verdict,
// class, and reportability untouched.
func TestPrivateValueHardeningClassifyCache(t *testing.T) {
	plain := ConfirmTwice(
		Judge(pvHardeningInput(`{"email":"`+pvHardeningValue+`"}`)),
		Judge(pvHardeningInput(`{"email":"`+pvHardeningValue+`"}`)),
	)
	if plain.Verdict != Confirmed || !plain.Reportable {
		t.Fatalf("setup: want reportable confirmed plain decision: %+v", plain)
	}

	for name, fresh := range map[string]Decision{
		"fresh denied":  {Verdict: NotConfirmed, Rule: RuleRefused},
		"fresh unclear": {Verdict: Inconclusive, Rule: RuleServerError},
	} {
		out := ClassifyCache(plain, fresh)
		if out.Verdict != Inconclusive || out.Rule != RuleCacheLeak || out.Class != ClassCacheLeak {
			t.Errorf("%s: want inconclusive/cache_leak/cache_leak: %+v", name, out)
		}
		if out.Reportable {
			t.Errorf("%s: cache leak must not be reportable as BOLA: %+v", name, out)
		}
		if _, ok := out.Finding("/api/notes/1"); ok {
			t.Errorf("%s: cache leak produced a Finding", name)
		}
	}

	// Both confirmed: original verdict stands unchanged.
	out := ClassifyCache(plain, plain)
	if out.Verdict != Confirmed || out.Class != ClassObjectRead || !out.Reportable || out.Rule != RulePrivateValue {
		t.Fatalf("both confirmed must stay confirmed/reportable object_read: %+v", out)
	}

	// A plain decision that never confirmed is not
	// relabelled a cache leak by a fresh non-confirmation.
	denied := Decision{Verdict: NotConfirmed, Rule: RuleRefused}
	if out := ClassifyCache(denied, denied); out.Verdict != NotConfirmed || out.Class == ClassCacheLeak {
		t.Fatalf("unconfirmed plain must pass through unchanged: %+v", out)
	}
}

// ConfirmTwice must preserve a downgrade rule when both
// runs downgrade the same way: a shared-baseline
// rejection reported as generic "no confirmation" hides
// why the proof was rejected (found wiring
// --baseline-export into replay, 2026-12-16).
func TestPrivateValueHardeningConfirmTwicePreservesDowngrade(t *testing.T) {
	in := pvHardeningInput(`{"email":"` + pvHardeningValue + `"}`)
	in.BaselineBodies = []string{`{"email":"` + pvHardeningValue + `"}`}
	d := ConfirmTwice(Judge(in), Judge(in))
	if d.Verdict != Inconclusive || d.Rule != RuleSharedBaseline || d.Reportable {
		t.Fatalf("want inconclusive/shared_baseline preserved: %+v", d)
	}
	if !strings.Contains(d.Reason, "baseline") {
		t.Fatalf("downgrade reason erased: %q", d.Reason)
	}
}
