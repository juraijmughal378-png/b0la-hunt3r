package oracle

// Wave28 reviewer second pass: spelling-variant parity.
// Judge already saw percent/literal/JSON-escaped spellings
// of a marker or private value, but HTML-entity and
// case-variant spellings were invisible to the read path
// and — worse — SnapshotFrom saw only raw/JSON spellings,
// so a post-state that merely re-spelled the marker
// (percent-encoded, entity-encoded, upper-cased) judged
// CONFIRMED altered: a false positive from encoding alone.

import (
	"strings"
	"testing"
)

func TestWave28JudgeHTMLEntityAndCaseSpellings(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	// HTML-entity spelling of the marker hyphens.
	entity := strings.ReplaceAll(marker, "-", "&#45;")
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `<div>`+entity+`</div>`)})
	if d.Verdict != Confirmed || d.Rule != RuleCanaryMarker {
		t.Fatalf("entity-spelled marker leak missed: %+v", d)
	}
	// Upper-cased marker (server normalises case).
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `{"body":"`+strings.ToUpper(marker)+`"}`)})
	if d.Verdict != Confirmed || d.Rule != RuleCanaryMarker {
		t.Fatalf("upper-case marker leak missed: %+v", d)
	}
	if d.MarkerHash == "" || strings.Contains(d.Reason, marker) {
		t.Fatalf("hash binding / raw leak: %+v", d)
	}
	// Controls must see the same spellings: an upper-case
	// marker in B's baseline is shared, not a leak.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay:         result(200, `{"body":"`+marker+`"}`),
		BaselineBodies: []string{`{"body":"` + strings.ToUpper(marker) + `"}`}})
	if d.Verdict != Inconclusive || d.Rule != RuleSharedBaseline {
		t.Fatalf("upper-case baseline must downgrade: %+v", d)
	}
	// Entity-spelled marker echoed by the negative control
	// is reflection.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay:              result(200, `<div>`+entity+`</div>`),
		NegativeControlBody: `<div>` + entity + `</div>`})
	if d.Verdict != Inconclusive || d.Rule != RuleReflectedInput {
		t.Fatalf("entity reflection must downgrade: %+v", d)
	}
	// Private email: entity-spelled @ and case variant.
	pv := []PrivateValue{{Field: "email", Value: "alice-private@lab.local"}}
	for _, body := range []string{
		`<p>alice-private&#64;lab.local</p>`,
		`<p>alice-private&#x40;lab.local</p>`,
		`{"email":"ALICE-PRIVATE@LAB.LOCAL"}`,
	} {
		d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
			Replay: result(200, body)})
		if d.Verdict != Confirmed || d.Rule != RulePrivateValue {
			t.Fatalf("private spelling %q missed: %+v", body, d)
		}
	}
	// Case-variant email in baseline downgrades.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
		Replay:         result(200, `{"email":"alice-private@lab.local"}`),
		BaselineBodies: []string{`{"email":"Alice-Private@Lab.Local"}`}})
	if d.Verdict != Inconclusive || d.Rule != RuleSharedBaseline {
		t.Fatalf("case-variant baseline must downgrade: %+v", d)
	}
	// A different mailbox sharing the suffix still does
	// not match, case-insensitively or not.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
		Replay: result(200, `{"email":"MALICE-PRIVATE@LAB.LOCAL"}`)})
	if d.Verdict == Confirmed {
		t.Fatalf("different mailbox confirmed: %+v", d)
	}
}

func TestWave28WriteSpellingOnlyChangeNeverConfirms(t *testing.T) {
	_, marker := registryWith(t, "alice")
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`"}`, marker)
	spellings := map[string]string{
		"percent": strings.ReplaceAll(marker, "-", "%2D"),
		"entity":  strings.ReplaceAll(marker, "-", "&#45;"),
		"upper":   strings.ToUpper(marker),
	}
	for name, spelled := range spellings {
		post := snap(200, `{"id":"obj-1","body":"`+spelled+`"}`, marker)
		if !post.MarkerPresent {
			t.Errorf("%s: marker not seen in post-state", name)
		}
		if post.MarkerPath != "body" {
			t.Errorf("%s: marker path = %q, want body", name, post.MarkerPath)
		}
		d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
			Method: "PATCH", Pre: pre, Post: post})
		if d.Verdict != NotConfirmed || d.Rule != RuleStateUnchanged {
			t.Errorf("%s: spelling-only change judged %+v", name, d)
		}
	}
	// A real alteration beside a re-spelled marker still
	// confirms: canonicalisation must not mask content.
	post := snap(200, `{"id":"obj-1","body":"`+strings.ToUpper(marker)+`","title":"pwned"}`, marker)
	preT := snap(200, `{"id":"obj-1","body":"`+marker+`","title":"mine"}`, marker)
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
		Method: "PATCH", Pre: preT, Post: post})
	if d.Verdict != Confirmed || d.Rule != RuleStateAltered {
		t.Fatalf("real alteration masked: %+v", d)
	}
	// Read side-effect counters/timestamps are volatile.
	preV := snap(200, `{"id":"obj-1","body":"`+marker+`","hit_count":3,"last_seen_at":"t1"}`, marker)
	postV := snap(200, `{"id":"obj-1","body":"`+marker+`","hit_count":4,"last_seen_at":"t2"}`, marker)
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
		Method: "PATCH", Pre: preV, Post: postV})
	if d.Verdict != NotConfirmed {
		t.Fatalf("read side-effects confirmed: %+v", d)
	}
}

func TestWave28LiteralEscapeSpellings(t *testing.T) {
	// JS-style surrogate pair and \x UTF-8 byte escapes in
	// plain text spell the same private value.
	pv := []PrivateValue{{Field: "note", Value: "café-😀-private"}}
	for _, body := range []string{
		`note: caf\xc3\xa9-\ud83d\ude00-private`,
		`note: café-\U0001F600-private`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
			Replay: result(200, body)})
		if d.Verdict != Confirmed {
			t.Fatalf("escape spelling %q missed: %+v", body, d)
		}
	}
}

func TestWave28ExtractAcronymAndCoordinateFallthrough(t *testing.T) {
	got := ExtractPrivateValues(`{"SSNNumber":"078-05-1120","IBANNumber":"DE89370400440532013000","VINNumber":"1HGCM82633A004352"}`)
	fields := map[string]bool{}
	for _, pv := range got {
		fields[pv.Field] = true
	}
	for _, f := range []string{"SSNNumber", "IBANNumber", "VINNumber"} {
		if !fields[f] {
			t.Errorf("acronym field %s not extracted: %+v", f, got)
		}
	}
	// A coordinate-named field carrying a non-coordinate
	// private value must not swallow it.
	got = ExtractPrivateValues(`{"longDescription":"alice-private@lab.local"}`)
	if len(got) != 1 || got[0].Value != "alice-private@lab.local" {
		t.Fatalf("email under longDescription missed: %+v", got)
	}
	// But a coarse coordinate still never extracts via the
	// sensitive-field back door.
	got = ExtractPrivateValues(`{"lat":"123.4567","latitude":"12.3456"}`)
	if len(got) != 0 {
		t.Fatalf("coarse coordinate extracted: %+v", got)
	}
	// The coordinate name alone is not sensitivity.
	if got = ExtractPrivateValues(`{"latitude":"north-side"}`); len(got) != 0 {
		t.Fatalf("non-coordinate latitude extracted: %+v", got)
	}
	// Separator-spelled repeated-digit filler is a
	// placeholder, not a phone number.
	got = ExtractPrivateValues(`{"phone":"111-111-1111","mobile":"000 000 0000"}`)
	if len(got) != 0 {
		t.Fatalf("placeholder phone extracted: %+v", got)
	}
}

func TestWave28FieldStrippedEnvelopeAndNumericID(t *testing.T) {
	for _, tc := range []struct{ id, body string }{
		{"obj-1234", `{"data":{"id":"obj-1234","title":"hi"}}`},
		{"123456789", `{"id":123456789,"title":"hi"}`},
		{"1000000", `{"data":{"uuid":1000000,"title":"hi"}}`},
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", ObjectID: tc.id,
			Replay: result(200, tc.body)})
		if d.Verdict != Inconclusive || d.Class != ClassFieldStripped {
			t.Errorf("id %s body %s: got %+v", tc.id, tc.body, d)
		}
	}
	// A different envelope id is not the owner's object.
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", ObjectID: "obj-1234",
		Replay: result(200, `{"data":{"id":"obj-9999","title":"hi"}}`)})
	if d.Class == ClassFieldStripped {
		t.Fatalf("wrong object classed field-stripped: %+v", d)
	}
}
