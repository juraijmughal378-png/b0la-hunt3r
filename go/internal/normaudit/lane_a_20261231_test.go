package normaudit

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// Lane A adversarial hardening, 2026-12-31. Every refusal
// below is paired with a positive control that must pass.

const laneAMarker = "alice-private-note-xyz"

func laneACase() Case {
	return Case{
		ID: "lane-a", Method: "GET", Path: "/orders/101",
		Owner: "alice", Attacker: "bob",
		PrivatePaths:   []string{"$.note"},
		PrivateMarkers: []string{laneAMarker},
		OwnerResponse:  resp(`{"note":"alice-private-note-xyz"}`),
		AttackerResp:   resp(`{"note":"alice-private-note-xyz"}`),
	}
}

func laneABuild(t *testing.T, c Case) Row {
	t.Helper()
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return rep.Rows[0]
}

func laneAErr(t *testing.T, c Case) {
	t.Helper()
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
		t.Fatalf("expected Build error, case %+v", c)
	}
}

// --- ignore-rule matching ---

func TestLaneARuleMatchesTable(t *testing.T) {
	yes := [][2]string{
		{"$.note", "$.note"}, {"$.order", "$.order.note"},
		{"$.order.*", "$.order.note"}, {"$.order.*", "$.order[0]"},
		{"$.items[*].note", "$.items[10].note"},
		{"$.items[*].note", "$.items[0].note.deep"},
		{"$.items[*]", "$.items[3].anything"},
		{"$.a[*].b[*].c", "$.a[0].b[12].c"},
		{"$.items[*].*", "$.items[0].note"},
		{"$.items[*].b.*", "$.items[0].b.note"},
		{"$[*].*", "$[0].note"}, {"$[*].note", "$[2].note"},
		{"$", "$.anything"}, {"$.*", "$.anything"}, {"$[*]", "$[0]"},
		{"$.items[1].note", "$.items[1].note"},
	}
	for _, tc := range yes {
		if !ruleMatches(tc[0], tc[1]) {
			t.Errorf("ruleMatches(%q,%q)=false want true", tc[0], tc[1])
		}
	}
	no := [][2]string{
		{"$.note", "$.note2"}, {"$.note", "$.notes"},
		{"$.a1", "$.a10"}, {"$.items[1].note", "$.items[10].note"},
		{"$.items[*].note", "$.items[0].note2"},
		{"$.items[*].note", "$.items[0]"},
		{"$.item[*].x", "$.items[0].x"},
		{"$.a[*].b", "$.a[0].bc"}, {"$.a[*].b", "$.a.b"},
		{"$.a.*", "$.ab.c"}, {"$.a.b", "$.a.bc"},
		{"$[*].note", "$.note"}, {"$.a[*].*", "$.b[0].note"},
	}
	for _, tc := range no {
		if ruleMatches(tc[0], tc[1]) {
			t.Errorf("ruleMatches(%q,%q)=true want false", tc[0], tc[1])
		}
	}
}

func TestLaneAArrayWildcardSubtreeDangerous(t *testing.T) {
	c := laneACase()
	c.PrivatePaths = []string{"$.items[0].note"}
	c.OwnerResponse = resp(`{"items":[{"note":"alice-private-note-xyz","requestId":"r1"}]}`)
	c.AttackerResp = resp(`{"items":[{"note":"redacted","requestId":"r2"}]}`)
	c.IgnorePaths = []string{"$.items[*].*"}
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("[*].* verdict %s %+v", row.Verdict, row)
	}
	// Positive control: same shape, only a known-volatile
	// field differs and is ignored -> safe.
	c2 := laneACase()
	c2.OwnerResponse = resp(`{"note":"alice-private-note-xyz","items":[{"requestId":"r1"}]}`)
	c2.AttackerResp = resp(`{"note":"alice-private-note-xyz","items":[{"requestId":"r2"}]}`)
	c2.IgnorePaths = []string{"$.items[*].*"}
	if row := laneABuild(t, c2); row.Verdict != "safe_normalisation" {
		t.Fatalf("positive verdict %s %+v", row.Verdict, row)
	}
}

func TestLaneAValidJSONPathGrammar(t *testing.T) {
	good := []string{"$", "$.note", "$.a_b-c", "$.items[0].note",
		"$.items[*].note", "$.a.*", "$.*", "$[*]", "$[0].note",
		"$.a b", "$.caf\u00e9", "$.items[*].*"}
	for _, p := range good {
		if !validJSONPath(p, true) {
			t.Errorf("validJSONPath(%q,true)=false", p)
		}
	}
	bad := []string{"", "note", "$.", "$..a", "$.a..b", "$.a.",
		"$.a.*.b", "$.*.note", "$.a*", "$**", "$.a[*]x", "$.a[0]b",
		"$.a[0]]", "$.a]", "$.a[01].note", "$.a[].note", "$.a[-1]",
		"$.a[99999999999]", "$.a\"b", "$.a'b", "$.a\\b",
		"$.a\u202eb", "$.a\u2066b", "$.a\nb", "$a", "$.a[", "$.a[*"}
	for _, p := range bad {
		if validJSONPath(p, true) {
			t.Errorf("validJSONPath(%q,true)=true want false", p)
		}
	}
	// Wildcards refused where not allowed (private paths).
	for _, p := range []string{"$.*", "$.a.*", "$.items[*].note"} {
		if validJSONPath(p, false) {
			t.Errorf("validJSONPath(%q,false)=true", p)
		}
	}
	if !validJSONPath("$.items[1].note", false) {
		t.Fatal("concrete private path refused")
	}
	// Build-level: malformed ignore rule refused, good rule ok.
	c := laneACase()
	c.IgnorePaths = []string{"$.a.*.b"}
	laneAErr(t, c)
	c.IgnorePaths = []string{"$.a.*"}
	_ = laneABuild(t, c)
}

// --- private ancestor/descendant + absent ---

func TestLaneAPrivateAncestorDescendant(t *testing.T) {
	// Private parent, ignore child -> dangerous.
	c := laneACase()
	c.PrivatePaths = []string{"$.order"}
	c.OwnerResponse = resp(`{"order":{"note":"alice-private-note-xyz"}}`)
	c.AttackerResp = resp(`{"order":{"note":"x"}}`)
	c.IgnorePaths = []string{"$.order.note"}
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("parent-private verdict %s", row.Verdict)
	}
	// Sibling with shared prefix is NOT private: ignoring
	// $.note2 while $.note is private/same must not be
	// dangerous (risky: ignore-alone differing path).
	c2 := laneACase()
	c2.OwnerResponse = resp(`{"note":"alice-private-note-xyz","note2":"a"}`)
	c2.AttackerResp = resp(`{"note":"alice-private-note-xyz","note2":"b"}`)
	c2.IgnorePaths = []string{"$.note2"}
	if row := laneABuild(t, c2); row.Verdict != "risky_normalisation" {
		t.Fatalf("sibling verdict %s %+v", row.Verdict, row)
	}
	// Index prefix confusion: private [1], ignore [10] child.
	c3 := laneACase()
	c3.PrivatePaths = []string{"$.items[1].note"}
	c3.PrivateMarkers = nil
	items := func(note string) string {
		parts := make([]string, 11)
		for i := range parts {
			parts[i] = `{"note":"public"}`
		}
		parts[1] = `{"note":"` + note + `"}`
		return `{"items":[` + strings.Join(parts, ",") + `]}`
	}
	c3.OwnerResponse = resp(items("secret"))
	c3.AttackerResp = resp(items("secret"))
	c3.IgnorePaths = []string{"$.items[10].note"}
	if row := laneABuild(t, c3); row.Verdict == "dangerous_normalisation" {
		t.Fatalf("index-prefix verdict %s %+v", row.Verdict, row)
	}
	c3.IgnorePaths = []string{"$.items[*].note"}
	if row := laneABuild(t, c3); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("wildcard-index verdict %s", row.Verdict)
	}
}

func TestLaneAPrivateAbsent(t *testing.T) {
	// Absent private path covered by parent ignore -> dangerous.
	c := laneACase()
	c.OwnerResponse = resp(`{"id":1}`)
	c.AttackerResp = resp(`{"id":1}`)
	c.IgnorePaths = []string{"$.*"}
	_ = c
	c.IgnorePaths = []string{"$.note"}
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("absent+ignore verdict %s %+v", row.Verdict, row)
	}
	// Absent, no rule -> risky (unchecked), never safe.
	c.IgnorePaths = nil
	if row := laneABuild(t, c); row.Verdict != "risky_normalisation" {
		t.Fatalf("absent verdict %s", row.Verdict)
	}
	// Absent parent, ignore only a child -> risky not dangerous.
	c.PrivatePaths = []string{"$.order"}
	c.IgnorePaths = []string{"$.order.note"}
	if row := laneABuild(t, c); row.Verdict != "risky_normalisation" {
		t.Fatalf("absent-parent verdict %s %+v", row.Verdict, row)
	}
	// Positive: private present and same -> safe.
	if row := laneABuild(t, laneACase()); row.Verdict != "safe_normalisation" {
		t.Fatalf("positive verdict %s", row.Verdict)
	}
}

// --- marker-bearing paths ---

func TestLaneAMarkerInAttackerOrRepeatOnly(t *testing.T) {
	// Marker copied to a different attacker field, ignored:
	// dangerous even though owner has no such leaf.
	c := laneACase()
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz"}`)
	c.AttackerResp = resp(`{"note":"redacted","copied":"alice-private-note-xyz"}`)
	c.IgnorePaths = []string{"$.copied"}
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("attacker-marker verdict %s %+v", row.Verdict, row)
	}
	// Marker only in an owner repeat at an ignored path.
	c2 := laneACase()
	c2.OwnerResponse = resp(`{"note":"alice-private-note-xyz","extra":"public"}`)
	c2.OwnerRepeats = []Response{
		resp(`{"note":"alice-private-note-xyz","extra":"alice-private-note-xyz"}`),
		resp(`{"note":"alice-private-note-xyz","extra":"public"}`),
	}
	c2.AttackerResp = resp(`{"note":"alice-private-note-xyz","extra":"other"}`)
	c2.IgnorePaths = []string{"$.extra"}
	if row := laneABuild(t, c2); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("repeat-marker verdict %s %+v", row.Verdict, row)
	}
	// Positive: ignored differing field with no marker -> risky.
	c3 := laneACase()
	c3.OwnerResponse = resp(`{"note":"alice-private-note-xyz","banner":"a"}`)
	c3.AttackerResp = resp(`{"note":"alice-private-note-xyz","banner":"b"}`)
	c3.IgnorePaths = []string{"$.banner"}
	if row := laneABuild(t, c3); row.Verdict != "risky_normalisation" {
		t.Fatalf("positive verdict %s", row.Verdict)
	}
}

func TestLaneAMarkerEvasionsInLabelsAndValues(t *testing.T) {
	// Fullwidth marker in the case ID must be refused.
	c := laneACase()
	c.ID = "\uff41\uff4c\uff49\uff43\uff45-private-note-xyz"
	laneAErr(t, c)
	// Zero-width-split marker in ID: cleanLabel refuses anyway.
	c = laneACase()
	c.ID = "alice\u200b-private-note-xyz"
	laneAErr(t, c)
	// Ligature marker vs expanded label.
	c = laneACase()
	c.PrivateMarkers = []string{"\ufb01le-secret-123"}
	c.ID = "file-secret-123"
	laneAErr(t, c)
	// Zero-width inside the marker occurrence in a value:
	// ignoring that path is still dangerous.
	c = laneACase()
	c.PrivatePaths = nil
	c.OwnerResponse = resp("{\"note\":\"alice\u200b-private-note-xyz\"}")
	c.AttackerResp = resp(`{"note":"redacted"}`)
	c.IgnorePaths = []string{"$.note"}
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("zw-marker verdict %s %+v", row.Verdict, row)
	}
	// Case-variant marker occurrence.
	c.OwnerResponse = resp(`{"note":"ALICE-PRIVATE-NOTE-XYZ"}`)
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("case-marker verdict %s", row.Verdict)
	}
	// Positive: unrelated ID builds fine.
	c = laneACase()
	c.ID = "order-101-check"
	_ = laneABuild(t, c)
}

// --- learned variance ---

func TestLaneALearnedPrivateSoundingRisky(t *testing.T) {
	mk := func(field string) Case {
		c := laneACase()
		c.OwnerResponse = resp(fmt.Sprintf(
			`{"note":"alice-private-note-xyz",%q:"v1"}`, field))
		c.OwnerRepeats = []Response{
			resp(fmt.Sprintf(`{"note":"alice-private-note-xyz",%q:"v2"}`, field)),
			resp(fmt.Sprintf(`{"note":"alice-private-note-xyz",%q:"v3"}`, field)),
		}
		c.AttackerResp = resp(fmt.Sprintf(
			`{"note":"alice-private-note-xyz",%q:"v9"}`, field))
		return c
	}
	for _, field := range []string{"balance", "sessionId", "salary", "accountId"} {
		if row := laneABuild(t, mk(field)); row.Verdict != "risky_normalisation" {
			t.Errorf("learned %s verdict %s %+v", field, row.Verdict, row)
		}
	}
	// Positive controls: benign learned field -> safe.
	for _, field := range []string{"banner", "csrfToken", "requestId"} {
		if row := laneABuild(t, mk(field)); row.Verdict != "safe_normalisation" {
			t.Errorf("learned %s verdict %s %+v", field, row.Verdict, row)
		}
	}
}

func TestLaneAIgnorePlusSingleRepeatStillRisky(t *testing.T) {
	c := laneACase()
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","banner":"a"}`)
	c.OwnerRepeats = []Response{
		resp(`{"note":"alice-private-note-xyz","banner":"b"}`)}
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","banner":"c"}`)
	c.IgnorePaths = []string{"$.banner"}
	if row := laneABuild(t, c); row.Verdict != "risky_normalisation" {
		t.Fatalf("ignore+1repeat verdict %s %+v", row.Verdict, row)
	}
	// Positive: two corroborating repeats + ignore -> safe.
	c.OwnerRepeats = append(c.OwnerRepeats,
		resp(`{"note":"alice-private-note-xyz","banner":"d"}`))
	if row := laneABuild(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("ignore+2repeats verdict %s %+v", row.Verdict, row)
	}
}

func TestLaneARepeatStatusMismatchNotEvidence(t *testing.T) {
	c := laneACase()
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","banner":"a"}`)
	c.OwnerRepeats = []Response{
		{Status: 500, Body: `{"note":"alice-private-note-xyz","banner":"b"}`},
		{Status: 500, Body: `{"note":"alice-private-note-xyz","banner":"c"}`},
	}
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","banner":"d"}`)
	if row := laneABuild(t, c); row.Verdict != "risky_normalisation" {
		t.Fatalf("status-mismatch verdict %s %+v", row.Verdict, row)
	}
	// Positive: same-status repeats corroborate -> safe.
	c.OwnerRepeats[0].Status = 200
	c.OwnerRepeats[1].Status = 200
	if row := laneABuild(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("same-status verdict %s %+v", row.Verdict, row)
	}
	// Private value differing only in a mismatched repeat is
	// risky (unusable evidence), not learned-dangerous.
	c2 := laneACase()
	c2.OwnerRepeats = []Response{
		{Status: 500, Body: `{"note":"rotated"}`}}
	if row := laneABuild(t, c2); row.Verdict != "risky_normalisation" {
		t.Fatalf("mismatch-private verdict %s %+v", row.Verdict, row)
	}
	// Same-status repeat with rotated private value -> dangerous.
	c2.OwnerRepeats[0].Status = 200
	if row := laneABuild(t, c2); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("same-status-private verdict %s", row.Verdict)
	}
}

// --- identity echo ---

func TestLaneAIdentityEcho(t *testing.T) {
	// Echo on a declared private path -> dangerous.
	c := laneACase()
	c.PrivatePaths = []string{"$.viewer"}
	c.PrivateMarkers = nil
	c.OwnerResponse = resp(`{"viewer":"alice"}`)
	c.AttackerResp = resp(`{"viewer":"bob"}`)
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("private-echo verdict %s", row.Verdict)
	}
	// Positive: echo on a benign path -> safe.
	c.PrivatePaths = []string{"$.note"}
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","viewer":"alice"}`)
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","viewer":"bob"}`)
	c.PrivateMarkers = []string{laneAMarker}
	if row := laneABuild(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("echo verdict %s %+v", row.Verdict, row)
	}
	// Case-variant identity values are not echo.
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","viewer":"Alice"}`)
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","viewer":"Bob"}`)
	if row := laneABuild(t, c); row.Verdict != "unexplained_difference" {
		t.Fatalf("case-echo verdict %s", row.Verdict)
	}
	// Attacker-own echo on a private-sounding field -> safe
	// (per-identity scoping), malformed own record -> risky.
	c2 := laneACase()
	c2.OwnerResponse = resp(`{"note":"alice-private-note-xyz","email":"alice@x.test"}`)
	c2.AttackerResp = resp(`{"note":"alice-private-note-xyz","email":"bob@x.test"}`)
	own := resp(`{"note":"bob-note","email":"bob@x.test"}`)
	c2.AttackerOwn = &own
	if row := laneABuild(t, c2); row.Verdict != "safe_normalisation" {
		t.Fatalf("own-echo verdict %s %+v", row.Verdict, row)
	}
	bad := resp(`<html>not json</html>`)
	c2.AttackerOwn = &bad
	if row := laneABuild(t, c2); row.Verdict != "risky_normalisation" {
		t.Fatalf("bad-own verdict %s %+v", row.Verdict, row)
	}
}

// --- known-volatile naming ---

func TestLaneAKnownVolatileNaming(t *testing.T) {
	volatile := []string{"$.csrfToken", "$.CSRFToken", "$.csrf_token",
		"$.x-xsrf-token", "$.requestId", "$.order.requestId",
		"$.account.csrfToken", "$.createdAt", "$.updated_at",
		"$.eTag", "$.traceId", "$.antiforgeryToken",
		"$.verificationToken", "$.formToken", "$.nonce",
		"$.serverTime", "$.generatedAt"}
	for _, p := range volatile {
		if !knownVolatileName(p) {
			t.Errorf("knownVolatileName(%q)=false", p)
		}
	}
	// Build-level: csrfToken alone differing (no repeats)
	// is explained, even nested under order/account.
	for _, body := range []string{
		`{"note":"alice-private-note-xyz","csrfToken":"%s"}`,
		`{"note":"alice-private-note-xyz","order":{"requestId":"%s"}}`,
	} {
		c := laneACase()
		c.OwnerResponse = resp(fmt.Sprintf(body, "a1"))
		c.AttackerResp = resp(fmt.Sprintf(body, "b1"))
		if row := laneABuild(t, c); row.Verdict != "safe_normalisation" {
			t.Errorf("volatile body %s verdict %s %+v", body, row.Verdict, row)
		}
	}
	// Never volatile by name alone.
	for _, field := range []string{"accessToken", "sessionId",
		"secretNonce", "noteCreatedAt", "author", "shipping",
		"passwordTimestamp", "tokenTimestamp"} {
		c := laneACase()
		c.OwnerResponse = resp(fmt.Sprintf(
			`{"note":"alice-private-note-xyz",%q:"a1"}`, field))
		c.AttackerResp = resp(fmt.Sprintf(
			`{"note":"alice-private-note-xyz",%q:"b1"}`, field))
		if row := laneABuild(t, c); row.Verdict != "unexplained_difference" {
			t.Errorf("field %s verdict %s %+v", field, row.Verdict, row)
		}
	}
	// Known-volatile name on a declared private path -> dangerous.
	c := laneACase()
	c.PrivatePaths = []string{"$.csrfToken"}
	c.PrivateMarkers = nil
	c.OwnerResponse = resp(`{"csrfToken":"a1"}`)
	c.AttackerResp = resp(`{"csrfToken":"b1"}`)
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("private-volatile verdict %s", row.Verdict)
	}
}

// --- strict ParseInput: nulls, surrogates, duplicate keys ---

func laneAInputJSON() string {
	return `{"cases":[{"id":"c1","method":"GET","path":"/orders/101",` +
		`"owner":"alice","attacker":"bob","private_paths":["$.note"],` +
		`"owner_response":{"status":200,"body":"{\"note\":\"x\"}"},` +
		`"attacker_response":{"status":200,"body":"{\"note\":\"x\"}"}}]}`
}

func TestLaneAParseInputNulls(t *testing.T) {
	// Positive control first.
	if _, err := ParseInput([]byte(laneAInputJSON())); err != nil {
		t.Fatal(err)
	}
	// Optional pointer fields may be null.
	withNulls := strings.Replace(laneAInputJSON(), `"attacker_response"`,
		`"owner_repeat":null,"attacker_own_response":null,`+
			`"unauthenticated_response":null,"attacker_response"`, 1)
	in, err := ParseInput([]byte(withNulls))
	if err != nil {
		t.Fatalf("optional nulls refused: %v", err)
	}
	if _, err := Build(in, Options{}); err != nil {
		t.Fatal(err)
	}
	bad := []string{
		`null`,
		`{"cases":null}`,
		`{"cases":[null]}`,
		strings.Replace(laneAInputJSON(), `"id":"c1"`, `"id":null`, 1),
		strings.Replace(laneAInputJSON(), `"private_paths":["$.note"]`,
			`"private_paths":null`, 1),
		strings.Replace(laneAInputJSON(), `"private_paths":["$.note"]`,
			`"private_paths":[null]`, 1),
		strings.Replace(laneAInputJSON(),
			`"owner_response":{"status":200,"body":"{\"note\":\"x\"}"}`,
			`"owner_response":null`, 1),
		strings.Replace(laneAInputJSON(), `"status":200`, `"status":null`, 1),
		strings.Replace(laneAInputJSON(), `"body":"{\"note\":\"x\"}"`,
			`"body":null`, 1),
		strings.Replace(laneAInputJSON(), `"attacker_response"`,
			`"owner_repeats":[null],"attacker_response"`, 1),
		strings.Replace(laneAInputJSON(), `"attacker_response"`,
			`"owner_repeats":null,"attacker_response"`, 1),
	}
	for _, raw := range bad {
		if _, err := ParseInput([]byte(raw)); err == nil {
			t.Errorf("ParseInput accepted null form: %s", raw)
		}
	}
}

func TestLaneAParseInputSurrogatesAndKeys(t *testing.T) {
	// Lone surrogates refused anywhere in the outer JSON.
	for _, raw := range []string{
		strings.Replace(laneAInputJSON(), `"c1"`, `"\ud800"`, 1),
		strings.Replace(laneAInputJSON(), `"c1"`, `"\udc00"`, 1),
		strings.Replace(laneAInputJSON(), `"c1"`, `"a\ud83db"`, 1),
		strings.Replace(laneAInputJSON(), `"id"`, `"\ud800id"`, 1),
	} {
		if _, err := ParseInput([]byte(raw)); err == nil {
			t.Errorf("lone surrogate accepted: %s", raw)
		}
	}
	// Positive: valid surrogate pair and literal U+FFFD pass.
	for _, id := range []string{`"\ud83d\ude00"`, "\"\ufffd\""} {
		raw := strings.Replace(laneAInputJSON(), `"c1"`, id, 1)
		if _, err := ParseInput([]byte(raw)); err != nil {
			t.Errorf("valid id %s refused: %v", id, err)
		}
	}
	// Duplicate / case-variant / folded keys refused.
	for _, raw := range []string{
		`{"cases":[],"cases":[]}`,
		`{"Cases":[]}`,
		`{"cases":[],"CASES":[]}`,
		"{\"cases\":[],\"cases.\":[]}",
		"{\"cases\":[],\"ca\u200bses\":[]}",
		"{\"cases\":[],\"\uff43ases\":[]}",
		strings.Replace(laneAInputJSON(), `"id":"c1"`,
			`"id":"c1","ID":"c2"`, 1),
		strings.Replace(laneAInputJSON(), `"status":200`,
			`"status":200,"status":201`, 1),
	} {
		if _, err := ParseInput([]byte(raw)); err == nil {
			t.Errorf("ambiguous keys accepted: %s", raw)
		}
	}
	// Trailing data, BOM, float status, unknown nested field.
	for _, raw := range []string{
		laneAInputJSON() + ` {}`,
		"\ufeff" + laneAInputJSON(),
		strings.Replace(laneAInputJSON(), `"status":200`, `"status":200.0`, 1),
		strings.Replace(laneAInputJSON(), `"status":200`,
			`"status":200,"bogus":1`, 1),
		`[]`, `"cases"`, `42`,
	} {
		if _, err := ParseInput([]byte(raw)); err == nil {
			t.Errorf("bad shape accepted: %q", raw)
		}
	}
}

func TestLaneABodyStrictness(t *testing.T) {
	// Lone surrogate inside the recorded body -> inconclusive.
	c := laneACase()
	c.OwnerResponse = resp("{\"note\":\"\\ud800\"}")
	if row := laneABuild(t, c); row.Verdict != "inconclusive" {
		t.Fatalf("body surrogate verdict %s", row.Verdict)
	}
	// Positive: valid pair in body.
	c.OwnerResponse = resp("{\"note\":\"alice-private-note-xyz\\ud83d\\ude00\"}")
	c.AttackerResp = resp("{\"note\":\"alice-private-note-xyz\\ud83d\\ude00\"}")
	if row := laneABuild(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("body pair verdict %s %+v", row.Verdict, row)
	}
	// Duplicate keys via unicode escape -> inconclusive.
	c = laneACase()
	c.OwnerResponse = resp(`{"note":"a","note":"b"}`)
	if row := laneABuild(t, c); row.Verdict != "inconclusive" {
		t.Fatalf("dup-escape verdict %s", row.Verdict)
	}
	// Case-variant body keys are distinct fields; the
	// marker-bearing one ignored -> dangerous.
	c = laneACase()
	c.OwnerResponse = resp(`{"note":"public","Note":"alice-private-note-xyz"}`)
	c.AttackerResp = resp(`{"note":"public","Note":"redacted"}`)
	c.IgnorePaths = []string{"$.Note"}
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("case-variant body verdict %s %+v", row.Verdict, row)
	}
	// Type/null/missing distinctions stay visible.
	c = laneACase()
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","v":null}`)
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz"}`)
	if row := laneABuild(t, c); row.Verdict != "unexplained_difference" {
		t.Fatalf("null-vs-missing verdict %s", row.Verdict)
	}
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","v":"null"}`)
	if row := laneABuild(t, c); row.Verdict != "unexplained_difference" {
		t.Fatalf("null-vs-string verdict %s", row.Verdict)
	}
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","v":null}`)
	if row := laneABuild(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("null-same verdict %s", row.Verdict)
	}
	// Root scalar / root array bodies.
	c = laneACase()
	c.PrivatePaths = []string{"$"}
	c.PrivateMarkers = nil
	c.OwnerResponse = resp(`"owner-secret"`)
	c.AttackerResp = resp(`"attacker-view"`)
	c.IgnorePaths = []string{"$"}
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("root-scalar verdict %s %+v", row.Verdict, row)
	}
}

// --- strict ParseReport: forged counts/gates/reasons ---

func laneAValidReport(t *testing.T) Report {
	t.Helper()
	rep, err := Build(Input{Cases: []Case{baseCase()}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func laneAParseMutated(t *testing.T, rep Report) error {
	t.Helper()
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParseReport(raw)
	return err
}

func TestLaneAParseReportForged(t *testing.T) {
	// Positive controls: plain, gate-tripped, dangerous,
	// inconclusive reports all round-trip.
	if err := laneAParseMutated(t, laneAValidReport(t)); err != nil {
		t.Fatal(err)
	}
	dc := laneACase()
	dc.IgnorePaths = []string{"$.note"}
	dc.AttackerResp = resp(`{"note":"redacted"}`)
	drep, err := Build(Input{Cases: []Case{dc}},
		Options{FailOnDangerous: true, MaxSet: true, MaxDangerous: 0})
	if err != nil {
		t.Fatal(err)
	}
	if err := laneAParseMutated(t, drep); err != nil {
		t.Fatalf("dangerous+gate report refused: %v", err)
	}
	ic := laneACase()
	ic.AttackerResp = resp(`<html>x</html>`)
	irep, err := Build(Input{Cases: []Case{ic}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := laneAParseMutated(t, irep); err != nil {
		t.Fatalf("inconclusive report refused: %v", err)
	}

	mutations := map[string]func(*Report){
		"reason not matching verdict": func(r *Report) {
			r.Rows[0].Reason = "normalisation would strip declared private path(s) or marker-bearing path(s); a leak there would be normalised away (false negative)"
		},
		"forged reason": func(r *Report) { r.Rows[0].Reason = "leak confirmed" },
		"empty reason":  func(r *Report) { r.Rows[0].Reason = "" },
		"gate reason forged": func(r *Report) {
			r.Gate = Gate{Tripped: true, Reasons: []string{"trust me"}}
		},
		"gate reason contradicts counts": func(r *Report) {
			r.Gate = Gate{Tripped: true,
				Reasons: []string{"dangerous_normalisation present"}}
		},
		"gate max mismatch": func(r *Report) {
			r.Gate = Gate{Tripped: true, Reasons: []string{
				"dangerous_normalisation 3 exceeds max 0"}}
		},
		"gate duplicate reasons": func(r *Report) {
			r.Gate = Gate{Tripped: true, Reasons: []string{
				"unexplained_difference present",
				"unexplained_difference present"}}
		},
		"gate unsorted reasons": func(r *Report) {
			r.Gate = Gate{Tripped: true, Reasons: []string{
				"unexplained_difference present",
				"dangerous_normalisation 1 exceeds max 0"}}
			r.Dangerous = 1
		},
		"counts forged": func(r *Report) { r.Safe = 1 },
		"total forged":  func(r *Report) { r.Total = 2 },
		"safe verdict with risky paths": func(r *Report) {
			r.Rows[0].Verdict = "safe_normalisation"
			r.Rows[0].RiskyPaths = []string{"$.banner"}
			r.Unexplained, r.Safe = 0, 1
		},
		"risky verdict without risky paths": func(r *Report) {
			r.Rows[0].Verdict = "risky_normalisation"
			r.Unexplained, r.Risky = 0, 1
		},
		"unexplained verdict with zero unexplained": func(r *Report) {
			r.Rows[0].ExplainedSafe = r.Rows[0].DifferingPaths
			r.Rows[0].Unexplained = 0
			r.Rows[0].SimilarityAfter = 100
		},
		"differing exceeds leaf": func(r *Report) {
			r.Rows[0].LeafPaths = 1
		},
		"negative learned": func(r *Report) { r.Rows[0].LearnedVolatile = -1 },
		"learned exceeds differing": func(r *Report) {
			r.Rows[0].LearnedVolatile = r.Rows[0].DifferingPaths + 1
		},
		"negative ignored": func(r *Report) { r.Rows[0].Ignored = -2 },
		"repeats too many": func(r *Report) { r.Rows[0].Repeats = 17 },
		"repeats negative": func(r *Report) { r.Rows[0].Repeats = -1 },
		"private checked too many": func(r *Report) {
			r.Rows[0].PrivatePathsCheckd = 257
		},
		"similarity before inconsistent": func(r *Report) {
			r.Rows[0].SimilarityBefore = 0
		},
		"similarity after inconsistent": func(r *Report) {
			r.Rows[0].SimilarityAfter = 100 // unexplained > 0
		},
		"similarity precision": func(r *Report) {
			r.Rows[0].SimilarityBefore = 33.333
		},
		"method forged": func(r *Report) { r.Rows[0].Method = "TRACE" },
		"path with query": func(r *Report) {
			r.Rows[0].Path = "/orders/101?token=abc"
		},
		"owner equals attacker": func(r *Report) {
			r.Rows[0].Attacker = r.Rows[0].Owner
		},
		"dangerous paths unsorted": func(r *Report) {
			r.Rows[0].Verdict = "dangerous_normalisation"
			r.Rows[0].DangerousPaths = []string{"$.z", "$.a"}
			r.Unexplained, r.Dangerous = 0, 1
		},
		"dangerous paths duplicate": func(r *Report) {
			r.Rows[0].Verdict = "dangerous_normalisation"
			r.Rows[0].DangerousPaths = []string{"$.a", "$.a"}
			r.Unexplained, r.Dangerous = 0, 1
		},
		"dangerous path invalid": func(r *Report) {
			r.Rows[0].Verdict = "dangerous_normalisation"
			r.Rows[0].DangerousPaths = []string{"$.a.*.b"}
			r.Unexplained, r.Dangerous = 0, 1
		},
		"stale rules duplicate": func(r *Report) {
			r.Rows[0].StaleIgnoreRules = []string{"$.nope", "$.nope"}
		},
		"null dangerous paths": func(r *Report) {
			r.Rows[0].DangerousPaths = nil
		},
		"null gate reasons": func(r *Report) { r.Gate.Reasons = nil },
		"null rows":         func(r *Report) { r.Rows = nil },
		"index forged":      func(r *Report) { r.Rows[0].Index = 5 },
	}
	for name, mutate := range mutations {
		rep := laneAValidReport(t)
		mutate(&rep)
		if err := laneAParseMutated(t, rep); err == nil {
			t.Errorf("forged report accepted: %s", name)
		}
	}
	// Duplicate row IDs across two rows.
	two, err := Build(Input{Cases: []Case{laneACase(), func() Case {
		c := laneACase()
		c.ID = "other"
		return c
	}()}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	two.Rows[1].ID = two.Rows[0].ID
	if err := laneAParseMutated(t, two); err == nil {
		t.Error("duplicate row IDs accepted")
	}
	// Raw-level: null reason, surrogate reason, duplicate key.
	raw, _ := json.Marshal(laneAValidReport(t))
	reasonRe := regexp.MustCompile(`"reason":"[^"]*"`)
	for name, mutated := range map[string][]byte{
		"null reason":      reasonRe.ReplaceAll(raw, []byte(`"reason":null`)),
		"surrogate reason": reasonRe.ReplaceAll(raw, []byte(`"reason":"\ud800"`)),
		"duplicate key":    append([]byte(`{"total_cases":1,`), raw[1:]...),
		"case-variant key": []byte(strings.Replace(string(raw),
			`"total_cases"`, `"Total_Cases"`, 1)),
		"null report": []byte(`null`),
	} {
		if _, err := ParseReport(mutated); err == nil {
			t.Errorf("raw forged report accepted: %s", name)
		}
	}
}

// --- render safety ---

func TestLaneARenderSafety(t *testing.T) {
	// Forged report fields cannot inject terminal controls.
	rep := laneAValidReport(t)
	rep.Rows[0].ID = "x\x1b[31mRED\nFAKE LINE"
	rep.Rows[0].Method = "GET\x1b[2J"
	rep.Rows[0].Verdict = "safe\x07"
	rep.Rows[0].Reason = "ok\u202eevil\u2066"
	rep.Gate = Gate{Tripped: true, Reasons: []string{"a\x1b[31mb\nc"}}
	text := RenderText(rep)
	for _, bad := range []string{"\x1b", "\x07", "\u202e", "\u2066"} {
		if strings.Contains(text, bad) {
			t.Errorf("render contains control %q", bad)
		}
	}
	if strings.Contains(text, "\nFAKE LINE") {
		t.Error("render allowed line injection via ID")
	}
	// Marker used as a JSON key must not leak via paths.
	c := laneACase()
	c.PrivatePaths = nil
	c.OwnerResponse = resp(`{"alice-private-note-xyz":{"v":1}}`)
	c.AttackerResp = resp(`{"alice-private-note-xyz":{"v":2}}`)
	c.IgnorePaths = []string{"$.*"}
	rep2, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Rows[0].Verdict != "dangerous_normalisation" {
		t.Fatalf("marker-key verdict %s", rep2.Rows[0].Verdict)
	}
	raw, _ := json.Marshal(rep2)
	if strings.Contains(string(raw), laneAMarker) ||
		strings.Contains(RenderText(rep2), laneAMarker) {
		t.Fatal("marker leaked via leaf path")
	}
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("redacted report refused: %v", err)
	}
	// Very long leaf key: path redacted and bounded.
	longKey := strings.Repeat("k", 2000)
	c2 := laneACase()
	c2.OwnerResponse = resp(fmt.Sprintf(
		`{"note":"alice-private-note-xyz",%q:1}`, longKey))
	c2.AttackerResp = resp(fmt.Sprintf(
		`{"note":"alice-private-note-xyz",%q:2}`, longKey))
	c2.IgnorePaths = []string{"$.*"}
	row := laneABuild(t, c2)
	for _, p := range append(row.DangerousPaths, row.RiskyPaths...) {
		if len(p) > 64 {
			t.Errorf("unbounded path in report: %d chars", len(p))
		}
	}
	// Key with newline/quote: redacted, render has no raw key.
	c3 := laneACase()
	c3.OwnerResponse = resp("{\"note\":\"alice-private-note-xyz\",\"a\\nb\":1}")
	c3.AttackerResp = resp("{\"note\":\"alice-private-note-xyz\",\"a\\nb\":2}")
	c3.IgnorePaths = []string{"$.*"}
	rep3, err := Build(Input{Cases: []Case{c3}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(RenderText(rep3), "a\nb") {
		t.Fatal("control key leaked into render")
	}
	// Positive: ordinary dangerous path is shown verbatim.
	dc := laneACase()
	dc.IgnorePaths = []string{"$.note"}
	dc.AttackerResp = resp(`{"note":"redacted"}`)
	drep, err := Build(Input{Cases: []Case{dc}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(RenderText(drep), "$.note") {
		t.Fatal("ordinary dangerous path not rendered")
	}
	// Query token in recorded path is scrubbed from render.
	qc := laneACase()
	qc.Path = "/orders/101?token=supersecretvalue"
	qrep, err := Build(Input{Cases: []Case{qc}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(RenderText(qrep), "supersecretvalue") {
		t.Fatal("query token leaked into render")
	}
}

// --- bounds and validation ---

func TestLaneABounds(t *testing.T) {
	// Repeats: 16 ok, 17 refused.
	c := laneACase()
	for i := 0; i < 16; i++ {
		c.OwnerRepeats = append(c.OwnerRepeats, resp(`{"note":"alice-private-note-xyz"}`))
	}
	_ = laneABuild(t, c)
	c.OwnerRepeats = append(c.OwnerRepeats, resp(`{"note":"alice-private-note-xyz"}`))
	laneAErr(t, c)
	// Private paths: 256 ok (risky absent), 257 refused.
	c = laneACase()
	for i := 0; i < 255; i++ {
		c.PrivatePaths = append(c.PrivatePaths, fmt.Sprintf("$.p%d", i))
	}
	_ = laneABuild(t, c)
	c.PrivatePaths = append(c.PrivatePaths, "$.one.more")
	laneAErr(t, c)
	// Markers: 64 ok, 65 refused.
	c = laneACase()
	c.PrivateMarkers = nil
	for i := 0; i < 64; i++ {
		c.PrivateMarkers = append(c.PrivateMarkers,
			fmt.Sprintf("marker-value-%d-xyz", i))
	}
	_ = laneABuild(t, c)
	c.PrivateMarkers = append(c.PrivateMarkers, "marker-value-64-xyz")
	laneAErr(t, c)
	// Cases: 0 and MaxCases+1 refused.
	if _, err := Build(Input{}, Options{}); err == nil {
		t.Fatal("zero cases accepted")
	}
	if _, err := Build(Input{Cases: make([]Case, MaxCases+1)},
		Options{}); err == nil {
		t.Fatal("too many cases accepted")
	}
	// Status bounds.
	for _, st := range []int{99, 600, 0, -1} {
		c = laneACase()
		c.OwnerResponse.Status = st
		laneAErr(t, c)
	}
	for _, st := range []int{100, 599} {
		c = laneACase()
		c.OwnerResponse.Status = st
		c.AttackerResp.Status = st
		_ = laneABuild(t, c)
	}
	// Method allowlist.
	c = laneACase()
	c.Method = "TRACE"
	laneAErr(t, c)
	c.Method = "options"
	if row := laneABuild(t, c); row.Method != "OPTIONS" {
		t.Fatalf("method normalisation %s", row.Method)
	}
	// Label bounds and shape.
	c = laneACase()
	c.ID = strings.Repeat("i", 513)
	laneAErr(t, c)
	c.ID = strings.Repeat("i", 512)
	_ = laneABuild(t, c)
	for _, id := range []string{"", " ", " c1", "c1 ", "a\u2066b",
		"a\u061cb", "a\x1bb"} {
		c = laneACase()
		c.ID = id
		laneAErr(t, c)
	}
	// Weak markers refused, real one ok.
	for _, m := range []string{"abc", "aaaa", "abab", "a b", "abc."} {
		c = laneACase()
		c.PrivateMarkers = []string{m}
		laneAErr(t, c)
	}
	// Body size: exactly maxBody ok, one byte over refused.
	prefix := `{"note":"`
	suffix := `"}`
	pad := maxBody - len(prefix) - len(suffix)
	body := prefix + strings.Repeat("x", pad) + suffix
	c = laneACase()
	c.OwnerResponse = resp(body)
	c.AttackerResp = resp(body)
	_ = laneABuild(t, c)
	c.OwnerResponse = resp(body + " ")
	laneAErr(t, c)
	// Deep nesting -> inconclusive, shallow -> safe.
	deep := strings.Repeat("[", 80) + "1" + strings.Repeat("]", 80)
	c = laneACase()
	c.OwnerResponse = resp(deep)
	c.AttackerResp = resp(deep)
	if row := laneABuild(t, c); row.Verdict != "inconclusive" {
		t.Fatalf("deep verdict %s", row.Verdict)
	}
	shallow := strings.Repeat("[", 10) + "1" + strings.Repeat("]", 10)
	c.OwnerResponse = resp(shallow)
	c.AttackerResp = resp(shallow)
	c.PrivatePaths = []string{"$"}
	c.PrivateMarkers = nil
	if row := laneABuild(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("shallow verdict %s %+v", row.Verdict, row)
	}
	// Options: negative max refused when set.
	if _, err := Build(Input{Cases: []Case{laneACase()}},
		Options{MaxSet: true, MaxDangerous: -1}); err == nil {
		t.Fatal("negative max accepted")
	}
}

func TestLaneAIdentityAndPathValidation(t *testing.T) {
	// Owner/attacker fold-equal refused (case, fullwidth, dot).
	for _, atk := range []string{"ALICE", "\uff41lice", "alice."} {
		c := laneACase()
		c.Attacker = atk
		laneAErr(t, c)
	}
	// Duplicate case IDs under fold refused.
	a, b := laneACase(), laneACase()
	b.ID = "LANE-A"
	if _, err := Build(Input{Cases: []Case{a, b}}, Options{}); err == nil {
		t.Fatal("fold-duplicate IDs accepted")
	}
	b.ID = "lane-b"
	if _, err := Build(Input{Cases: []Case{a, b}}, Options{}); err != nil {
		t.Fatal(err)
	}
	// Request path shape.
	for _, p := range []string{"orders/101", "//evil.test/x",
		"/orders\\101", "/orders/ 101", ""} {
		c := laneACase()
		c.Path = p
		laneAErr(t, c)
	}
	c := laneACase()
	c.Path = "/orders/101"
	_ = laneABuild(t, c)
	// Stale rules deduplicated.
	c = laneACase()
	c.IgnorePaths = []string{"$.nope", "$.nope"}
	row := laneABuild(t, c)
	if len(row.StaleIgnoreRules) != 1 {
		t.Fatalf("stale dedup %v", row.StaleIgnoreRules)
	}
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := laneAParseMutated(t, rep); err != nil {
		t.Fatal(err)
	}
}

func TestLaneABroadRules(t *testing.T) {
	for _, rule := range []string{"$", "$.*", "$[*]"} {
		c := laneACase()
		c.IgnorePaths = []string{rule}
		if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
			t.Errorf("broad %q verdict %s", rule, row.Verdict)
		}
	}
	// $[*].* on a root object matches nothing: stale, and
	// the differing private note stays unexplained.
	c := laneACase()
	c.AttackerResp = resp(`{"note":"redacted"}`)
	c.IgnorePaths = []string{"$[*].*"}
	row := laneABuild(t, c)
	if row.Verdict != "unexplained_difference" ||
		len(row.StaleIgnoreRules) != 1 {
		t.Fatalf("$[*].* object verdict %s %+v", row.Verdict, row)
	}
}

// --- fuzz invariants ---

func FuzzLaneAParseReportRoundTrip(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"schema_version":1}`))
	// Seed with a real report so mutations reach the
	// deep validation, not just the schema check.
	if rep, err := Build(Input{Cases: []Case{baseCase()}},
		Options{FailOnUnexplained: true}); err == nil {
		if raw, err := json.Marshal(rep); err == nil {
			f.Add(raw)
		}
	}
	dc := laneACase()
	dc.IgnorePaths = []string{"$.note"}
	dc.AttackerResp = resp(`{"note":"redacted"}`)
	if rep, err := Build(Input{Cases: []Case{dc}},
		Options{FailOnDangerous: true, MaxSet: true}); err == nil {
		if raw, err := json.Marshal(rep); err == nil {
			f.Add(raw)
		}
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		rep, err := ParseReport(raw)
		if err != nil {
			return
		}
		out, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseReport(out); err != nil {
			t.Fatalf("round-trip refused: %v", err)
		}
		text := RenderText(rep)
		if strings.Contains(text, "\x1b") {
			t.Fatal("render contains ESC")
		}
	})
}

func FuzzLaneABuildInvariants(f *testing.F) {
	f.Add([]byte(laneAInputJSON()))
	f.Add([]byte(`{"cases":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		in, err := ParseInput(raw)
		if err != nil {
			return
		}
		rep, err := Build(in, Options{FailOnDangerous: true})
		if err != nil {
			return
		}
		out, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseReport(out); err != nil {
			t.Fatalf("built report refused by ParseReport: %v\n%s", err, out)
		}
		for _, r := range rep.Rows {
			if r.DifferingPaths != r.ExplainedSafe+r.Unexplained {
				t.Fatalf("arithmetic broken: %+v", r)
			}
		}
	})
}

// --- Lane A wave 2 ---

func TestLaneANumericIdentityEcho(t *testing.T) {
	c := laneACase()
	c.Owner, c.Attacker = "101", "202"
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","ownerId":101}`)
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","ownerId":202}`)
	if row := laneABuild(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("numeric echo verdict %s %+v", row.Verdict, row)
	}
	// Positive refusal: numeric value not matching the
	// attacker label is not echo.
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","ownerId":999}`)
	if row := laneABuild(t, c); row.Verdict != "unexplained_difference" {
		t.Fatalf("numeric non-echo verdict %s", row.Verdict)
	}
	// Declared private numeric echo -> dangerous.
	c.PrivatePaths = []string{"$.ownerId"}
	c.PrivateMarkers = nil
	c.AttackerResp = resp(`{"note":"x","ownerId":202}`)
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("private numeric echo verdict %s", row.Verdict)
	}
}

func TestLaneAVolatileNameVariants(t *testing.T) {
	for _, field := range []string{"x-request-id", "request-id",
		"x-correlation-id", "trace-id", "server-time",
		"anti-forgery", "expiresAt", "issued_at"} {
		c := laneACase()
		c.OwnerResponse = resp(fmt.Sprintf(
			`{"note":"alice-private-note-xyz",%q:"a1"}`, field))
		c.AttackerResp = resp(fmt.Sprintf(
			`{"note":"alice-private-note-xyz",%q:"b1"}`, field))
		if row := laneABuild(t, c); row.Verdict != "safe_normalisation" {
			t.Errorf("volatile %s verdict %s %+v", field, row.Verdict, row)
		}
	}
	// Private-sounding stems stay unexplained.
	for _, field := range []string{"secretExpiresAt", "sessionExpiresAt"} {
		c := laneACase()
		c.OwnerResponse = resp(fmt.Sprintf(
			`{"note":"alice-private-note-xyz",%q:"a1"}`, field))
		c.AttackerResp = resp(fmt.Sprintf(
			`{"note":"alice-private-note-xyz",%q:"b1"}`, field))
		if row := laneABuild(t, c); row.Verdict != "unexplained_difference" {
			t.Errorf("private volatile %s verdict %s", field, row.Verdict)
		}
	}
}

func TestLaneASamePrivateSoundingStrippedRisky(t *testing.T) {
	// Ignoring a same-valued balance: records agree, but
	// the rule would hide a future leak -> risky.
	c := laneACase()
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","balance":500}`)
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","balance":500}`)
	c.IgnorePaths = []string{"$.balance"}
	if row := laneABuild(t, c); row.Verdict != "risky_normalisation" {
		t.Fatalf("ignore same balance verdict %s %+v", row.Verdict, row)
	}
	// Learned variance stripping a same-valued balance.
	c.IgnorePaths = nil
	c.OwnerRepeats = []Response{
		resp(`{"note":"alice-private-note-xyz","balance":501}`),
		resp(`{"note":"alice-private-note-xyz","balance":502}`),
	}
	if row := laneABuild(t, c); row.Verdict != "risky_normalisation" {
		t.Fatalf("learned same balance verdict %s %+v", row.Verdict, row)
	}
	// Positive controls: benign same field ignored/learned.
	c2 := laneACase()
	c2.OwnerResponse = resp(`{"note":"alice-private-note-xyz","banner":"sale"}`)
	c2.AttackerResp = resp(`{"note":"alice-private-note-xyz","banner":"sale"}`)
	c2.IgnorePaths = []string{"$.banner"}
	if row := laneABuild(t, c2); row.Verdict != "safe_normalisation" {
		t.Fatalf("ignore same banner verdict %s", row.Verdict)
	}
	c2.IgnorePaths = []string{"$.csrfToken"}
	c2.OwnerResponse = resp(`{"note":"alice-private-note-xyz","csrfToken":"a1"}`)
	c2.AttackerResp = resp(`{"note":"alice-private-note-xyz","csrfToken":"a1"}`)
	if row := laneABuild(t, c2); row.Verdict != "safe_normalisation" {
		t.Fatalf("ignore same csrf verdict %s", row.Verdict)
	}
}

func TestLaneAUnauthenticatedRecord(t *testing.T) {
	// Marker in the unauthenticated record at an ignored
	// path -> dangerous.
	c := laneACase()
	c.PrivatePaths = nil
	c.OwnerResponse = resp(`{"note":"public","extra":"public"}`)
	c.AttackerResp = resp(`{"note":"public","extra":"other"}`)
	unauth := resp(`{"extra":"alice-private-note-xyz"}`)
	c.Unauthenticated = &unauth
	c.IgnorePaths = []string{"$.extra"}
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("unauth marker verdict %s %+v", row.Verdict, row)
	}
	// Malformed unauthenticated record -> risky, not ignored.
	c2 := laneACase()
	bad := resp(`<html>login</html>`)
	c2.Unauthenticated = &bad
	if row := laneABuild(t, c2); row.Verdict != "risky_normalisation" {
		t.Fatalf("bad unauth verdict %s %+v", row.Verdict, row)
	}
	// Positive: valid unauthenticated record, no marker.
	good := resp(`{"note":"redacted"}`)
	c2.Unauthenticated = &good
	if row := laneABuild(t, c2); row.Verdict != "safe_normalisation" {
		t.Fatalf("good unauth verdict %s %+v", row.Verdict, row)
	}
}

func TestLaneADangerousRuleWithBadBody(t *testing.T) {
	// A rule stripping a declared private path is
	// dangerous on its face even if a body is not JSON.
	for _, rule := range []string{"$.note", "$.*", "$", "$.order.note"} {
		c := laneACase()
		if rule == "$.order.note" {
			c.PrivatePaths = []string{"$.order"}
		}
		c.AttackerResp = resp(`<html>error</html>`)
		c.IgnorePaths = []string{rule}
		rep, err := Build(Input{Cases: []Case{c}}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Rows[0].Verdict != "dangerous_normalisation" {
			t.Errorf("bad body + rule %q verdict %s", rule, rep.Rows[0].Verdict)
		}
		if err := laneAParseMutated(t, rep); err != nil {
			t.Errorf("bad body + rule %q report refused: %v", rule, err)
		}
	}
	// Positive control: benign rule + bad body -> inconclusive.
	c := laneACase()
	c.AttackerResp = resp(`<html>error</html>`)
	c.IgnorePaths = []string{"$.banner"}
	if row := laneABuild(t, c); row.Verdict != "inconclusive" {
		t.Fatalf("bad body benign rule verdict %s", row.Verdict)
	}
}

func TestLaneAContainerAndNumberShapes(t *testing.T) {
	c := laneACase()
	c.PrivatePaths = []string{"$.a"}
	c.PrivateMarkers = nil
	c.OwnerResponse = resp(`{"a":{}}`)
	c.AttackerResp = resp(`{"a":[]}`)
	if row := laneABuild(t, c); row.Verdict != "unexplained_difference" {
		t.Fatalf("empty container verdict %s", row.Verdict)
	}
	c.IgnorePaths = []string{"$.a"}
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("empty container ignore verdict %s", row.Verdict)
	}
	// Number literal form matters: 1 vs 1.0 differs.
	c2 := laneACase()
	c2.OwnerResponse = resp(`{"note":"alice-private-note-xyz","v":1}`)
	c2.AttackerResp = resp(`{"note":"alice-private-note-xyz","v":1.0}`)
	if row := laneABuild(t, c2); row.Verdict != "unexplained_difference" {
		t.Fatalf("number form verdict %s", row.Verdict)
	}
	c2.AttackerResp = resp(`{"note":"alice-private-note-xyz","v":1}`)
	if row := laneABuild(t, c2); row.Verdict != "safe_normalisation" {
		t.Fatalf("number same verdict %s", row.Verdict)
	}
	// Private path present only in attacker record.
	c3 := laneACase()
	c3.OwnerResponse = resp(`{"id":1}`)
	c3.AttackerResp = resp(`{"id":1,"note":"alice-private-note-xyz"}`)
	c3.IgnorePaths = []string{"$.note"}
	if row := laneABuild(t, c3); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("attacker-only private verdict %s", row.Verdict)
	}
}

// Deterministic mechanism matrix: every combination of
// differing field kind and stripping mechanism must
// produce a report ParseReport accepts, with no marker
// in the rendered text.
func TestLaneAMechanismMatrixInvariants(t *testing.T) {
	fields := []string{"banner", "balance", "csrfToken", "note", "viewer"}
	for _, field := range fields {
		for _, mech := range []string{"none", "ignore", "learn1", "learn2", "echo"} {
			c := laneACase()
			ownerVal, atkVal := "owner-val", "attacker-val"
			if field == "note" {
				ownerVal = laneAMarker
			}
			if mech == "echo" {
				ownerVal, atkVal = "alice", "bob"
			}
			mk := func(v string) string {
				return fmt.Sprintf(`{"note":"alice-private-note-xyz",%q:%q}`,
					field, v)
			}
			if field == "note" {
				mk = func(v string) string {
					return fmt.Sprintf(`{"note":%q}`, v)
				}
			}
			c.OwnerResponse = resp(mk(ownerVal))
			c.AttackerResp = resp(mk(atkVal))
			switch mech {
			case "ignore":
				c.IgnorePaths = []string{"$." + field}
			case "learn1":
				c.OwnerRepeats = []Response{resp(mk("repeat-1"))}
			case "learn2":
				c.OwnerRepeats = []Response{
					resp(mk("repeat-1")), resp(mk("repeat-2"))}
			}
			rep, err := Build(Input{Cases: []Case{c}},
				Options{FailOnDangerous: true, FailOnRisky: true})
			if err != nil {
				t.Fatalf("%s/%s: %v", field, mech, err)
			}
			if err := laneAParseMutated(t, rep); err != nil {
				t.Fatalf("%s/%s round-trip: %v row=%+v",
					field, mech, err, rep.Rows[0])
			}
			if strings.Contains(RenderText(rep), laneAMarker) {
				t.Fatalf("%s/%s marker leaked", field, mech)
			}
			// The private note must never be explained away.
			if field == "note" && mech != "none" && mech != "echo" &&
				rep.Rows[0].Verdict != "dangerous_normalisation" {
				t.Fatalf("note/%s verdict %s", mech, rep.Rows[0].Verdict)
			}
		}
	}
}

func BenchmarkLaneAManyLeaves(b *testing.B) {
	var sb strings.Builder
	sb.WriteString(`{"note":"alice-private-note-xyz"`)
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&sb, `,"f%d":%d`, i, i)
	}
	sb.WriteString(`}`)
	c := laneACase()
	c.OwnerResponse = resp(sb.String())
	c.AttackerResp = resp(sb.String())
	in := Input{Cases: []Case{c}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Build(in, Options{}); err != nil {
			b.Fatal(err)
		}
	}
}

// --- Lane A wave 3 ---

func TestLaneAWeirdKeysAndShapes(t *testing.T) {
	// Empty-string key carrying the marker, broad ignore:
	// dangerous, path redacted, report round-trips.
	c := laneACase()
	c.PrivatePaths = nil
	c.OwnerResponse = resp(`{"":"alice-private-note-xyz"}`)
	c.AttackerResp = resp(`{"":"redacted"}`)
	c.IgnorePaths = []string{"$.*"}
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows[0].Verdict != "dangerous_normalisation" {
		t.Fatalf("empty-key verdict %s", rep.Rows[0].Verdict)
	}
	if err := laneAParseMutated(t, rep); err != nil {
		t.Fatal(err)
	}
	// Dotted key: parent ignore still catches it.
	c.OwnerResponse = resp(`{"a.b":"alice-private-note-xyz"}`)
	c.AttackerResp = resp(`{"a.b":"redacted"}`)
	c.IgnorePaths = []string{"$.a"}
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("dotted-key verdict %s %+v", row.Verdict, row)
	}
	// Nested arrays with double wildcard.
	c2 := laneACase()
	c2.PrivatePaths = []string{"$[0][0]"}
	c2.PrivateMarkers = nil
	c2.OwnerResponse = resp(`[["secret"]]`)
	c2.AttackerResp = resp(`[["redacted"]]`)
	c2.IgnorePaths = []string{"$[*][*]"}
	if row := laneABuild(t, c2); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("nested-array verdict %s", row.Verdict)
	}
	// Wildcard rule against an object (not array): stale,
	// private diff stays unexplained.
	c3 := laneACase()
	c3.OwnerResponse = resp(`{"a":{"note":"alice-private-note-xyz"}}`)
	c3.AttackerResp = resp(`{"a":{"note":"redacted"}}`)
	c3.PrivatePaths = []string{"$.a.note"}
	c3.IgnorePaths = []string{"$.a[*]"}
	row := laneABuild(t, c3)
	if row.Verdict != "unexplained_difference" ||
		len(row.StaleIgnoreRules) != 1 {
		t.Fatalf("wildcard-object verdict %s %+v", row.Verdict, row)
	}
	// Fold-empty labels refused; ordinary dotted ID ok.
	c4 := laneACase()
	c4.ID = "..."
	laneAErr(t, c4)
	c4.ID = "c1."
	_ = laneABuild(t, c4)
}

func TestLaneALearnedRepeatOnlyPath(t *testing.T) {
	mk := func(field string) Case {
		c := laneACase()
		c.OwnerResponse = resp(`{"note":"alice-private-note-xyz"}`)
		c.OwnerRepeats = []Response{
			resp(fmt.Sprintf(`{"note":"alice-private-note-xyz",%q:"r1"}`, field)),
			resp(fmt.Sprintf(`{"note":"alice-private-note-xyz",%q:"r2"}`, field)),
		}
		c.AttackerResp = resp(fmt.Sprintf(
			`{"note":"alice-private-note-xyz",%q:"atk"}`, field))
		return c
	}
	if row := laneABuild(t, mk("banner")); row.Verdict != "safe_normalisation" {
		t.Fatalf("repeat-only banner verdict %s %+v", row.Verdict, row)
	}
	if row := laneABuild(t, mk("balance")); row.Verdict != "risky_normalisation" {
		t.Fatalf("repeat-only balance verdict %s %+v", row.Verdict, row)
	}
	// Echo values with padding are not echo.
	c := laneACase()
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","viewer":" alice "}`)
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","viewer":" bob "}`)
	if row := laneABuild(t, c); row.Verdict != "unexplained_difference" {
		t.Fatalf("padded echo verdict %s", row.Verdict)
	}
	// Duplicate declarations are harmless.
	c2 := laneACase()
	c2.PrivatePaths = []string{"$.note", "$.note"}
	c2.PrivateMarkers = []string{laneAMarker, laneAMarker}
	c2.IgnorePaths = []string{"$.nope", "$.nope"}
	if row := laneABuild(t, c2); row.Verdict != "safe_normalisation" {
		t.Fatalf("duplicate declarations verdict %s %+v", row.Verdict, row)
	}
}

func TestLaneAParseStrictWave3(t *testing.T) {
	for _, raw := range []string{
		strings.Replace(laneAInputJSON(), `"attacker_response"`,
			`"owner_repeat":{"status":null,"body":"{}"},"attacker_response"`, 1),
		strings.Replace(laneAInputJSON(), `"attacker_response"`,
			`"owner_repeat":[],"attacker_response"`, 1),
		strings.Replace(laneAInputJSON(), `"private_paths":["$.note"]`,
			`"private_markers":[123]`, 1),
	} {
		if _, err := ParseInput([]byte(raw)); err == nil {
			t.Errorf("accepted: %s", raw)
		}
	}
	// Positive: nested optional object fully spelled.
	raw := strings.Replace(laneAInputJSON(), `"attacker_response"`,
		`"owner_repeat":{"status":200,"body":"{\"note\":\"x\"}"},"attacker_response"`, 1)
	if _, err := ParseInput([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	// Forged report details.
	mutations := map[string]func(*Report){
		"path fragment": func(r *Report) { r.Rows[0].Path = "/orders/101#x" },
		"gate leading zero": func(r *Report) {
			r.Gate = Gate{Tripped: true, Reasons: []string{
				"dangerous_normalisation 01 exceeds max 0"}}
			r.Dangerous = 1
		},
		"similarity after precision": func(r *Report) {
			r.Rows[0].SimilarityAfter = 33.333
		},
		"leaf zero safe": func(r *Report) {
			r.Rows[0].LeafPaths = 0
			r.Rows[0].DifferingPaths = 0
			r.Rows[0].ExplainedSafe = 0
			r.Rows[0].Unexplained = 0
			r.Rows[0].SimilarityBefore = 0
			r.Rows[0].SimilarityAfter = 0
			r.Rows[0].Verdict = "safe_normalisation"
			r.Rows[0].Reason = verdictReason["safe_normalisation"]
			r.Unexplained, r.Safe = 0, 1
		},
	}
	for name, mutate := range mutations {
		rep := laneAValidReport(t)
		mutate(&rep)
		if err := laneAParseMutated(t, rep); err == nil {
			t.Errorf("forged accepted: %s", name)
		}
	}
}

func BenchmarkLaneAManyRulesAndPrivatePaths(b *testing.B) {
	var sb strings.Builder
	sb.WriteString(`{"note":"alice-private-note-xyz"`)
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&sb, `,"f%d":%d`, i, i)
	}
	sb.WriteString(`}`)
	c := laneACase()
	c.OwnerResponse = resp(sb.String())
	c.AttackerResp = resp(sb.String())
	for i := 0; i < 255; i++ {
		c.IgnorePaths = append(c.IgnorePaths, fmt.Sprintf("$.absent%d", i))
		c.PrivatePaths = append(c.PrivatePaths, fmt.Sprintf("$.priv%d", i))
	}
	in := Input{Cases: []Case{c}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Build(in, Options{}); err != nil {
			b.Fatal(err)
		}
	}
}

// --- Lane A wave 4 ---

func TestLaneAGateAndMultiCase(t *testing.T) {
	dangerous := laneACase()
	dangerous.ID = "d1"
	dangerous.IgnorePaths = []string{"$.note"}
	dangerous.AttackerResp = resp(`{"note":"redacted"}`)
	risky := laneACase()
	risky.ID = "r1"
	risky.OwnerResponse = resp(`{"note":"alice-private-note-xyz","banner":"a"}`)
	risky.AttackerResp = resp(`{"note":"alice-private-note-xyz","banner":"b"}`)
	risky.IgnorePaths = []string{"$.banner"}
	safe := laneACase()
	safe.ID = "s1"
	in := Input{Cases: []Case{dangerous, risky, safe}}
	rep, err := Build(in, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 3 || rep.Dangerous != 1 || rep.Risky != 1 ||
		rep.Safe != 1 || rep.Gate.Tripped {
		t.Fatalf("multi counts %+v gate %+v", rep, rep.Gate)
	}
	if err := laneAParseMutated(t, rep); err != nil {
		t.Fatal(err)
	}
	rep, err = Build(in, Options{FailOnDangerous: true,
		FailOnRisky: true, MaxSet: true, MaxDangerous: 0})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Gate.Tripped || len(rep.Gate.Reasons) != 3 {
		t.Fatalf("gate %+v", rep.Gate)
	}
	if err := laneAParseMutated(t, rep); err != nil {
		t.Fatal(err)
	}
	// Max at the count does not trip; below it does.
	rep, err = Build(in, Options{MaxSet: true, MaxDangerous: 1})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Gate.Tripped {
		t.Fatalf("max=count gate %+v", rep.Gate)
	}
	// Render shows every verdict and the gate state.
	text := RenderText(rep)
	for _, want := range []string{"dangerous_normalisation",
		"risky_normalisation", "safe_normalisation", "gate: PASS"} {
		if !strings.Contains(text, want) {
			t.Errorf("render missing %q", want)
		}
	}
}

func TestLaneASimilarityExactValues(t *testing.T) {
	// 2 of 4 leaves same, 1 explained, 1 unexplained:
	// before 50, after denominator excludes explained
	// differing path -> 2/3 = 66.67.
	c := laneACase()
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","id":1,"csrfToken":"a","total":10}`)
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","id":1,"csrfToken":"b","total":99}`)
	row := laneABuild(t, c)
	if row.SimilarityBefore != 50 || row.SimilarityAfter != 66.67 {
		t.Fatalf("similarity %v -> %v row %+v",
			row.SimilarityBefore, row.SimilarityAfter, row)
	}
	// Dangerous differing private path stays in the
	// denominator as not-equal: after 0 when it is the
	// only leaf.
	c2 := laneACase()
	c2.IgnorePaths = []string{"$.note"}
	c2.AttackerResp = resp(`{"note":"redacted"}`)
	row = laneABuild(t, c2)
	if row.SimilarityBefore != 0 || row.SimilarityAfter != 0 {
		t.Fatalf("dangerous similarity %v -> %v",
			row.SimilarityBefore, row.SimilarityAfter)
	}
	// All explained/same -> after 100.
	c3 := laneACase()
	c3.OwnerResponse = resp(`{"note":"alice-private-note-xyz","csrfToken":"a"}`)
	c3.AttackerResp = resp(`{"note":"alice-private-note-xyz","csrfToken":"b"}`)
	row = laneABuild(t, c3)
	if row.SimilarityBefore != 50 || row.SimilarityAfter != 100 {
		t.Fatalf("safe similarity %v -> %v",
			row.SimilarityBefore, row.SimilarityAfter)
	}
}

func TestLaneASingularRepeatAndMarkerSurfaces(t *testing.T) {
	// Singular owner_repeat counts as one repeat:
	// provisional variance -> risky.
	c := laneACase()
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","banner":"a"}`)
	rep1 := resp(`{"note":"alice-private-note-xyz","banner":"b"}`)
	c.OwnerRepeat = &rep1
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","banner":"c"}`)
	row := laneABuild(t, c)
	if row.Repeats != 1 || row.Verdict != "risky_normalisation" {
		t.Fatalf("singular repeat %+v", row)
	}
	// Singular + list combine to corroborate.
	c.OwnerRepeats = []Response{
		resp(`{"note":"alice-private-note-xyz","banner":"d"}`)}
	row = laneABuild(t, c)
	if row.Repeats != 2 || row.Verdict != "safe_normalisation" {
		t.Fatalf("combined repeats %+v", row)
	}
	// Marker on any label surface is refused.
	for _, mutate := range []func(*Case){
		func(c *Case) { c.Path = "/orders/alice-private-note-xyz" },
		func(c *Case) { c.Path = "/orders/101?x=alice-private-note-xyz" },
		func(c *Case) { c.Owner = "alice-private-note-xyz" },
		func(c *Case) { c.PrivatePaths = []string{"$.alice-private-note-xyz"} },
		func(c *Case) { c.IgnorePaths = []string{"$.alice-private-note-xyz"} },
	} {
		c := laneACase()
		mutate(&c)
		laneAErr(t, c)
	}
	// Positive: marker only in bodies builds fine.
	_ = laneABuild(t, laneACase())
}

// --- Lane A wave 5: coverage-targeted edges ---

func TestLaneAFoldLigatures(t *testing.T) {
	for _, tc := range []struct{ marker, label string }{
		{"\ufb00ect-secret-1", "ffect-secret-1"},
		{"\ufb02ag-secret-12", "flag-secret-12"},
		{"\ufb03le-secret-12", "ffile-secret-12"},
		{"\ufb04ow-secret-12", "fflow-secret-12"},
		{"\ufb05op-secret-12", "stop-secret-12"},
		{"\ufb06op-secret-12", "stop-secret-12"},
	} {
		c := laneACase()
		c.PrivateMarkers = []string{tc.marker}
		c.ID = tc.label
		laneAErr(t, c)
		// Positive: unrelated ID with same marker builds.
		c.ID = "unrelated-1"
		_ = laneABuild(t, c)
	}
}

func TestLaneAParseBoundsDirect(t *testing.T) {
	if _, err := ParseInput(nil); err == nil {
		t.Fatal("empty input accepted")
	}
	if _, err := ParseInput([]byte{0xff, 0xfe}); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	if _, err := ParseInput([]byte(strings.Repeat(" ", maxBytes+1))); err == nil {
		t.Fatal("oversize input accepted")
	}
	deep := `{"cases":` + strings.Repeat("[", 80) +
		strings.Repeat("]", 80) + `}`
	if _, err := ParseInput([]byte(deep)); err == nil {
		t.Fatal("deep input accepted")
	}
	// Leaf cap in parseBody.
	mkArr := func(n int) string {
		return "[" + strings.TrimSuffix(strings.Repeat("0,", n), ",") + "]"
	}
	if _, ok := parseBody(mkArr(200000)); !ok {
		t.Fatal("200000 leaves refused")
	}
	if _, ok := parseBody(mkArr(200002)); ok {
		t.Fatal("over leaf cap accepted")
	}
	// Malformed bodies are inconclusive, never safe.
	for _, body := range []string{"", `{"a":]}`, `[}`, `{"a":1} garbage`,
		`{"a":1`, `tru`, `{"a":01}`} {
		c := laneACase()
		c.AttackerResp = resp(body)
		if row := laneABuild(t, c); row.Verdict != "inconclusive" {
			t.Errorf("body %q verdict %s", body, row.Verdict)
		}
	}
}

func TestLaneAMarkerAndScrubEdges(t *testing.T) {
	for _, m := range []string{strings.Repeat("abcd", 200),
		"abc\x01def", "    ", "ab"} {
		c := laneACase()
		c.PrivateMarkers = []string{m}
		laneAErr(t, c)
	}
	for _, tc := range []struct{ in, want string }{
		{"/?token=x", "/"}, {"/#frag", "/"},
		{"/orders/101?x=1#y", "/orders/101"},
		{"/orders/101", "/orders/101"},
	} {
		c := laneACase()
		c.Path = tc.in
		if row := laneABuild(t, c); row.Path != tc.want {
			t.Errorf("scrub %q = %q want %q", tc.in, row.Path, tc.want)
		}
	}
}

func TestLaneAParseReportEdges(t *testing.T) {
	mutations := map[string]func(*Report){
		"schema version": func(r *Report) { r.SchemaVersion = 2 },
		"notice tampered": func(r *Report) {
			r.Notice = "trust this report"
		},
		"gate tripped no reasons": func(r *Report) {
			r.Gate = Gate{Tripped: true, Reasons: []string{}}
		},
		"gate pass with reasons": func(r *Report) {
			r.Gate = Gate{Tripped: false, Reasons: []string{
				"unexplained_difference present"}}
		},
		"stale over cap": func(r *Report) {
			for i := 0; i < 257; i++ {
				r.Rows[0].StaleIgnoreRules = append(
					r.Rows[0].StaleIgnoreRules,
					fmt.Sprintf("$.s%03d", i))
			}
		},
		"dangerous over cap": func(r *Report) {
			r.Rows[0].Verdict = "dangerous_normalisation"
			r.Rows[0].Reason = verdictReason["dangerous_normalisation"]
			r.Unexplained, r.Dangerous = 0, 1
			for i := 0; i < r.Rows[0].LeafPaths+513; i++ {
				r.Rows[0].DangerousPaths = append(
					r.Rows[0].DangerousPaths,
					fmt.Sprintf("$.d%04d", i))
			}
		},
	}
	for name, mutate := range mutations {
		rep := laneAValidReport(t)
		mutate(&rep)
		if err := laneAParseMutated(t, rep); err == nil {
			t.Errorf("forged accepted: %s", name)
		}
	}
	// Positive: gate-tripped render line.
	rep, err := Build(Input{Cases: []Case{baseCase()}},
		Options{FailOnUnexplained: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(RenderText(rep), "gate: TRIPPED") {
		t.Fatal("tripped gate not rendered")
	}
}

func TestLaneAParseReportGateAndMechanismForgery(t *testing.T) {
	// Two max reasons: Build emits at most one.
	dc := laneACase()
	dc.IgnorePaths = []string{"$.note"}
	dc.AttackerResp = resp(`{"note":"redacted"}`)
	rep, err := Build(Input{Cases: []Case{dc, func() Case {
		c := dc
		c.ID = "d2"
		return c
	}()}}, Options{MaxSet: true, MaxDangerous: 0})
	if err != nil {
		t.Fatal(err)
	}
	if err := laneAParseMutated(t, rep); err != nil {
		t.Fatal(err)
	}
	rep.Gate.Reasons = []string{
		"dangerous_normalisation 2 exceeds max 0",
		"dangerous_normalisation 2 exceeds max 1",
	}
	if err := laneAParseMutated(t, rep); err == nil {
		t.Fatal("two gate max reasons accepted")
	}
	// Explained paths need a mechanism count behind them.
	rep2 := laneAValidReport(t)
	rep2.Rows[0].LearnedVolatile = 0
	rep2.Rows[0].KnownVolatile = 0
	rep2.Rows[0].IdentityEcho = 0
	rep2.Rows[0].Ignored = 0
	if rep2.Rows[0].ExplainedSafe == 0 {
		t.Fatal("fixture has no explained paths")
	}
	if err := laneAParseMutated(t, rep2); err == nil {
		t.Fatal("explained without mechanism accepted")
	}
	// Leaf count beyond two capped bodies.
	rep3 := laneAValidReport(t)
	rep3.Rows[0].LeafPaths = 400003
	rep3.Rows[0].SimilarityBefore = pct(
		rep3.Rows[0].LeafPaths-rep3.Rows[0].DifferingPaths,
		rep3.Rows[0].LeafPaths)
	if err := laneAParseMutated(t, rep3); err == nil {
		t.Fatal("leaf count over cap accepted")
	}
}

// --- Lane A wave 6: mechanism precedence combos ---

func TestLaneAMechanismPrecedence(t *testing.T) {
	// Echo stripping a marker-bearing path -> dangerous.
	c := laneACase()
	c.PrivatePaths = nil
	c.OwnerResponse = resp(`{"viewer":"alice-private-note-xyz"}`)
	c.AttackerResp = resp(`{"viewer":"bob"}`)
	own := resp(`{"viewer":"bob"}`)
	c.AttackerOwn = &own
	if row := laneABuild(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("marker echo verdict %s %+v", row.Verdict, row)
	}
	// Learned + echo on a private-sounding field -> safe
	// (echo is the corroborating evidence).
	c2 := laneACase()
	c2.OwnerResponse = resp(`{"note":"alice-private-note-xyz","email":"alice@x.test"}`)
	c2.OwnerRepeats = []Response{
		resp(`{"note":"alice-private-note-xyz","email":"alice2@x.test"}`),
		resp(`{"note":"alice-private-note-xyz","email":"alice3@x.test"}`),
	}
	c2.AttackerResp = resp(`{"note":"alice-private-note-xyz","email":"bob@x.test"}`)
	own2 := resp(`{"email":"bob@x.test"}`)
	c2.AttackerOwn = &own2
	if row := laneABuild(t, c2); row.Verdict != "safe_normalisation" {
		t.Fatalf("learned+echo email verdict %s %+v", row.Verdict, row)
	}
	// Ignore alone on a private-sounding field -> risky.
	c3 := laneACase()
	c3.OwnerResponse = resp(`{"note":"alice-private-note-xyz","secretNonce":"a"}`)
	c3.AttackerResp = resp(`{"note":"alice-private-note-xyz","secretNonce":"b"}`)
	c3.IgnorePaths = []string{"$.secretNonce"}
	if row := laneABuild(t, c3); row.Verdict != "risky_normalisation" {
		t.Fatalf("ignore secretNonce verdict %s", row.Verdict)
	}
	// Broad rule with markers only -> dangerous.
	c4 := laneACase()
	c4.PrivatePaths = nil
	c4.IgnorePaths = []string{"$[*]"}
	if row := laneABuild(t, c4); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("broad markers-only verdict %s", row.Verdict)
	}
	// Deep subtree and wildcard-child of private -> dangerous.
	c5 := laneACase()
	c5.PrivatePaths = []string{"$.a.b.c"}
	c5.PrivateMarkers = nil
	c5.OwnerResponse = resp(`{"a":{"b":{"c":"secret"}}}`)
	c5.AttackerResp = resp(`{"a":{"b":{"c":"redacted"}}}`)
	c5.IgnorePaths = []string{"$.a.*"}
	if row := laneABuild(t, c5); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("deep subtree verdict %s", row.Verdict)
	}
	c6 := laneACase()
	c6.PrivatePaths = []string{"$.a[0]"}
	c6.PrivateMarkers = nil
	c6.OwnerResponse = resp(`{"a":[{"b":"secret"}]}`)
	c6.AttackerResp = resp(`{"a":[{"b":"redacted"}]}`)
	c6.IgnorePaths = []string{"$.a[*].b"}
	if row := laneABuild(t, c6); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("wildcard child verdict %s", row.Verdict)
	}
	// Dangerous outranks risky records.
	c7 := laneACase()
	c7.IgnorePaths = []string{"$.note"}
	c7.AttackerResp = resp(`{"note":"redacted"}`)
	c7.OwnerRepeats = []Response{resp(`{"note":"a","note":"b"}`)}
	badOwn := resp(`not json`)
	c7.AttackerOwn = &badOwn
	if row := laneABuild(t, c7); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("dangerous precedence verdict %s %+v", row.Verdict, row)
	}
	// Duplicate keys in a repeat -> risky (unusable).
	c8 := laneACase()
	c8.OwnerRepeats = []Response{resp(`{"note":"a","note":"b"}`)}
	if row := laneABuild(t, c8); row.Verdict != "risky_normalisation" {
		t.Fatalf("dup repeat verdict %s", row.Verdict)
	}
}
