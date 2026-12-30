package fptriage

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

const hardMarker = "alice-private-note-xyz"

func hardCase() Case {
	return Case{ID: "c1", Method: "GET", Path: "/orders/101", Owner: "alice", Attacker: "bob",
		PrivateMarkers: []string{hardMarker},
		OwnerResponse:  Response{Status: 200, Body: `{"note":"` + hardMarker + `"}`},
		AttackerResp:   Response{Status: 200, Body: `{"note":"` + hardMarker + `"}`}}
}
func hardVerdict(t *testing.T, c Case) Row {
	t.Helper()
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return rep.Rows[0]
}

// Attacker body carrying a marker the owner baseline never
// showed is not proof of an owner leak.
func TestHardeningMarkerIntersection(t *testing.T) {
	c := hardCase()
	c.PrivateMarkers = []string{hardMarker, "bob-own-note-xyz"}
	c.AttackerResp = Response{Status: 200, Body: `{"note":"bob-own-note-xyz"}`}
	if r := hardVerdict(t, c); r.Verdict == "confirmed_leak" {
		t.Fatalf("false confirmed: %+v", r)
	}
	// Positive control: shared marker confirms.
	c.AttackerResp = Response{Status: 200, Body: `{"note":"` + hardMarker + `"}`}
	if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
		t.Fatalf("control: %+v", r)
	}
}

// Unauthenticated carrying SOME markers must not hide an
// additional private marker only the attacker received.
func TestHardeningUnauthPartialMarkers(t *testing.T) {
	c := hardCase()
	c.PrivateMarkers = []string{hardMarker, "alice-second-secret-xyz"}
	c.OwnerResponse = Response{Status: 200, Body: hardMarker + " alice-second-secret-xyz"}
	c.AttackerResp = Response{Status: 200, Body: hardMarker + " alice-second-secret-xyz"}
	c.Unauthenticated = &Response{Status: 200, Body: hardMarker}
	if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
		t.Fatalf("partial unauth hid leak: %+v", r)
	}
	c.Unauthenticated = &Response{Status: 200, Body: hardMarker + " alice-second-secret-xyz"}
	if r := hardVerdict(t, c); r.Verdict != "false_positive_public" {
		t.Fatalf("control all-public: %+v", r)
	}
	// Marker disclosed in a refused unauthenticated body is
	// still disclosed unauthenticated.
	c2 := hardCase()
	c2.Unauthenticated = &Response{Status: 403, Body: `{"error":"` + hardMarker + `"}`}
	if r := hardVerdict(t, c2); r.Verdict != "false_positive_public" {
		t.Fatalf("unauth refused body marker: %+v", r)
	}
}

// A marker already present in the attacker's own-object
// record is not proof the attacker took the owner's copy.
func TestHardeningAttackerOwnMarkerExplains(t *testing.T) {
	c := hardCase()
	c.AttackerOwn = &Response{Status: 200, Body: `{"note":"` + hardMarker + `","own":true}`}
	if r := hardVerdict(t, c); r.Verdict == "confirmed_leak" {
		t.Fatalf("false confirmed via own marker: %+v", r)
	}
	c.AttackerOwn = &Response{Status: 200, Body: `{"note":"bob own"}`}
	if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
		t.Fatalf("control: %+v", r)
	}
}

// A refusal/redirect/error status whose body still carries
// the private marker is a leak, not enforcement.
func TestHardeningRefusedWithMarkerConfirmed(t *testing.T) {
	for _, status := range []int{401, 403, 404, 302, 500} {
		c := hardCase()
		c.AttackerResp = Response{Status: status, Body: `{"error":"` + hardMarker + `"}`}
		if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
			t.Errorf("status %d with marker: %+v", status, r)
		}
	}
	c := hardCase()
	c.AttackerResp = Response{Status: 403, Body: `{"error":"forbidden"}`}
	if r := hardVerdict(t, c); r.Verdict != "enforced" {
		t.Fatalf("control enforced: %+v", r)
	}
}

// Encoded renderings of the marker in the attacker body are
// still the private data leaving.
func TestHardeningEncodedMarkerLeak(t *testing.T) {
	bodies := map[string]string{
		"json-unicode-escape": `{"note":"alice-private-note-\u0078yz"}`,
		"url-encoded":         `note=alice%2Dprivate%2Dnote%2Dxyz`,
		"zero-width-inserted": "alice-private-\u200bnote-xyz",
		"fullwidth":           "ａｌｉｃｅ-private-note-xyz",
		"base64":              base64.StdEncoding.EncodeToString([]byte(hardMarker)),
	}
	for name, body := range bodies {
		c := hardCase()
		c.AttackerResp = Response{Status: 200, Body: body}
		if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// HTML-entity form of a marker containing '&'.
	c := hardCase()
	c.PrivateMarkers = []string{"alice&private-note-xyz"}
	c.OwnerResponse = Response{Status: 200, Body: "alice&private-note-xyz"}
	c.AttackerResp = Response{Status: 200, Body: "alice&amp;private-note-xyz"}
	if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
		t.Errorf("html entity: %+v", r)
	}
	// Negative control: a different encoded string is clean
	// of the marker and must not confirm.
	c = hardCase()
	c.AttackerResp = Response{Status: 200, Body: base64.StdEncoding.EncodeToString([]byte("bob-public-note-xyz"))}
	if r := hardVerdict(t, c); r.Verdict == "confirmed_leak" {
		t.Errorf("negative control confirmed: %+v", r)
	}
}

// Identity folding: zero-width, fullwidth, surrounding
// space, case and lookalike letters must not let the owner
// pose as a distinct attacker.
func TestHardeningIdentityFolding(t *testing.T) {
	for _, atk := range []string{"alice\u200b", "ａｌｉｃｅ", " alice ", "ALICE", "аlice", "alice."} {
		c := hardCase()
		c.Attacker = atk
		if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
			t.Errorf("attacker %q accepted as distinct from owner", atk)
		}
	}
	c := hardCase()
	c.Attacker = "alice2"
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err != nil {
		t.Errorf("control distinct attacker rejected: %v", err)
	}
	// Duplicate case IDs under folding are ambiguous.
	a, b := hardCase(), hardCase()
	b.ID = "C1"
	if _, err := Build(Input{Cases: []Case{a, b}}, Options{}); err == nil {
		t.Error("case-variant duplicate IDs accepted")
	}
}

// Weak/generic/substring markers make substring proof
// meaningless and must be refused.
func TestHardeningMarkerQuality(t *testing.T) {
	for _, markers := range [][]string{
		{"e"}, {"   "}, {"true"}, {"aaaa"}, {"alice-note-xyz", "note"},
		{"Alice-Note-Xyz", "alice-note-xyz"}, {"bad\xffmarker-xyz"}, {"line\nbreak-xyz"},
	} {
		c := hardCase()
		c.PrivateMarkers = markers
		if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
			t.Errorf("markers %q accepted", markers)
		}
	}
	c := hardCase() // control
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err != nil {
		t.Errorf("control marker rejected: %v", err)
	}
}

// The private marker must not ride into the report via
// labels/path (leak in render + request-echo false proof).
func TestHardeningMarkerInLabelsRejected(t *testing.T) {
	for _, mutate := range []func(*Case){
		func(c *Case) { c.Path = "/orders/" + hardMarker },
		func(c *Case) { c.Path = "/orders/%61lice-private-note-xyz" },
		func(c *Case) { c.ID = "case-" + hardMarker },
		func(c *Case) { c.Owner = hardMarker },
	} {
		c := hardCase()
		mutate(&c)
		if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
			t.Errorf("marker in label accepted: %+v", c)
		}
	}
}

// Matrix params and absolute URLs must not leak credentials
// through the rendered path; forged report fields must not
// inject terminal escapes or fake verdict lines.
func TestHardeningPathScrubAndRender(t *testing.T) {
	c := hardCase()
	c.Path = "/orders/101;token=secretvalue"
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(RenderText(rep), "secretvalue") {
		t.Fatal("matrix param leaked in render")
	}
	c.Path = "https://user:passvalue@example.test/orders/1"
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
		t.Fatal("absolute URL path accepted")
	}
	forged := Report{Total: 1, Notice: "x\x1b[31m", Rows: []Row{{
		Verdict: "enforced", Method: "GET", Path: "/o/1\nconfirmed_leak forged",
		Owner: "alice\x1b[2J", Attacker: "bob", Reason: "ok\rconfirmed_leak forged"}},
		Gate: Gate{Reasons: []string{"x\x1b[31m"}}}
	out := RenderText(forged)
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\nconfirmed_leak forged") ||
		strings.Contains(out, "\rconfirmed_leak") {
		t.Fatalf("render injection: %q", out)
	}
}

// Duplicate JSON keys and data-bearing keys must not make a
// body look empty/redacted.
func TestHardeningEmptyDuplicateKeysAndKeyData(t *testing.T) {
	for _, body := range []string{
		`{"note":"secret-data-value","note":"redacted"}`,
		`{"alice-private-title-xyz":""}`,
		`{"user@example.test":"redacted"}`,
	} {
		c := hardCase()
		c.AttackerResp = Response{Status: 200, Body: body}
		if r := hardVerdict(t, c); r.Verdict == "false_positive_empty_redacted" {
			t.Errorf("body %s classified empty", body)
		}
	}
	c := hardCase()
	c.AttackerResp = Response{Status: 200, Body: `{"note":"redacted"}`}
	if r := hardVerdict(t, c); r.Verdict != "false_positive_empty_redacted" {
		t.Fatalf("control empty: %+v", r)
	}
}

// Session-alias equality must not rely on dynamic-content
// masking that hides differing secret-bearing fields.
func TestHardeningAliasStrictEquality(t *testing.T) {
	c := hardCase()
	c.AttackerResp = Response{Status: 200, Body: `{"token":"alice-secret-token-value"}`}
	c.AttackerOwn = &Response{Status: 200, Body: `{"token":"bob-own-token-value"}`}
	if r := hardVerdict(t, c); r.Verdict == "false_positive_session_alias" {
		t.Fatalf("masked token difference classified alias: %+v", r)
	}
	// Control: same JSON, different key order/whitespace.
	c.AttackerResp = Response{Status: 200, Body: `{"id":202, "note":"bob own"}`}
	c.AttackerOwn = &Response{Status: 200, Body: "{\n \"note\" : \"bob own\", \"id\" : 202 }"}
	if r := hardVerdict(t, c); r.Verdict != "false_positive_session_alias" {
		t.Fatalf("control alias: %+v", r)
	}
}

// ParseReport must recount and cross-check every row field,
// not just verdict tallies.
func TestHardeningParseReportRecount(t *testing.T) {
	rep, err := Build(base(), Options{FailOnConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("control roundtrip: %v", err)
	}
	mutate := func(name string, fn func(*Report)) {
		var r Report
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		fn(&r)
		b, _ := json.Marshal(r)
		if _, err := ParseReport(b); err == nil {
			t.Errorf("%s: forged report accepted", name)
		}
	}
	// base() rows: 0 leak GET, 1 del DELETE, 2 pub, 3 empty,
	// 4 alias, 5 enforced, 6 inconclusive.
	mutate("enforced-with-markers", func(r *Report) { r.Rows[5].MarkersInAtk = 1 })
	mutate("empty-with-markers", func(r *Report) { r.Rows[3].MarkersInAtk = 1 })
	mutate("markers-total-huge", func(r *Report) { r.Rows[0].MarkersTotal = 999; r.Rows[0].MarkersInAtk = 999 })
	mutate("duplicate-id", func(r *Report) { r.Rows[1].ID = r.Rows[0].ID })
	mutate("owner-eq-attacker", func(r *Report) { r.Rows[0].Attacker = "ALICE" })
	mutate("get-state-changing", func(r *Report) { r.Rows[0].StateChanging = true; r.StateChanging++ })
	mutate("delete-not-state-changing", func(r *Report) { r.Rows[1].StateChanging = false; r.StateChanging-- })
	mutate("reason-injection", func(r *Report) { r.Rows[0].Reason = "ok\nconfirmed_leak forged" })
	mutate("path-query", func(r *Report) { r.Rows[0].Path = "/orders/101?token=secret" })
	mutate("bogus-gate-reason", func(r *Report) { r.Gate.Reasons = []string{"all good"} })
	mutate("gate-reason-no-confirmed", func(r *Report) {
		r.Rows[0].Verdict = "inconclusive"
		r.Rows[1].Verdict = "inconclusive"
		r.Confirmed, r.StateChanging, r.Inconclusive = 0, 0, 3
	})
	mutate("bad-method", func(r *Report) { r.Rows[0].Method = "FETCH" })
	mutate("null-gate", func(r *Report) { r.Gate = Gate{} }) // reasons nil after marshal? checked below via raw
	// Explicit JSON nulls.
	for _, s := range []string{`"gate":null`, `"reasons":null`, `"rows":null`} {
		key := strings.Split(s, ":")[0]
		_ = key
		bad := strings.Replace(string(raw), `"gate":{"tripped":true,"reasons":["confirmed_leak present"]}`, s, 1)
		if bad == string(raw) {
			// Fall back: only gate replacement is structural here.
			continue
		}
		if _, err := ParseReport([]byte(bad)); err == nil {
			t.Errorf("null %s accepted", s)
		}
	}
}

// Null required fields are parser-ambiguous; a literal
// backslash-u sequence and a valid surrogate pair are not.
func TestHardeningParseInputNullAndSurrogate(t *testing.T) {
	good := `{"cases":[{"id":"a","method":"GET","path":"/o/1","owner":"alice","attacker":"bob","private_markers":["m1-private-xyz"],"owner_response":{"status":200,"body":"m1-private-xyz"},"attacker_response":{"status":403,"body":"no"}}]}`
	if _, err := ParseInput([]byte(good)); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(good, `"body":"no"`, `"body":null`, 1),
		strings.Replace(good, `"attacker":"bob"`, `"attacker":"bob","visibility":null`, 1),
		strings.Replace(good, `"body":"no"`, `"body":"\ud800"`, 1),     // unpaired surrogate
		strings.Replace(good, `"id":"a"`, `"id":"a","\u0069d":"b"`, 1), // escaped duplicate key
		strings.Replace(good, `"cases"`, `"ca\u017fes"`, 1),            // long-s case-variant key
	} {
		if _, err := ParseInput([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, ok := range []string{
		strings.Replace(good, `"body":"no"`, `"body":"\\ud800"`, 1),      // literal text
		strings.Replace(good, `"body":"no"`, `"body":"\ud83d\ude00"`, 1), // valid pair
		strings.Replace(good, `"body":"no"`, `"body":"emoji 😀"`, 1),      // raw UTF-8
	} {
		if _, err := ParseInput([]byte(ok)); err != nil {
			t.Errorf("rejected valid %s: %v", ok, err)
		}
	}
}

// The bundled sample must keep its documented accounting.
func TestHardeningBundledSample(t *testing.T) {
	raw, err := os.ReadFile("../../../examples/fp-triage.json")
	if err != nil {
		t.Skipf("sample not present: %v", err)
	}
	in, err := ParseInput(raw)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Build(in, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 6 || rep.Confirmed != 1 || rep.Public != 1 ||
		rep.EmptyRedacted != 1 || rep.SessionAlias != 1 ||
		rep.Enforced != 1 || rep.Inconclusive != 1 {
		t.Fatalf("sample accounting changed: %+v", rep)
	}
	out, _ := json.Marshal(rep)
	if _, err := ParseReport(out); err != nil {
		t.Fatalf("sample report does not round-trip: %v", err)
	}
}

func FuzzParseReport(f *testing.F) {
	rep, _ := Build(base(), Options{FailOnConfirmed: true})
	raw, _ := json.Marshal(rep)
	f.Add(raw)
	f.Add([]byte(`{"schema_version":1}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if rep, err := ParseReport(raw); err == nil {
			out := RenderText(rep)
			for _, r := range out {
				if (r < 0x20 && r != '\n') || r == 0x7f {
					t.Fatalf("render contains control rune %q", r)
				}
			}
			again, _ := json.Marshal(rep)
			if _, err := ParseReport(again); err != nil {
				t.Fatalf("accepted report does not round-trip: %v", err)
			}
		}
	})
}
