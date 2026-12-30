package fptriage

import (
	"encoding/json"
	"strings"
	"testing"
)

// Wave10 third pass: headers residual. A private marker
// disclosed only in a response header (Location, ETag,
// Content-Disposition, Set-Cookie, ...) was invisible when
// Response recorded status+body only: an empty-body 302/403
// with the marker in Location read as inconclusive/enforced.
// Headers are now an optional recorded field; absent headers
// keep the old behaviour exactly (bundled sample unchanged).

func TestWave10HeaderMarkerConfirms(t *testing.T) {
	for name, resp := range map[string]Response{
		"302-location": {Status: 302, Headers: map[string][]string{
			"Location": {"/orders/101?note=" + hardMarker}}},
		"403-etag": {Status: 403, Body: `{"error":"forbidden"}`, Headers: map[string][]string{
			"ETag": {`"` + hardMarker + `"`}}},
		"200-disposition": {Status: 200, Headers: map[string][]string{
			"Content-Disposition": {"attachment; filename=" + hardMarker + ".pdf"}}},
		"head-set-cookie": {Status: 200, Headers: map[string][]string{
			"Set-Cookie": {"note=" + hardMarker + "; HttpOnly"}}},
		"url-encoded-location": {Status: 302, Headers: map[string][]string{
			"Location": {"/orders/101?note=alice%2Dprivate%2Dnote%2Dxyz"}}},
		"second-value": {Status: 200, Headers: map[string][]string{
			"X-Note": {"public", hardMarker}}},
	} {
		c := hardCase()
		if strings.HasPrefix(name, "head-") {
			c.Method = "HEAD"
		}
		c.AttackerResp = resp
		if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// Marker carried as a header NAME (any case) is disclosed.
	c0 := hardCase()
	c0.AttackerResp = Response{Status: 200, Headers: map[string][]string{
		"ALICE-PRIVATE-NOTE-XYZ": {"1"}}}
	if r := hardVerdict(t, c0); r.Verdict != "confirmed_leak" {
		t.Errorf("marker as header name: %+v", r)
	}
	// Positive control: benign headers, no marker, refused.
	c := hardCase()
	c.AttackerResp = Response{Status: 403, Body: `{"error":"forbidden"}`,
		Headers: map[string][]string{"Content-Type": {"application/json"}, "Location": {"/login"}}}
	if r := hardVerdict(t, c); r.Verdict != "enforced" {
		t.Fatalf("control enforced with headers: %+v", r)
	}
	// Report from a header-confirmed case round-trips.
	c.AttackerResp = Response{Status: 302, Headers: map[string][]string{
		"Location": {"/o?note=" + hardMarker}}}
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("header-confirmed report does not round-trip: %v", err)
	}
	if strings.Contains(RenderText(rep), hardMarker) {
		t.Fatal("marker leaked into render via headers")
	}
}

// Ground truth and explanations are per-marker across body
// AND headers of every recorded response.
func TestWave10HeaderGroundTruthAndExplanations(t *testing.T) {
	// Owner marker only in owner headers, attacker body has it.
	c := hardCase()
	c.OwnerResponse = Response{Status: 200, Body: `{"id":101}`,
		Headers: map[string][]string{"ETag": {hardMarker}}}
	if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
		t.Errorf("owner-header ground truth: %+v", r)
	}
	// Unauthenticated header marker explains the attacker header.
	c = hardCase()
	c.AttackerResp = Response{Status: 302, Headers: map[string][]string{
		"Location": {"/o?note=" + hardMarker}}}
	c.Unauthenticated = &Response{Status: 302, Headers: map[string][]string{
		"Location": {"/o?note=" + hardMarker}}}
	if r := hardVerdict(t, c); r.Verdict != "false_positive_public" {
		t.Errorf("unauth header explains: %+v", r)
	}
	// Same explanation at a redirect status in the body:
	// FP-public must not depend on attacker status class.
	c.AttackerResp = Response{Status: 302, Body: hardMarker}
	c.Unauthenticated = &Response{Status: 200, Body: hardMarker}
	if r := hardVerdict(t, c); r.Verdict != "false_positive_public" {
		t.Errorf("unauth body explains 302: %+v", r)
	}
	// Attacker-own header marker explains it: not confirmed.
	c.AttackerResp = Response{Status: 302, Headers: map[string][]string{
		"Location": {"/o?note=" + hardMarker}}}
	c.Unauthenticated = nil
	c.AttackerOwn = &Response{Status: 200, Headers: map[string][]string{
		"X-Note": {hardMarker}}}
	if r := hardVerdict(t, c); r.Verdict == "confirmed_leak" {
		t.Errorf("own header marker false confirmed: %+v", r)
	}
	// Partial explanation across components still confirms
	// the unexplained marker.
	c = hardCase()
	c.PrivateMarkers = []string{hardMarker, "alice-second-secret-xyz"}
	c.OwnerResponse = Response{Status: 200, Body: hardMarker + " alice-second-secret-xyz"}
	c.AttackerResp = Response{Status: 200, Body: hardMarker,
		Headers: map[string][]string{"X-Note": {"alice-second-secret-xyz"}}}
	c.Unauthenticated = &Response{Status: 200, Body: hardMarker}
	if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
		t.Errorf("partial unauth across body/headers hid leak: %+v", r)
	}
}

// A marker split across two header values (or body/header
// boundary) is not proof: components are searched separately,
// never concatenated into a synthetic marker.
func TestWave10HeaderSplitMarkerNotProof(t *testing.T) {
	c := hardCase()
	c.AttackerResp = Response{Status: 200, Body: "alice-private-note-xy",
		Headers: map[string][]string{"X-Note": {"z"}, "X-Other": {"alice-private-", "note-xyz"}}}
	if r := hardVerdict(t, c); r.Verdict == "confirmed_leak" {
		t.Fatalf("split marker false confirmed: %+v", r)
	}
}

// Empty/redacted body plus data-bearing headers is not an
// empty response; benign metadata headers keep the FP class.
func TestWave10EmptyBodyDataHeadersNotRedacted(t *testing.T) {
	for name, headers := range map[string]map[string][]string{
		"location":    {"Location": {"/orders/101"}},
		"etag":        {"ETag": {`"abc123"`}},
		"disposition": {"Content-Disposition": {"attachment; filename=order.pdf"}},
		"set-cookie":  {"Set-Cookie": {"session=abc; HttpOnly"}},
		"custom":      {"X-Order-State": {"shipped"}},
		"last-mod":    {"Last-Modified": {"Wed, 30 Dec 2026 00:00:00 GMT"}},
		"length-lies": {"Content-Length": {"1234"}},
	} {
		c := hardCase()
		c.AttackerResp = Response{Status: 200, Body: `{"note":"redacted"}`, Headers: headers}
		if r := hardVerdict(t, c); r.Verdict != "inconclusive" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// Positive control: benign metadata only.
	c := hardCase()
	body := `{"note":"redacted"}`
	c.AttackerResp = Response{Status: 200, Body: body, Headers: map[string][]string{
		"Content-Type": {"application/json"}, "Content-Length": {"19"},
		"Date": {"Wed, 30 Dec 2026 00:00:00 GMT"}, "Cache-Control": {"no-store"},
		"X-Content-Type-Options": {"nosniff"}}}
	if r := hardVerdict(t, c); r.Verdict != "false_positive_empty_redacted" {
		t.Fatalf("control benign headers empty: %+v", r)
	}
}

// Session-alias equality must cover recorded headers:
// equal bodies with differing headers, or headers recorded
// on only one side, do not prove the ID was ignored.
func TestWave10AliasHeaderEquality(t *testing.T) {
	mk := func(atk, own Response) Case {
		c := hardCase()
		c.AttackerResp, c.AttackerOwn = atk, &own
		return c
	}
	body := `{"id":202,"note":"bob own"}`
	// Differing Location.
	c := mk(Response{Status: 200, Body: body, Headers: map[string][]string{"Location": {"/orders/101"}}},
		Response{Status: 200, Body: body, Headers: map[string][]string{"Location": {"/orders/202"}}})
	if r := hardVerdict(t, c); r.Verdict == "false_positive_session_alias" {
		t.Errorf("differing headers classified alias: %+v", r)
	}
	// Headers recorded on one side only.
	c = mk(Response{Status: 200, Body: body, Headers: map[string][]string{"Location": {"/orders/202"}}},
		Response{Status: 200, Body: body})
	if r := hardVerdict(t, c); r.Verdict == "false_positive_session_alias" {
		t.Errorf("one-sided headers classified alias: %+v", r)
	}
	// Positive controls: identical headers (name case may
	// vary), and both sides absent (old behaviour).
	c = mk(Response{Status: 200, Body: body, Headers: map[string][]string{"location": {"/orders/202"}}},
		Response{Status: 200, Body: body, Headers: map[string][]string{"Location": {"/orders/202"}}})
	if r := hardVerdict(t, c); r.Verdict != "false_positive_session_alias" {
		t.Errorf("identical headers alias control: %+v", r)
	}
	c = mk(Response{Status: 200, Body: body}, Response{Status: 200, Body: body})
	if r := hardVerdict(t, c); r.Verdict != "false_positive_session_alias" {
		t.Errorf("no-headers alias control: %+v", r)
	}
	// Recorded-empty vs not-recorded is not proven equal.
	c = mk(Response{Status: 200, Body: body, Headers: map[string][]string{}},
		Response{Status: 200, Body: body})
	if r := hardVerdict(t, c); r.Verdict == "false_positive_session_alias" {
		t.Errorf("empty-vs-absent headers classified alias: %+v", r)
	}
}

// Header records are validated like bodies: token names, no
// CRLF/control injection, case-variant duplicates refused,
// bounded counts/sizes, at least one value per name.
func TestWave10HeaderValidation(t *testing.T) {
	bad := map[string]map[string][]string{
		"name-space":     {"Bad Name": {"x"}},
		"name-colon":     {"Bad:Name": {"x"}},
		"name-empty":     {"": {"x"}},
		"value-crlf":     {"Location": {"/o\r\nSet-Cookie: evil"}},
		"value-nul":      {"X-Note": {"a\x00b"}},
		"case-duplicate": {"Location": {"/a"}, "location": {"/b"}},
		"no-values":      {"Location": {}},
		"value-too-long": {"X-Note": {strings.Repeat("a", 8193)}},
	}
	for name, headers := range bad {
		c := hardCase()
		c.AttackerResp.Headers = headers
		if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Too many header names.
	many := map[string][]string{}
	for i := 0; i < 65; i++ {
		many["X-H-"+strings.Repeat("a", i+1)] = []string{"v"}
	}
	c := hardCase()
	c.AttackerResp.Headers = many
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
		t.Error("65 header names accepted")
	}
	// Headers on optional records are validated too.
	c = hardCase()
	c.OwnerRepeat = &Response{Status: 200, Body: hardMarker,
		Headers: map[string][]string{"Bad Name": {"x"}}}
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
		t.Error("invalid owner_repeat header accepted")
	}
	// Positive control: tab in value, empty value, many values.
	c = hardCase()
	c.AttackerResp.Headers = map[string][]string{
		"X-Note": {"a\tb", ""}, "Location": {"/orders/101"}}
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err != nil {
		t.Errorf("control headers rejected: %v", err)
	}
}

// ParseInput: headers accepted with arbitrary header names
// (even schema-shaped ones like "Status"), while nulls,
// case-variant schema keys and duplicate header names in
// the JSON text are refused.
func TestWave10ParseInputHeaders(t *testing.T) {
	good := `{"cases":[{"id":"a","method":"GET","path":"/o/1","owner":"alice","attacker":"bob","private_markers":["m1-private-xyz"],"owner_response":{"status":200,"body":"m1-private-xyz"},"attacker_response":{"status":302,"body":"","headers":{"Location":["/o?note=m1-private-xyz"],"Status":["ok"],"X-Note":["a","b"]}}}]}`
	in, err := ParseInput([]byte(good))
	if err != nil {
		t.Fatalf("control headers input rejected: %v", err)
	}
	rep, err := Build(in, Options{})
	if err != nil || rep.Confirmed != 1 {
		t.Fatalf("header input verdict: %+v %v", rep, err)
	}
	// "headers" is an input field only: a report carrying
	// it is still refused as an unknown field.
	rawRep, _ := json.Marshal(rep)
	forged := strings.Replace(string(rawRep), `"schema_version":1`,
		`"schema_version":1,"headers":{}`, 1)
	if _, err := ParseReport([]byte(forged)); err == nil {
		t.Error("report with headers field accepted")
	}
	for name, bad := range map[string]string{
		"headers-null":     strings.Replace(good, `"headers":{`, `"headers":null,"x":{`, 1),
		"value-null":       strings.Replace(good, `"Location":["/o?note=m1-private-xyz"]`, `"Location":null`, 1),
		"value-elem-null":  strings.Replace(good, `"X-Note":["a","b"]`, `"X-Note":["a",null]`, 1),
		"case-variant-key": strings.Replace(good, `"headers":`, `"Headers":`, 1),
		"duplicate-name":   strings.Replace(good, `"Status":["ok"]`, `"location":["/other"]`, 1),
		"unknown-in-resp":  strings.Replace(good, `"headers":`, `"cookies":{},"headers":`, 1),
		"value-not-array":  strings.Replace(good, `"Location":["/o?note=m1-private-xyz"]`, `"Location":"/o"`, 1),
	} {
		if _, err := ParseInput([]byte(bad)); err == nil {
			t.Errorf("%s accepted: %s", name, bad)
		}
	}
}
