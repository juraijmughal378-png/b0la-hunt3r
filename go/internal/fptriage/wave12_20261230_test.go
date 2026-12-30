package fptriage

import (
	"encoding/json"
	"testing"
)

// Wave12 fourth pass, headers: the empty/redacted class
// already refuses data-bearing headers (ETag,
// Last-Modified, Content-Disposition, Set-Cookie, custom
// X-*), but a refused attacker record carrying the same
// headers still read "enforced; no private data in the
// supplied record". Server-generated object metadata on a
// 401/403/404/405/410 (a validator, a modification time, a
// download filename, a session cookie, custom state) is
// exactly the metadata the empty-body rule treats as data,
// so enforcement cannot be concluded from the status
// alone. Protocol-expected refusal headers that carry no
// object data (Location to a login page, Allow,
// WWW-Authenticate, Retry-After) and benign metadata keep
// the enforced class; a marker in any header still
// confirms/explains before this branch is reached.
func TestWave12RefusedDataHeadersNotEnforced(t *testing.T) {
	for name, resp := range map[string]Response{
		"403-etag": {Status: 403, Body: `{"error":"forbidden"}`,
			Headers: map[string][]string{"ETag": {`"abc123"`}}},
		"404-last-modified": {Status: 404, Body: `{"error":"not found"}`,
			Headers: map[string][]string{"Last-Modified": {"Wed, 30 Dec 2026 00:00:00 GMT"}}},
		"403-disposition": {Status: 403, Body: `{"error":"forbidden"}`,
			Headers: map[string][]string{"Content-Disposition": {"attachment; filename=order.pdf"}}},
		"401-set-cookie": {Status: 401, Body: `{"error":"unauthorized"}`,
			Headers: map[string][]string{
				"WWW-Authenticate": {`Bearer realm="api"`},
				"Set-Cookie":       {"session=abc; HttpOnly"}}},
		"410-custom": {Status: 410, Body: `{"error":"gone"}`,
			Headers: map[string][]string{"X-Order-State": {"shipped"}}},
		"403-length-lies": {Status: 403, Body: `{"error":"forbidden"}`,
			Headers: map[string][]string{"Content-Length": {"1234"}}},
	} {
		c := hardCase()
		c.AttackerResp = resp
		if r := hardVerdict(t, c); r.Verdict != "inconclusive" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// Positive controls: refusal-expected and benign headers
	// only, and no headers at all (old behaviour/sample).
	body := `{"error":"forbidden"}`
	for name, resp := range map[string]Response{
		"403-login-location": {Status: 403, Body: body, Headers: map[string][]string{
			"Content-Type": {"application/json"}, "Location": {"/login"}}},
		"401-challenge": {Status: 401, Body: body, Headers: map[string][]string{
			"WWW-Authenticate": {`Bearer realm="api"`}}},
		"405-allow": {Status: 405, Body: body, Headers: map[string][]string{
			"Allow": {"GET, HEAD"}}},
		"403-retry-after": {Status: 403, Body: body, Headers: map[string][]string{
			"Retry-After": {"60"}}},
		"403-benign": {Status: 403, Body: body, Headers: map[string][]string{
			"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}}},
		"403-no-headers": {Status: 403, Body: body},
	} {
		c := hardCase()
		c.AttackerResp = resp
		if r := hardVerdict(t, c); r.Verdict != "enforced" {
			t.Errorf("%s control: %+v", name, r)
		}
	}
	// The new inconclusive reason round-trips ParseReport.
	c := hardCase()
	c.AttackerResp = Response{Status: 403, Body: body,
		Headers: map[string][]string{"ETag": {`"abc123"`}}}
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("refused-data-headers report does not round-trip: %v", err)
	}
}
