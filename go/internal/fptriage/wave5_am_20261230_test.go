package fptriage

import (
	"encoding/json"
	"strings"
	"testing"
)

// Wave5 AM second pass: state-changing semantics, shared
// visibility, header/redirect-shaped records, 204/304,
// HEAD/OPTIONS no-body methods, content-type shapes.

// "shared" means shared with someone, not with everyone:
// the attacker may not be a sharee, so a declared-shared
// object must not dismiss a marker leak as public. Only a
// declared-public read is expected cross-identity success.
func TestWave5AMSharedVisibilityNotPublic(t *testing.T) {
	c := hardCase()
	c.Visibility = "shared"
	if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
		t.Errorf("shared GET leak: %+v", r)
	}
	c.Visibility = "public" // positive control
	if r := hardVerdict(t, c); r.Verdict != "false_positive_public" {
		t.Errorf("public GET leak control: %+v", r)
	}
	// Shared success without a marker is not explained by
	// the declaration either.
	c = hardCase()
	c.Visibility = "shared"
	c.AttackerResp = Response{Status: 200, Body: `{"id":101,"note":"something else"}`}
	if r := hardVerdict(t, c); r.Verdict != "inconclusive" {
		t.Errorf("shared GET no marker: %+v", r)
	}
}

// Public read visibility does not authorise writes: an
// attacker DELETE/PUT returning the private marker is a
// state-changing leak, and a public DELETE 204 is not a
// false positive merely because the object is readable.
func TestWave5AMPublicVisibilityDoesNotAuthoriseWrites(t *testing.T) {
	for _, method := range []string{"DELETE", "PUT", "PATCH", "POST"} {
		c := hardCase()
		c.Method = method
		c.Visibility = "public"
		r := hardVerdict(t, c)
		if r.Verdict != "confirmed_leak" || !r.StateChanging {
			t.Errorf("public %s leak: %+v", method, r)
		}
	}
	c := hardCase()
	c.Method = "DELETE"
	c.Visibility = "public"
	c.AttackerResp = Response{Status: 204, Body: ""}
	if r := hardVerdict(t, c); r.Verdict != "inconclusive" {
		t.Errorf("public DELETE 204: %+v", r)
	}
}

// An empty success ack is how writes normally succeed
// (DELETE/PUT 204, POST 201, PATCH 200 {}), not silent
// redaction. Only a GET empty/redacted body is the
// empty-redacted false-positive class.
func TestWave5AMStateChangingEmptySuccessNotRedacted(t *testing.T) {
	for _, tc := range []struct {
		method string
		resp   Response
	}{
		{"DELETE", Response{Status: 204, Body: ""}},
		{"DELETE", Response{Status: 202, Body: `{"note":"redacted"}`}},
		{"PUT", Response{Status: 204, Body: ""}},
		{"PATCH", Response{Status: 200, Body: `{}`}},
		{"POST", Response{Status: 201, Body: ""}},
	} {
		c := hardCase()
		c.Method = tc.method
		c.AttackerResp = tc.resp
		if r := hardVerdict(t, c); r.Verdict != "inconclusive" {
			t.Errorf("%s %d %q: %+v", tc.method, tc.resp.Status, tc.resp.Body, r)
		}
	}
	// Positive controls: GET empty/redacted stays the FP
	// class, including a GET 204 with no content.
	for _, resp := range []Response{{Status: 200, Body: `{"note":"redacted"}`}, {Status: 204, Body: ""}} {
		c := hardCase()
		c.AttackerResp = resp
		if r := hardVerdict(t, c); r.Verdict != "false_positive_empty_redacted" {
			t.Errorf("GET %d control: %+v", resp.Status, r)
		}
	}
	// The new inconclusive reason must round-trip.
	c := hardCase()
	c.Method = "DELETE"
	c.AttackerResp = Response{Status: 204, Body: ""}
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("report with state-changing reason does not round-trip: %v", err)
	}
}

// Identical ack bodies do not prove a session alias for
// writes: deleting the attacker's own object and deleting
// the owner's object both legitimately return the same
// {"deleted":true}. Alias equality is read semantics.
func TestWave5AMStateChangingAliasNotProof(t *testing.T) {
	for _, tc := range []struct{ method, body string }{
		{"DELETE", `{"deleted":true}`},
		{"POST", `{"created":true}`},
		{"PUT", `{"updated":true}`},
	} {
		c := hardCase()
		c.Method = tc.method
		c.AttackerResp = Response{Status: 200, Body: tc.body}
		c.AttackerOwn = &Response{Status: 200, Body: tc.body}
		if r := hardVerdict(t, c); r.Verdict != "inconclusive" {
			t.Errorf("%s identical ack: %+v", tc.method, r)
		}
	}
	// Marker present but also in the attacker-own record,
	// bodies identical: still not an alias dismissal for a
	// write.
	c := hardCase()
	c.Method = "DELETE"
	c.AttackerOwn = &Response{Status: 200, Body: c.AttackerResp.Body}
	if r := hardVerdict(t, c); r.Verdict != "inconclusive" {
		t.Errorf("DELETE marker identical to own: %+v", r)
	}
	// Positive control: GET alias still dismisses.
	c = hardCase()
	c.AttackerResp = Response{Status: 200, Body: `{"id":202,"note":"bob own"}`}
	c.AttackerOwn = &Response{Status: 200, Body: `{"id":202,"note":"bob own"}`}
	if r := hardVerdict(t, c); r.Verdict != "false_positive_session_alias" {
		t.Errorf("GET alias control: %+v", r)
	}
}

// HEAD/OPTIONS bodies are empty by protocol, not by
// redaction, and equal empty bodies prove no alias. A 200
// HEAD on the owner's object is an existence signal that
// must stay inconclusive, never a false-positive class.
func TestWave5AMHeadOptionsNoBody(t *testing.T) {
	for _, method := range []string{"HEAD", "OPTIONS"} {
		c := hardCase()
		c.Method = method
		c.AttackerResp = Response{Status: 200, Body: ""}
		c.AttackerOwn = &Response{Status: 200, Body: ""}
		if r := hardVerdict(t, c); r.Verdict != "inconclusive" {
			t.Errorf("%s 200 empty: %+v", method, r)
		}
	}
	c := hardCase() // controls
	c.Method = "HEAD"
	c.AttackerResp = Response{Status: 403, Body: ""}
	if r := hardVerdict(t, c); r.Verdict != "enforced" {
		t.Errorf("HEAD 403 control: %+v", r)
	}
	c.AttackerResp = Response{Status: 200, Body: hardMarker}
	if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
		t.Errorf("HEAD marker control: %+v", r)
	}
}

// Redirect/304/header-shaped records: a marker recorded
// in a Location/header-shaped body still confirms at any
// status; an empty 302/304 is inconclusive, never
// enforced or a false-positive class (headers themselves
// are not a recorded field, so nothing stronger is
// claimed from their absence).
func TestWave5AMRedirect304HeaderShaped(t *testing.T) {
	c := hardCase()
	c.AttackerResp = Response{Status: 302, Body: "Location: /orders/101?note=" + hardMarker}
	if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
		t.Errorf("302 Location marker: %+v", r)
	}
	c.AttackerResp = Response{Status: 200, Body: "ETag: \"" + hardMarker + "\"\r\nContent-Disposition: attachment"}
	if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
		t.Errorf("header-shaped marker: %+v", r)
	}
	for _, status := range []int{301, 302, 303, 307, 308, 304} {
		c.AttackerResp = Response{Status: status, Body: ""}
		if r := hardVerdict(t, c); r.Verdict != "inconclusive" {
			t.Errorf("empty %d: %+v", status, r)
		}
	}
	c.AttackerResp = Response{Status: 304, Body: hardMarker}
	if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
		t.Errorf("304 marker body: %+v", r)
	}
}

// Content-type confusion must not hide or invent a leak:
// the marker confirms in XML/CSV/form/JSONP shapes and in
// a UTF-16-style NUL-separated rendering, while non-JSON
// redacted/login shapes stay inconclusive, not FP-empty.
func TestWave5AMContentTypeShapes(t *testing.T) {
	utf16 := strings.Join(strings.Split(hardMarker, ""), "\x00") + "\x00"
	for name, body := range map[string]string{
		"xml":   "<order><note>" + hardMarker + "</note></order>",
		"csv":   "101," + hardMarker + "\n",
		"form":  "note=" + hardMarker,
		"jsonp": `cb({"note":"` + hardMarker + `"})`,
		"utf16": utf16,
	} {
		c := hardCase()
		c.AttackerResp = Response{Status: 200, Body: body}
		if r := hardVerdict(t, c); r.Verdict != "confirmed_leak" {
			t.Errorf("%s marker: %+v", name, r)
		}
	}
	for name, body := range map[string]string{
		"html-login":   "<html><body>Please log in</body></html>",
		"xml-redacted": "<order><note>redacted</note></order>",
	} {
		c := hardCase()
		c.AttackerResp = Response{Status: 200, Body: body}
		if r := hardVerdict(t, c); r.Verdict != "inconclusive" {
			t.Errorf("%s: %+v", name, r)
		}
	}
}
