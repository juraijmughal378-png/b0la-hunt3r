package fptriage

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// Lane C (2026-12-31): adversarial proof-core hardening.
// The oracle already decodes wrapped/double-encoded blobs,
// folds case and compatibility identity spellings; fptriage
// searched only whole-value single-pass encodings with a
// weaker identity fold, so the same records confirmed here
// when a control carried the marker encoded, and missed a
// leak when the attacker record did.

const laneCMarker = "alice-private-note-xyz"

func laneCCase() Case {
	return Case{ID: "c1", Method: "GET", Path: "/orders/101", Owner: "alice", Attacker: "bob",
		PrivateMarkers: []string{laneCMarker},
		OwnerResponse:  Response{Status: 200, Body: `{"note":"` + laneCMarker + `"}`},
		AttackerResp:   Response{Status: 200, Body: `{"note":"` + laneCMarker + `"}`}}
}

func laneCBuild(t *testing.T, c Case) Row {
	t.Helper()
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return rep.Rows[0]
}

func laneCEncodedForms() map[string]string {
	wrapped := base64.StdEncoding.EncodeToString([]byte("x" + laneCMarker + "y"))
	var lines []string
	for i := 0; i < len(wrapped); i += 16 {
		end := i + 16
		if end > len(wrapped) {
			end = len(wrapped)
		}
		lines = append(lines, wrapped[i:end])
	}
	var u16 []byte
	for _, r := range laneCMarker {
		u16 = append(u16, byte(r), 0)
	}
	hexed := hex.EncodeToString([]byte(laneCMarker))
	var pairs []string
	for i := 0; i < len(hexed); i += 2 {
		pairs = append(pairs, hexed[i:i+2])
	}
	return map[string]string{
		"base64-wrapped":     wrapped,
		"base64-double":      base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte(laneCMarker)))),
		"base64-mime":        strings.Join(lines, "\n"),
		"base64-utf16le":     base64.StdEncoding.EncodeToString(u16),
		"hex-spaced":         strings.Join(pairs, " "),
		"double-url":         "alice%252Dprivate%252Dnote%252Dxyz",
		"url-of-html":        "alice%26%2345%3Bprivate-note-xyz",
		"json-escape+url":    `alice%2Dprivate-note-\u0078yz`,
		"js-hex-escape":      `alice-private-note-\x78yz`,
		"unicode-brace":      `alice-private-note-\u{78}yz`,
		"css-escape":         `alice-private-note-\78 yz`,
		"quoted-printable":   "alice-private-note-=78yz",
		"case-variant":       strings.ToUpper(laneCMarker),
		"html-tag-split":     "alice-private-<b>note</b>-xyz",
		"html-comment-split": "alice-private-<!--x-->note-xyz",
	}
}

// Every encoded rendering that confirms in the attacker
// record must also explain the marker when a control
// (unauthenticated / attacker-own) carries it: proof and
// downgrade searches are the same search.
func TestLaneCEncodedMarkerSymmetry(t *testing.T) {
	for name, body := range laneCEncodedForms() {
		c := laneCCase()
		c.AttackerResp.Body = body
		if r := laneCBuild(t, c); r.Verdict != "confirmed_leak" {
			t.Errorf("%s attacker: got %s, want confirmed_leak", name, r.Verdict)
		}
		c = laneCCase()
		c.Unauthenticated = &Response{Status: 200, Body: body}
		if r := laneCBuild(t, c); r.Verdict != "false_positive_public" {
			t.Errorf("%s unauthenticated: got %s, want false_positive_public", name, r.Verdict)
		}
		c = laneCCase()
		c.AttackerOwn = &Response{Status: 200, Body: body}
		if r := laneCBuild(t, c); r.Verdict == "confirmed_leak" {
			t.Errorf("%s attacker-own: confirmed despite own record carrying marker", name)
		}
	}
	// Positive/negative controls: plain marker confirms, a
	// different encoded value does not.
	if r := laneCBuild(t, laneCCase()); r.Verdict != "confirmed_leak" {
		t.Fatalf("plain control: %+v", r)
	}
	c := laneCCase()
	c.AttackerResp.Body = base64.StdEncoding.EncodeToString([]byte("xbob-public-note-xyz"))
	if r := laneCBuild(t, c); r.Verdict == "confirmed_leak" {
		t.Fatalf("negative control confirmed: %+v", r)
	}
	// NFD rendering of an NFC marker is the same text.
	c = laneCCase()
	c.PrivateMarkers = []string{"café-private-note-xyz"}
	c.OwnerResponse.Body = "café-private-note-xyz"
	c.AttackerResp.Body = "cafe\u0301-private-note-xyz"
	if r := laneCBuild(t, c); r.Verdict != "confirmed_leak" {
		t.Errorf("NFD marker: got %s", r.Verdict)
	}
}

// A 4-7 character marker is a substring of ordinary hashes,
// years and IDs; it cannot carry a confirmed_leak. The
// oracle's private-value floor is 8; markers share it.
func TestLaneCWeakMarkersRejected(t *testing.T) {
	for _, m := range []string{"2026", "ab12", "a1b2c3", "note-xy", "12345678", "aaaaaaaa"} {
		c := laneCCase()
		c.PrivateMarkers = []string{m}
		c.OwnerResponse.Body = "owner " + m
		c.AttackerResp.Body = "attacker " + m
		if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
			t.Errorf("weak marker %q accepted", m)
		}
	}
	// Control: an 8+ character distinctive marker still works.
	c := laneCCase()
	c.PrivateMarkers = []string{"note-xyz-9"}
	c.OwnerResponse.Body = "note-xyz-9"
	c.AttackerResp.Body = "note-xyz-9"
	if r := laneCBuild(t, c); r.Verdict != "confirmed_leak" {
		t.Fatalf("control marker: %+v", r)
	}
}

// Compatibility/invisible spellings of the owner must not
// pose as a distinct attacker (oracle/proofcontract fold
// these; fptriage's fold did not).
func TestLaneCIdentityFolding(t *testing.T) {
	for _, atk := range []string{
		"𝐚lice", "ⓐlice", "alice\u0301", "alice\u2800",
		"alice\u3164", "alice\u17b4", "alice\u180b",
		"alice\ufe0f", "alice\u20e3", "alice。", "alice｡",
		"alıce",
	} {
		c := laneCCase()
		c.Attacker = atk
		if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
			t.Errorf("attacker %q accepted as distinct from owner", atk)
		}
	}
	c := laneCCase()
	c.Owner = "café"
	c.Attacker = "cafe\u0301"
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
		t.Error("NFD attacker accepted as distinct from NFC owner")
	}
	// Control: a genuinely different attacker still builds.
	if r := laneCBuild(t, laneCCase()); r.Verdict != "confirmed_leak" {
		t.Fatalf("control: %+v", r)
	}
}

// ParseReport must refuse a row whose reason belongs to a
// different verdict: a forged report could otherwise carry
// an enforced verdict with a confirmed-leak reason (or the
// reverse) past recount validation.
func TestLaneCParseReportReasonVerdictMismatch(t *testing.T) {
	rep, err := Build(Input{Cases: []Case{laneCCase()}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("control report rejected: %v", err)
	}
	mutate := func(verdict, reason string) []byte {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		row := m["rows"].([]any)[0].(map[string]any)
		row["verdict"] = verdict
		row["reason"] = reason
		m["confirmed_leak"] = float64(0)
		if verdict == "confirmed_leak" {
			m["confirmed_leak"] = float64(1)
		} else {
			m[verdict] = float64(1)
			row["markers_in_attacker"] = float64(0)
		}
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	confirmedReason := "private marker(s) from the owner baseline appear in the attacker response and not unauthenticated"
	for _, tc := range []struct{ verdict, reason string }{
		{"enforced", confirmedReason},
		{"confirmed_leak", "attacker replay was refused; no private data in the supplied record"},
		{"false_positive_public", "attacker got a success status with an empty/redacted body and no owner marker; silent enforcement, not a leak"},
		{"inconclusive", confirmedReason},
		{"false_positive_empty_redacted", confirmedReason},
		{"false_positive_session_alias", confirmedReason},
	} {
		if _, err := ParseReport(mutate(tc.verdict, tc.reason)); err == nil {
			t.Errorf("verdict %s with foreign reason accepted", tc.verdict)
		}
	}
}

// Soft-200 and state-changing shapes stay inconclusive, and
// a state-changing leak still confirms (positive control).
func TestLaneCSoft200AndStateChanging(t *testing.T) {
	for _, body := range []string{
		`<html><form action="/login">Sign in</form></html>`,
		`{"error":"session expired","code":401}`,
		`{"data":null,"success":true}`,
	} {
		c := laneCCase()
		c.AttackerResp.Body = body
		if r := laneCBuild(t, c); r.Verdict == "confirmed_leak" || r.Verdict == "enforced" {
			t.Errorf("soft-200 %q: got %s", body, r.Verdict)
		}
	}
	c := laneCCase()
	c.Method = "DELETE"
	if r := laneCBuild(t, c); r.Verdict != "confirmed_leak" || !r.StateChanging {
		t.Fatalf("DELETE with marker: %+v", r)
	}
	c = laneCCase()
	c.Method = "DELETE"
	c.AttackerResp = Response{Status: 204, Body: ""}
	if r := laneCBuild(t, c); r.Verdict != "inconclusive" {
		t.Fatalf("DELETE empty ack: %+v", r)
	}
}

// Wave 2: an identity made only of invisible fillers names
// nobody; a marker split across header values is not
// disclosed by either; public readability still does not
// authorise a DELETE returning the marker.
func TestLaneCInvisibleIdentityAndHeaderSplit(t *testing.T) {
	c := laneCCase()
	c.Attacker = "\u2800\ufe0f"
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
		t.Error("invisible-only attacker accepted")
	}
	c = laneCCase()
	c.AttackerResp = Response{Status: 200, Body: "{}",
		Headers: map[string][]string{"X-A": {"alice-private-"}, "X-B": {"note-xyz"}}}
	if r := laneCBuild(t, c); r.Verdict == "confirmed_leak" {
		t.Errorf("marker split across headers confirmed: %+v", r)
	}
	c = laneCCase()
	c.Method = "DELETE"
	c.Visibility = "public"
	if r := laneCBuild(t, c); r.Verdict != "confirmed_leak" {
		t.Errorf("public DELETE with marker: %+v", r)
	}
	// Control: plain case still confirms.
	if r := laneCBuild(t, laneCCase()); r.Verdict != "confirmed_leak" {
		t.Fatalf("control: %+v", r)
	}
}

// Marker/ID duplicate checks share the identity fold:
// case, accent and compatibility respellings of one marker
// or case ID are duplicates, not two proofs.
func TestLaneCFoldedDuplicatesRejected(t *testing.T) {
	for _, markers := range [][]string{
		{"alice-private-note-xyz", "ALICE-PRIVATE-NOTE-XYZ"},
		{"café-private-note-xyz", "cafe-private-note-xyz"},
		{"𝐚lice-private-note-xyz", "alice-private-note-xyz"},
	} {
		c := laneCCase()
		c.PrivateMarkers = markers
		c.OwnerResponse.Body = markers[0]
		c.AttackerResp.Body = markers[0]
		if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
			t.Errorf("folded duplicate markers %q accepted", markers)
		}
	}
	c1, c2 := laneCCase(), laneCCase()
	c2.ID = "𝐜1"
	if _, err := Build(Input{Cases: []Case{c1, c2}}, Options{}); err == nil {
		t.Error("compatibility-folded duplicate case ID accepted")
	}
}

// Ground truth may itself be encoded in the owner
// baseline; the same search must find it there.
func TestLaneCEncodedOwnerBaseline(t *testing.T) {
	c := laneCCase()
	c.OwnerResponse.Body = base64.StdEncoding.EncodeToString([]byte("x" + laneCMarker + "y"))
	if r := laneCBuild(t, c); r.Verdict != "confirmed_leak" {
		t.Fatalf("encoded owner baseline: %+v", r)
	}
}
