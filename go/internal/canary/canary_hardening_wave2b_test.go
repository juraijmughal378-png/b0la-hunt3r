package canary

import (
	"strings"
	"testing"
)

// Extra wave 2B: a marker echoed upper-cased or
// percent-encoded is still recoverable raw marker material
// in a trace/recording, so masking must catch every
// spelling. Oracle confirmation stays strict (pinned
// waves 27/54): FindMarkers counts only the exact
// canonical spelling, so a transformed echo is masked in
// evidence without being over-claimed as a confirmation.
func TestWave2BMaskMarkersCaseAndPercentSpellings(t *testing.T) {
	marker := "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef"
	for _, body := range []string{
		marker,
		strings.ToUpper(marker),
		"B0la-Canary-" + "0123456789ABCDEF" + "0123456789abcdef",
		"b0la%2dcanary%2d0123456789abcdef0123456789abcdef",
		`{"note":"` + strings.ToUpper(marker) + `"}`,
	} {
		got := MaskMarkers(body)
		if strings.Contains(strings.ToLower(got), marker) ||
			strings.Contains(got, "0123456789abcdef") {
			t.Errorf("MaskMarkers(%q) = %q, marker recoverable", body, got)
		}
		if MaskMarkers(body) != MaskMarkers(strings.Replace(body,
			strings.ToUpper(marker), marker, 1)) && body == strings.ToUpper(marker) {
			t.Errorf("spelling-dependent mask for %q", body)
		}
	}
	if MaskMarkers(strings.ToUpper(marker)) != MaskMarkers(marker) {
		t.Errorf("uppercase mask %q != canonical mask %q",
			MaskMarkers(strings.ToUpper(marker)), MaskMarkers(marker))
	}
	// Confirmation strictness is unchanged.
	if got := FindMarkers(marker); len(got) != 1 || got[0] != marker {
		t.Errorf("FindMarkers(canonical) = %v, want [%s]", got, marker)
	}
	for _, body := range []string{
		strings.ToUpper(marker),
		"b0la%2dcanary%2d0123456789abcdef0123456789abcdef",
		"b0la-canary-" + strings.Repeat("a", 31),
	} {
		if got := FindMarkers(body); len(got) != 0 {
			t.Errorf("FindMarkers(%q) = %v, want none (strict)", body, got)
		}
	}
}

// Endpoint/object-id credential spellings that slipped past
// registration and would print into cleanup lists/reports:
// bare and compound code parameters, passcode/authcode,
// double-percent-encoded separators, and colon/JSON-shaped
// credential text (no '=' for the parameter scan to see).
// Benign code parameters (status_code, country_code) and
// ordinary object references stay registrable.
func TestWave2BEndpointCredentialSpellings(t *testing.T) {
	r := NewRegistry()
	c, err := r.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	bad := []Canary{
		{Marker: c.Marker, OwnerLabel: "alice", SourceEndpoint: "/api/x?code=CODESECRET"},
		{Marker: c.Marker, OwnerLabel: "alice", SourceEndpoint: "/api/x?auth_code=CODESECRET"},
		{Marker: c.Marker, OwnerLabel: "alice", SourceEndpoint: "/api/x?verificationCode=CODESECRET"},
		{Marker: c.Marker, OwnerLabel: "alice", SourceEndpoint: "/api/x?passcode=PASSSECRET"},
		{Marker: c.Marker, OwnerLabel: "alice", SourceEndpoint: "/api/x?authcode=CODESECRET"},
		{Marker: c.Marker, OwnerLabel: "alice", SourceEndpoint: "/api/x?token%253dTOKSECRET"},
		{Marker: c.Marker, OwnerLabel: "alice", ObjectID: `{"token":"TOKSECRET"}`},
		{Marker: c.Marker, OwnerLabel: "alice", SourceEndpoint: "Authorization: Bearer BEARERSECRET"},
		{Marker: c.Marker, OwnerLabel: "alice", ObjectID: "password: PASSSECRET"},
	}
	for _, b := range bad {
		if err := r.Register(b); err == nil {
			t.Errorf("Register(%+v) accepted credential-bearing binding", b)
		} else if strings.Contains(err.Error(), "SECRET") {
			t.Errorf("Register error leaks secret: %v", err)
		}
	}
	good := []Canary{
		{Marker: c.Marker, OwnerLabel: "alice", SourceEndpoint: "/api/notes/note-1?status_code=200&country_code=US"},
		{Marker: c.Marker, OwnerLabel: "alice", ObjectID: "note-1", SourceEndpoint: "http://127.0.0.1:8888/api/notes/note-1"},
	}
	for _, g := range good {
		if err := r.Register(g); err != nil {
			t.Errorf("Register(%+v) refused benign binding: %v", g, err)
		}
	}
}
