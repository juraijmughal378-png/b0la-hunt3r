package fptriage

// Wave3 lane C adversarial (2026-12-31): decoy padding
// exhausted the bounded blob/variant search before the
// real encoded marker and Build still concluded
// "enforced". A truncated search must never clean, and a
// base64-wrapped marker must be found at any alignment.

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const wave3Marker = "alice-private-marker-7f3a"

func wave3Case(atkBody string, atkStatus int) Input {
	return Input{Cases: []Case{{
		ID: "c1", Method: "GET", Path: "/api/orders/1",
		Owner: "alice", Attacker: "bob",
		PrivateMarkers:  []string{wave3Marker},
		OwnerResponse:   Response{Status: 200, Body: `{"note":"` + wave3Marker + `"}`},
		AttackerResp:    Response{Status: atkStatus, Body: atkBody},
		Unauthenticated: &Response{Status: 401, Body: `{"error":"login"}`},
	}}}
}

func wave3Decoys(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(base64.StdEncoding.EncodeToString(
			[]byte("decoy-token-value-xxxx")))
		b.WriteByte(' ')
	}
	return b.String()
}

func TestWave3LaneCDecoyPaddingCannotEnforce(t *testing.T) {
	// Base64-wrapped marker after 3000 decoy blob tokens:
	// alignment-core search finds it despite the cap.
	real := base64.StdEncoding.EncodeToString(
		[]byte("xx" + wave3Marker + "yy"))
	rep, err := Build(wave3Case(wave3Decoys(3000)+real, 403), Options{})
	if err != nil || rep.Rows[0].Verdict != "confirmed_leak" {
		t.Fatalf("decoy+wrapped: err=%v verdict=%s", err, rep.Rows[0].Verdict)
	}
	// Double-base64-wrapped marker after decoys: core
	// search cannot see through two layers and blob
	// decoding is capped, so absence is unproven —
	// inconclusive, never enforced, and the report must
	// round-trip through ParseReport.
	double := base64.StdEncoding.EncodeToString([]byte(
		"pad" + base64.StdEncoding.EncodeToString(
			[]byte("xx"+wave3Marker+"yy"))))
	rep, err = Build(wave3Case(wave3Decoys(3000)+double, 403), Options{})
	if err != nil || rep.Rows[0].Verdict != "inconclusive" {
		t.Fatalf("decoy+double: err=%v verdict=%s", err, rep.Rows[0].Verdict)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("truncated-search report does not round-trip: %v", err)
	}
	// Same padding on a success empty-ish shape must not
	// become false_positive_empty_redacted either.
	rep, err = Build(wave3Case(wave3Decoys(3000)+double, 200), Options{})
	if err != nil || rep.Rows[0].Verdict != "inconclusive" {
		t.Fatalf("decoy+double 200: err=%v verdict=%s", err, rep.Rows[0].Verdict)
	}
}

func TestWave3LaneCControlTruncationCannotConfirm(t *testing.T) {
	// Marker plain in attacker, but the unauthenticated
	// control search is truncated by decoys and actually
	// carries the marker double-encoded: a public
	// explanation cannot be excluded, so no confirmation.
	in := wave3Case(wave3Marker, 200)
	double := base64.StdEncoding.EncodeToString([]byte(
		"pad" + base64.StdEncoding.EncodeToString(
			[]byte("xx"+wave3Marker+"yy"))))
	in.Cases[0].Unauthenticated = &Response{
		Status: 200, Body: wave3Decoys(3000) + double}
	rep, err := Build(in, Options{})
	if err != nil || rep.Rows[0].Verdict != "inconclusive" {
		t.Fatalf("control truncated: err=%v verdict=%s",
			err, rep.Rows[0].Verdict)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("control-truncated report round-trip: %v", err)
	}
}

func TestWave3LaneCHomoglyphAndLigatureMarker(t *testing.T) {
	// Cyrillic а (U+0430) for the first a: identity
	// folding and the canary match treat this as the
	// same text; body search must too.
	homo := strings.Replace(wave3Marker, "a", "а", 1)
	rep, err := Build(wave3Case(homo, 200), Options{})
	if err != nil || rep.Rows[0].Verdict != "confirmed_leak" {
		t.Fatalf("homoglyph: err=%v verdict=%s", err, rep.Rows[0].Verdict)
	}
	// Ligature ﬁ inside a marker spelling.
	in := wave3Case("conﬁrmed-private-value-99", 200)
	in.Cases[0].PrivateMarkers = []string{"confirmed-private-value-99"}
	in.Cases[0].OwnerResponse.Body = "confirmed-private-value-99"
	rep, err = Build(in, Options{})
	if err != nil || rep.Rows[0].Verdict != "confirmed_leak" {
		t.Fatalf("ligature: err=%v verdict=%s", err, rep.Rows[0].Verdict)
	}
	// Symmetry: homoglyph spelling in the unauthenticated
	// control downgrades exactly like the plain spelling.
	in = wave3Case(wave3Marker, 200)
	in.Cases[0].Unauthenticated = &Response{Status: 200, Body: homo}
	rep, err = Build(in, Options{})
	if err != nil || rep.Rows[0].Verdict != "false_positive_public" {
		t.Fatalf("homoglyph control: err=%v verdict=%s",
			err, rep.Rows[0].Verdict)
	}
}

func TestWave3LaneCBase64AlignmentCores(t *testing.T) {
	// Wrapped at every prefix alignment, both alphabets,
	// with suffix bytes: found without blob decoding.
	for prefix := 0; prefix < 5; prefix++ {
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.URLEncoding,
			base64.RawStdEncoding, base64.RawURLEncoding,
		} {
			blob := enc.EncodeToString([]byte(
				strings.Repeat("p", prefix) + wave3Marker + "suffix!"))
			rep, err := Build(wave3Case("x "+blob+" y", 200), Options{})
			if err != nil || rep.Rows[0].Verdict != "confirmed_leak" {
				t.Fatalf("prefix=%d enc=%v verdict=%s err=%v",
					prefix, enc, rep.Rows[0].Verdict, err)
			}
		}
	}
}
