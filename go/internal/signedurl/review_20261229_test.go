package signedurl

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: jwtClaims read millisecond-scale
// iat/exp as milliseconds (matching epochSeconds) but
// not microsecond-scale claims, so a one-hour JWT
// minted with microsecond NumericDates proved a
// 3.6-billion-second lifetime and inventoried loud
// long-lived. epochSeconds already reads the same
// scale as microseconds for plain epoch parameters.
func TestReview20261229JWTMicrosecondClaims(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	mkToken := func(iat, exp int64) string {
		return enc([]byte(`{"alg":"none"}`)) + "." +
			enc([]byte(fmt.Sprintf(`{"iat":%d,"exp":%d}`, iat, exp))) +
			"." + strings.Repeat("s", 8)
	}
	one := func(iat, exp int64) Entry {
		t.Helper()
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://cdn.example/o?token=" + mkToken(iat, exp),
		}})
		if len(entries) != 1 {
			t.Fatalf("iat=%d exp=%d: %+v", iat, exp, entries)
		}
		return entries[0]
	}
	const issued = int64(1767225600)
	// Microsecond claims, one-hour lifetime.
	if e := one(issued*1_000_000, (issued+3600)*1_000_000); e.Verdict != VerdictShortLived ||
		e.MaxLifetimeSeconds != 3600 {
		t.Errorf("microsecond JWT: %+v, want short-lived 3600", e)
	}
	// Positive controls: a genuinely long microsecond
	// window still proves long-lived, and second /
	// millisecond spellings are unchanged.
	if e := one(issued*1_000_000, (issued+2592000)*1_000_000); e.Verdict != VerdictLongLived ||
		e.MaxLifetimeSeconds != 2592000 {
		t.Errorf("long microsecond JWT: %+v, want long-lived 2592000", e)
	}
	if e := one(issued, issued+3600); e.MaxLifetimeSeconds != 3600 {
		t.Errorf("second JWT changed: %+v", e)
	}
	if e := one(issued*1000, (issued+3600)*1000); e.MaxLifetimeSeconds != 3600 {
		t.Errorf("millisecond JWT changed: %+v", e)
	}
}
