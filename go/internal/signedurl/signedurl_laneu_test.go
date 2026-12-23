package signedurl

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane U adversarial review (2026-12-23): expire/expire_at
// expiry parameters read as "no expiry", issue/expiry
// pairs only recognised under one spelling each, duration
// units (ms/min/y, ISO-8601) unjudgeable, and JWT claims
// at millisecond scale or stringified misjudged. Signature
// values never print in any case.

func laneUOne(t *testing.T, url string) Entry {
	t.Helper()
	entries := Analyze([]models.Exchange{ex("alice", "GET", url, 200, "")})
	if len(entries) != 1 {
		t.Fatalf("%s entries = %+v, want 1", url, entries)
	}
	if strings.Contains(entries[0].Detail(), "sigvalue") {
		t.Fatalf("signature value leaked: %s", entries[0].Detail())
	}
	return entries[0]
}

// An expiry parameter under the expire/expire_at spelling
// is an expiry: unjudgeable alone, never "no expiry".
func TestLaneUExpireParamSpellings(t *testing.T) {
	for _, tc := range []struct{ url, param string }{
		{"https://b.example.test/o?sig=sigvalue&expire_at=1893456000", "expire_at"},
		{"https://b.example.test/o?sig=sigvalue&expire=1893456000", "expire"},
		{"https://b.example.test/o?sig=sigvalue&valid_to=1893456000", "valid_to"},
	} {
		e := laneUOne(t, tc.url)
		if e.Verdict != VerdictUnjudgeable || e.Param != tc.param {
			t.Fatalf("%s entry = %+v, want unjudgeable via %s", tc.url, e, tc.param)
		}
	}
	// A weak signature beside expire_at is still a minted link.
	e := laneUOne(t, "https://b.example.test/o?token=sigvalue&expire_at=1893456000")
	if e.Verdict != VerdictUnjudgeable {
		t.Fatalf("weak+expire_at entry = %+v", e)
	}
}

// Issue and expiry instants prove the window under any of
// their spellings, not only iat+exp / X-Amz-Date+Expires.
func TestLaneUIssueExpiryPairSpellings(t *testing.T) {
	// 1700000000 -> 1702592000 is exactly 30 days: long-lived.
	for _, url := range []string{
		"https://b.example.test/o?sig=sigvalue&iat=1700000000&expires=1702592000",
		"https://b.example.test/o?sig=sigvalue&issued_at=1700000000&expires_at=1702592000",
		"https://b.example.test/o?sig=sigvalue&valid_from=1700000000&valid_until=1702592000",
		"https://b.example.test/o?sig=sigvalue&nbf=1700000000&exp=1702592000",
		"https://b.example.test/o?X-Amz-Signature=sigvalue&X-Amz-Date=20231114T221320Z&exp=1702592000",
	} {
		e := laneUOne(t, url)
		if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
			t.Fatalf("%s entry = %+v, want long-lived 2592000", url, e)
		}
	}
	// Expiry before issue still proves nothing.
	e := laneUOne(t, "https://b.example.test/o?sig=sigvalue&issued_at=1702592000&expires_at=1700000000")
	if e.Verdict != VerdictUnjudgeable {
		t.Fatalf("reversed pair entry = %+v, want unjudgeable", e)
	}
}

func TestLaneUDurationUnits(t *testing.T) {
	for _, tc := range []struct {
		value string
		life  int64
	}{
		{"2592000000ms", 2592000},
		{"43200min", 2592000},
		{"1y", 365 * 86400},
		{"P30D", 2592000},
		{"P4W", 2419200},
		{"PT720H", 2592000},
		{"P30DT12H", 2635200},
	} {
		e := laneUOne(t, "https://b.example.test/o?sig=sigvalue&expires_in="+tc.value)
		if e.MaxLifetimeSeconds != tc.life || e.Verdict != VerdictLongLived {
			t.Fatalf("expires_in=%s entry = %+v, want life %d long-lived", tc.value, e, tc.life)
		}
	}
	// Calendar months stay unjudgeable, not guessed.
	e := laneUOne(t, "https://b.example.test/o?sig=sigvalue&expires_in=P1M")
	if e.Verdict != VerdictUnjudgeable {
		t.Fatalf("P1M entry = %+v, want unjudgeable", e)
	}
}

// JWT iat/exp at millisecond scale, or stringified, prove
// the same window as plain seconds claims.
func TestLaneUJWTClaimScales(t *testing.T) {
	mk := func(payload string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".sigvalue"
	}
	for _, payload := range []string{
		`{"iat":1700000000,"exp":1702592000}`,
		`{"iat":1700000000000,"exp":1702592000000}`,
		`{"iat":"1700000000","exp":"1702592000"}`,
	} {
		e := laneUOne(t, "https://b.example.test/dl?token="+mk(payload))
		if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
			t.Fatalf("payload %s entry = %+v, want long-lived 2592000", payload, e)
		}
	}
}
