package differ

import (
	"strings"
	"testing"
)

// Wave 14 (extra): an ISO-shaped string with an impossible
// UTC offset is a lookalike and stays content, in JSON and
// in free text; real offsets (colon, compact, hour-only,
// fractional seconds before the offset) still mask.
func TestWave14ISOOffsetRangeChecked(t *testing.T) {
	for _, lookalike := range []string{
		"2026-12-01T10:00:00+99:99",
		"2026-12-01T10:00:00+24:00",
		"2026-12-01T10:00:00-05:60",
		"2026-12-01T10:00:00+9960",
		"2026-12-01T10:00+99",
	} {
		a := `{"note":"` + lookalike + `"}`
		b := `{"note":"2027-01-01T10:00:00+05:30"}`
		if Diff(a, b).Equal {
			t.Errorf("lookalike %q normalised equal to a real timestamp", lookalike)
		}
		if got := NormalizeBody(a); !strings.Contains(got, lookalike) {
			t.Errorf("lookalike %q masked away: %s", lookalike, got)
		}
		if got := NormalizeBody("at " + lookalike + " done"); !strings.Contains(got, lookalike) {
			t.Errorf("text lookalike %q masked away: %s", lookalike, got)
		}
	}
	for _, real := range []string{
		"2026-12-01T10:00:00+05:30",
		"2026-12-01T10:00:00-1200",
		"2026-12-01T10:00+14",
		"2026-12-01T10:00:00.123+05:30",
		"2026-12-01T10:00:00Z",
	} {
		a := `{"note":"` + real + `"}`
		b := `{"note":"2027-06-15T23:59:59Z"}`
		if !Diff(a, b).Equal {
			t.Errorf("real timestamp %q not masked: %+v", real, Diff(a, b).Differences)
		}
	}
}

// Wave 14 (extra): a secret explicitly embedded in an ID
// value must not leak into normalised output or a diff
// excerpt, while the identifier itself — a UUID, long hex,
// epoch string or a bare JWT under an ID key — stays
// signal and keeps different IDs different.
func TestWave14EmbeddedSecretUnderIDKeyMasked(t *testing.T) {
	secrets := []string{"hunter2secret", "otherpass99", "tokvalue12345"}
	a := `{"owner_id":"password=` + secrets[0] + `"}`
	b := `{"owner_id":"password=` + secrets[1] + `"}`
	for _, body := range []string{a, b} {
		if got := NormalizeBody(body); strings.Contains(got, "hunter2") ||
			strings.Contains(got, "otherpass") {
			t.Fatalf("secret under id key leaked: %s", got)
		}
	}
	res := Diff(a, `{"owner_id":"plain-id-7"}`)
	for _, d := range res.Differences {
		if strings.Contains(d.A+d.B+d.Path, secrets[0]) {
			t.Fatalf("secret under id key leaked into diff: %+v", d)
		}
	}
	// Bearer credential and URL userinfo under an ID key.
	for _, body := range []string{
		`{"token_id":"Bearer ` + secrets[2] + `"}`,
		`{"token_id":"https://user:` + secrets[0] + `@example.test/x"}`,
	} {
		if got := NormalizeBody(body); strings.Contains(got, secrets[0]) ||
			strings.Contains(got, secrets[2]) {
			t.Fatalf("embedded credential under id key leaked: %s", got)
		}
	}
	// The identifier shapes themselves stay signal.
	jwtA, jwtB := fakeJWT(t), strings.Replace(fakeJWT(t), "YWxpY2U", "Ym9i", 1)
	if jwtA == jwtB {
		jwtB = jwtA + "x"
	}
	for _, pair := range [][2]string{
		{`{"id":"3f6b8f2e-1234-4a5b-9c8d-0123456789ab"}`, `{"id":"9c8d7e6f-5678-4b3a-a2b1-fedcba987654"}`},
		{`{"id":"` + strings.Repeat("a", 64) + `"}`, `{"id":"` + strings.Repeat("b", 64) + `"}`},
		{`{"order_id":"1764750000"}`, `{"order_id":"1764750001"}`},
		{`{"id":"` + jwtA + `"}`, `{"id":"` + jwtB + `"}`},
		{`{"token_id":"abc123"}`, `{"token_id":"xyz999"}`},
	} {
		if Diff(pair[0], pair[1]).Equal {
			t.Errorf("different ids normalised equal: %s vs %s", pair[0], pair[1])
		}
	}
	// A canary marker inside an ID value is still proof
	// material and survives; the secret around it does not.
	canary := "b0la-canary-" + strings.Repeat("ab", 16)
	got := NormalizeBody(`{"owner_id":"password=` + secrets[0] + ` ` + canary + `"}`)
	if !strings.Contains(got, canary) || strings.Contains(got, secrets[0]) {
		t.Fatalf("canary/secret handling under id key: %s", got)
	}
}

// Wave 14 (extra): hand-built cyclic values terminate at
// the depth cap instead of overflowing, and state values
// under secret keys (bool/null/empty) stay distinct while
// numeric secret values mask.
func TestWave14CyclicAndSecretState(t *testing.T) {
	m := map[string]any{"id": 7}
	m["self"] = m
	if NormalizeValue(m) == nil {
		t.Fatal("cyclic map normalised to nil")
	}
	s := []any{nil}
	s[0] = s
	if NormalizeValue(s) == nil {
		t.Fatal("cyclic slice normalised to nil")
	}
	if !Diff(`{"password":123456}`, `{"password":999999}`).Equal {
		t.Fatal("numeric password values not masked")
	}
	for _, pair := range [][2]string{
		{`{"password":true}`, `{"password":false}`},
		{`{"password":null}`, `{"password":"x"}`},
		{`{"password":""}`, `{"password":"x"}`},
		{`{"session_id":"abc123"}`, `{"session_id":""}`},
	} {
		if Diff(pair[0], pair[1]).Equal {
			t.Errorf("secret state change normalised equal: %s vs %s", pair[0], pair[1])
		}
	}
	if !Diff(`{"session_id":"abc123"}`, `{"session_id":"xyz999"}`).Equal {
		t.Fatal("session_id credential values not masked")
	}
}
