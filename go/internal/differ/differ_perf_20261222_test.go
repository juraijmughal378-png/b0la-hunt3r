package differ

import (
	"strings"
	"testing"
)

// Behaviour pins for the text-path performance work
// (2026-12-22): candidate-window/prefilter optimisation must
// not change any of these outcomes.
func TestTextPathPerfBehaviourPins(t *testing.T) {
	pad := strings.Repeat("ordinary prose words here. ", 300) // >4096 bytes
	cases := []struct{ name, in, want string }{
		{"long whitespace secret",
			"note password" + strings.Repeat(" ", 100) + "= hunter2 end",
			"note password" + strings.Repeat(" ", 100) + "= " + MaskSecret + " end"},
		{"quoted secret name",
			`prose "api_key": "abc123" tail`,
			`prose "api_key": ` + MaskSecret + ` tail`},
		{"fold long s secret",
			"prose paſſword=hunter2 tail",
			"prose paſſword=" + MaskSecret + " tail"},
		{"secret suffix of word",
			"prose xpassword=hunter2 tail",
			"prose xpassword=" + MaskSecret + " tail"},
		{"adjacent secrets",
			"prose token=abc,password=def tail",
			"prose token=" + MaskSecret + ",password=" + MaskSecret + " tail"},
		{"auth word-char prefix",
			"prose xAuthorization: Bearer abc123 tail",
			"prose xAuthorization: Bearer " + MaskSecret + " tail"},
		{"auth token scheme",
			"prose Authorization: Token abc123 tail",
			"prose Authorization: Token " + MaskSecret + " tail"},
		{"epoch param",
			"prose expires=1999999999 tail",
			"prose expires=" + MaskEpoch + " tail"},
		{"epoch word-char prefix",
			"prose xexpires=1999999999 tail",
			"prose xexpires=1999999999 tail"},
		{"iso param invalid",
			"prose expires=9999-99-99T99:99:99Z tail",
			"prose expires=9999-99-99T99:99:99Z tail"},
		{"uuid",
			"prose trace 550e8400-e29b-41d4-a716-446655440000 tail",
			"prose trace " + MaskUUID + " tail"},
		{"long hex",
			"prose sum " + strings.Repeat("ab", 32) + " tail",
			"prose sum " + MaskHex + " tail"},
		{"short hex kept",
			"prose sum " + strings.Repeat("ab", 15) + "a tail",
			"prose sum " + strings.Repeat("ab", 15) + "a tail"},
		{"iso text",
			"prose at 2026-12-22T10:00:00Z done",
			"prose at " + MaskTime + " done"},
		{"iso text invalid",
			"prose at 9999-99-99T99:99:99Z done",
			"prose at 9999-99-99T99:99:99Z done"},
		{"digest response",
			`prose Digest response="abc123" tail`,
			`prose Digest response=` + MaskSecret + ` tail`},
		{"digest gate long s",
			`prose diſgest response="abc123" tail`,
			`prose diſgest response="abc123" tail`},
		{"hawk kelvin gate",
			`prose HawK mac="abc123" tail`,
			`prose HawK mac=` + MaskSecret + ` tail`},
		{"large cookie",
			pad + "Cookie: abc123; theme=dark",
			pad + "Cookie: " + MaskSecret + "; theme=dark"},
		{"large html csrf",
			pad + `<input type="hidden" name="csrf_token" value="abc123">`,
			pad + `<input type="hidden" name="csrf_token" value="` + MaskSecret + `">`},
		{"large secret at end",
			pad + "password=hunter2",
			pad + "password=" + MaskSecret},
		{"large plain unchanged",
			pad + "nothing rotating here",
			pad + "nothing rotating here"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NormalizeBody(tc.in); got != tc.want {
				t.Errorf("NormalizeBody(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}

// The candidate-window paths must agree with the original
// whole-body regex scans on fragment-assembled strings,
// including fold variants, quotes, separators and scheme
// words in awkward positions.
func TestCandidatePathsMatchRegexScans(t *testing.T) {
	fragments := []string{
		"password=", "password =", "paſſword=", "token=", "api-key:",
		`"api_key": "`, "session=", "csrf_token=", "class=", "expires=",
		"exp=", "iat=", "Authorization: Bearer ", "Authorization: Token ",
		"xAuthorization: Basic ", "Bearer ", "basic ", "hunter2", "abc123",
		"1999999999", "2026-12-22T10:00:00Z", "9999-99-99T99:99:99Z",
		" ", "  ", ",", ";", `"`, "'", "=", ":", "prose", "x", "_",
		"connect.sid=", "aws_secret_access_key=", "HawK mac=", "Digest ",
		`response="abc"`, "550e8400-e29b-41d4-a716-446655440000",
		"0123456789abcdef0123456789abcdef", "Tue, 22 Dec 2026 10:00:00 GMT",
		"Sat, 99 Dec 2026 25:00:00 GMT",
	}
	// Deterministic LCG assembly, no external seed.
	state := uint32(20261222)
	next := func(n int) int {
		state = state*1664525 + 1013904223
		return int(state>>16) % n
	}
	for trial := 0; trial < 3000; trial++ {
		var sb strings.Builder
		for k := 0; k < 12; k++ {
			sb.WriteString(fragments[next(len(fragments))])
		}
		s := sb.String()
		wantSecret := secretKeyRe.ReplaceAllStringFunc(s, func(match string) string {
			groups := secretKeyRe.FindStringSubmatch(match)
			value := strings.Trim(groups[2], `"'`)
			if value == MaskSecret {
				return match
			}
			for _, scheme := range []string{
				"bearer", "basic", "token", "apikey", "api-key",
				"digest", "hawk", "aws4-hmac-sha256",
			} {
				if strings.EqualFold(value, scheme) {
					return match
				}
			}
			return groups[1] + MaskSecret
		})
		if got := replaceSecretKey(s); got != wantSecret {
			t.Fatalf("replaceSecretKey(%q)\n got %q\nwant %q", s, got, wantSecret)
		}
		if got, want := maskTextUUIDs(s), textUUIDRe.ReplaceAllString(s, MaskUUID); got != want {
			t.Fatalf("maskTextUUIDs(%q) = %q, want %q", s, got, want)
		}
		if got, want := maskLongHexRuns(s), textHexRe.ReplaceAllString(s, MaskHex); got != want {
			t.Fatalf("maskLongHexRuns(%q) = %q, want %q", s, got, want)
		}
		wantISO := textISOTimeRe.ReplaceAllStringFunc(s, func(match string) string {
			if validISOTime(match) {
				return MaskTime
			}
			return match
		})
		if got := maskTextISOTimes(s); got != wantISO {
			t.Fatalf("maskTextISOTimes(%q)\n got %q\nwant %q", s, got, wantISO)
		}
		wantRFC := textRFC1123Re.ReplaceAllStringFunc(s, func(match string) string {
			if validRFC1123(match) {
				return MaskTime
			}
			return match
		})
		if got := maskTextRFC1123(s); got != wantRFC {
			t.Fatalf("maskTextRFC1123(%q)\n got %q\nwant %q", s, got, wantRFC)
		}
	}
}

func TestSecretNameSetDerivation(t *testing.T) {
	if secretNames == nil {
		t.Fatal("secretNames nil: expansion failed, fallback path in use")
	}
	for _, name := range []string{
		"aws_secret_access_key", "awssecretaccesskey", "api-key",
		"apikey", "connect.sid", "passwords", "password", "x-goog-date",
		"x_amz_date", "one-time-code", "csrf", "eventvalidation",
	} {
		if !secretNames[name] {
			t.Errorf("secretNames missing %q", name)
		}
	}
	for _, name := range []string{"class", "expires", "theme", "name", "value"} {
		if secretNames[name] {
			t.Errorf("secretNames unexpectedly contains %q", name)
		}
	}
}
