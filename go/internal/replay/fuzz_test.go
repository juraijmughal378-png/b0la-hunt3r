package replay

import (
	"strings"
	"testing"
)

// Regression (fuzz wave 2026-12-23, corpus seed
// 1508d30660a31c8e): a truncated earlier value consumed
// the real credential key's opening quote, leaving a bare
// password":"…" key whose value stood in the trace. The
// bare-key and truncated-value spellings must redact too,
// while an ordinary field beside them stays readable.
func TestMaskBodySecretsBareAndTruncatedKey(t *testing.T) {
	fixture := "bare" + "Key" + "Fixture" + "67890"
	for _, body := range []string{
		"0\"pAssword\":\"\n{\"password\":\"" + fixture + "\"}",
		`0"pAssword":"{"password":"` + fixture + `"}`,
		`password":"` + fixture + `"`,
		`'password':'` + fixture + `'`,
		`{"password":"` + fixture, // truncated, no closing quote
		`password":"` + fixture,   // bare and truncated
	} {
		if got := maskBodySecrets(body); strings.Contains(got, fixture) {
			t.Errorf("maskBodySecrets(%q) = %q, fixture survived", body, got)
		}
		if got := scrubHeaderValueSecrets(body); strings.Contains(got, fixture) {
			t.Errorf("scrubHeaderValueSecrets(%q) = %q, fixture survived", body, got)
		}
	}
	benign := `{"note":"ok","password":"` + fixture + `","count":3}`
	if got := maskBodySecrets(benign); strings.Contains(got, fixture) ||
		!strings.Contains(got, `"note":"ok"`) {
		t.Errorf("maskBodySecrets(%q) = %q, want fixture gone, note kept", benign, got)
	}
}

// Added 2026-12-23 fuzz wave: this package had no fuzz
// target, yet its pure helpers decide what may ride into
// another identity's replay and what a trace may keep.
// Arbitrary method/header/URL/body inputs must never
// panic; a carryable header value must stay on the
// allowlist grammar, a planted credential or canary
// marker must never survive the trace scrubbers, and a
// planted _method=DELETE tunnel must always surface as a
// non-destructive-verb refusal, never hide behind a safe
// first spelling. Secret fixtures are built by
// concatenation only, so no credential-shaped literal
// ever lands in the repo.
func FuzzReplayGuards(f *testing.F) {
	f.Add("GET", "Accept", "application/json",
		"http://127.0.0.1:8080/api/documents/42", "")
	f.Add("delete", "Authorization", "Bearer x",
		"http://127.0.0.1/x?_method=GET&_method=DELETE", "_method=PUT")
	f.Add(" QUERY ", "Content-Type", "multipart/form-data; boundary=abc123",
		"http://user:pass@127.0.0.1/x;token=abc#frag", `{"_method":"PATCH"}`)
	f.Add("", "X-Api-Version", "2024-06-01",
		"http://127.0.0.1/x?next=%2Fy%3Ftoken%3Dabc", "a=1&_method[]=DELETE")
	f.Add("POST", "Accept-Language", "en-US,en;q=0.9",
		"://not a url?token=abc", `{"password":"x","token":{"nested":"y"}}`)
	f.Add("\x00\xff", "Accept", strings.Repeat("a/", 600),
		"http://127.0.0.1/"+strings.Repeat("%2e", 200), strings.Repeat("[", 500))
	f.Add("HEAD", "Access-Control-Request-Headers", "x-custom, content-type",
		"http://127.0.0.1/x?tok%2565n=abc", "b0la-canary-0123456789abcdef0123456789abcdef")

	f.Fuzz(func(t *testing.T, method, headerName, headerValue,
		rawURL, body string) {
		// Bound each input so one execution stays cheap;
		// 8 KiB still crosses every length cap under test
		// (the 1024-byte carryable-value limit included).
		capInput := func(s string) string {
			if len(s) > 8192 {
				return s[:8192]
			}
			return s
		}
		method, headerName, headerValue = capInput(method),
			capInput(headerName), capInput(headerValue)
		rawURL, body = capInput(rawURL), capInput(body)

		// NonDestructive is exactly the safe-verb set,
		// case/space-insensitively — nothing else rides
		// by default.
		wantSafe := false
		switch strings.ToUpper(strings.TrimSpace(method)) {
		case "GET", "HEAD", "OPTIONS", "QUERY":
			wantSafe = true
		}
		if got := NonDestructive(method); got != wantSafe {
			t.Fatalf("NonDestructive(%q)=%v, want %v", method, got, wantSafe)
		}

		// A carryable value implies an allowlisted,
		// non-auth, replay-safe name and a bounded,
		// wire-safe value.
		if CarryableHeaderValue(headerName, headerValue) {
			if !CarryableHeader(headerName) || authShaped(headerName) ||
				replayUnsafeHeader(headerName) {
				t.Fatalf("carryable value under unsafe name %q", headerName)
			}
			v := strings.TrimSpace(headerValue)
			if v == "" || len(v) > 1024 || !validHeaderValue(v) {
				t.Fatalf("carryable value %q outside bounds", headerValue)
			}
			switch normalizedHeaderName(strings.TrimSpace(headerName)) {
			case "accept", "accept-language", "accept-charset",
				"content-type", "content-language",
				"access-control-request-headers",
				"access-control-request-method",
				"api-version", "accept-version",
				"x-api-version", "x-version", "x-client-version":
			default:
				t.Fatalf("carryable value under non-allowlisted name %q",
					headerName)
			}
		}
		if CarryableHeader(headerName) &&
			(authShaped(headerName) || replayUnsafeHeader(headerName)) {
			t.Fatalf("CarryableHeader(%q) true for auth/unsafe name", headerName)
		}

		// Determinism of the pure guards/scrubbers.
		if scrubTraceURL(rawURL) != scrubTraceURL(rawURL) ||
			maskBodySecrets(body) != maskBodySecrets(body) ||
			MaskCanaries(body) != MaskCanaries(body) ||
			methodTunnelVerb(rawURL, body) != methodTunnelVerb(rawURL, body) {
			t.Fatalf("non-deterministic guard for url=%q body=%q", rawURL, body)
		}
		// Masking is idempotent: a trace scrubbed twice
		// (recorder, then report) must not drift.
		if once := MaskCanaries(body); MaskCanaries(once) != once {
			t.Fatalf("MaskCanaries not idempotent for %q", body)
		}

		// Planted credential (concatenation only): it must
		// not survive the URL, body or header scrubbers,
		// whatever arbitrary text surrounds it.
		fixture := "planted" + "Fixture" + "Value" + "12345"
		if !strings.Contains(rawURL, fixture) {
			sep := "?"
			if strings.Contains(rawURL, "?") {
				sep = "&"
			}
			if got := scrubTraceURL(rawURL + sep + "token=" + fixture); strings.Contains(got, fixture) {
				t.Fatalf("planted credential survived scrubTraceURL: %q", got)
			}
		}
		if !strings.Contains(body, fixture) {
			planted := body + "\n{\"password\":\"" + fixture +
				"\"}\ntoken=" + fixture
			if got := maskBodySecrets(planted); strings.Contains(got, fixture) {
				t.Fatalf("planted credential survived maskBodySecrets: %q", got)
			}
		}
		if !strings.Contains(headerValue, fixture) {
			if got := scrubHeaderValueSecrets(headerValue + " token=" + fixture); strings.Contains(got, fixture) {
				t.Fatalf("planted credential survived scrubHeaderValueSecrets: %q", got)
			}
			bearer := "Bear" + "er " + fixture
			if got := scrubHeaderValueSecrets(bearer); strings.Contains(got, fixture) {
				t.Fatalf("planted bearer credential survived scrub: %q", got)
			}
		}

		// Planted canary marker must mask to its hash form,
		// never stay recoverable in the trace copy.
		marker := "b0la-canary-" + strings.Repeat("0123456789abcdef", 2)
		if got := MaskCanaries(body + " " + marker); strings.Contains(got, marker) {
			t.Fatalf("planted canary marker survived MaskCanaries: %q", got)
		}

		// A planted _method=DELETE tunnel in the body must
		// always surface as some non-destructive verb: a
		// safe first spelling may not hide the write.
		if got := methodTunnelVerb(rawURL, body+"&_method=DELETE&"); got == "" || NonDestructive(got) {
			t.Fatalf("planted _method=DELETE tunnel judged %q (url=%q body=%q)",
				got, rawURL, body)
		}
		if got := methodTunnelVerb(rawURL, body); got != strings.ToUpper(strings.TrimSpace(got)) {
			t.Fatalf("methodTunnelVerb %q not normalised", got)
		}
	})
}
