package otpguard

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A specifically-named code parameter is inventoried even
// off an OTP endpoint, while generic code/pin parameters
// off an endpoint are not (they are usually OAuth codes or
// unrelated PINs).
func TestSpecificCodeParamOffEndpoint(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/callback?totp=123456"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/reset?verification_code=1234"},
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL: "https://app.example.test/login", RequestBody: "otp=123456"},
		// Generic names off an endpoint: no signal at all.
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL: "https://app.example.test/login", RequestBody: "code=123456"},
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL: "https://app.example.test/login", RequestBody: "pin=1234"},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/callback?code=123456"},
	})
	by := verdicts(entries)
	inURL := 0
	for _, e := range entries {
		if e.Verdict == VerdictCodeInURL {
			if !e.Loud {
				t.Fatalf("code_in_url not loud: %+v", e)
			}
			inURL += e.Hits
		}
	}
	if inURL != 2 {
		t.Fatalf("code_in_url hits = %d, all = %+v", inURL, entries)
	}
	if e, ok := by[VerdictShortCodeAccepted]; !ok || e.Hits != 1 ||
		len(e.Params) != 1 || e.Params[0] != "verification_code:len4" {
		t.Fatalf("short = %+v, all = %+v", e, entries)
	}
	// totp in the query and otp in the body both accepted.
	accepted := 0
	for _, e := range entries {
		if e.Verdict == VerdictCodeAccepted {
			accepted += e.Hits
		}
	}
	if accepted != 2 {
		t.Fatalf("accepted hits = %d, all = %+v", accepted, entries)
	}
}

// Attempt volume also counts specific-parameter submissions
// to a non-OTP template, but generic code submissions to
// the same template never accumulate.
func TestAttemptVolumeSpecificParamOffEndpoint(t *testing.T) {
	mk := func(body string) []models.Exchange {
		out := []models.Exchange{}
		for i := 0; i < attemptVolumeThreshold; i++ {
			out = append(out, models.Exchange{
				IdentityLabel: fmt.Sprintf("user%d", i%2), Method: "POST",
				Status: 401, URL: "https://app.example.test/login",
				RequestBody: body,
			})
		}
		return out
	}
	entries := Analyze(mk("otp=123456"))
	if len(entries) != 1 || entries[0].Verdict != VerdictAttemptVolume ||
		entries[0].Hits != attemptVolumeThreshold || !entries[0].Loud {
		t.Fatalf("specific volume = %+v", entries)
	}
	if !reflect.DeepEqual(entries[0].Identities, []string{"user0", "user1"}) ||
		!reflect.DeepEqual(entries[0].Statuses, []int{401}) ||
		!reflect.DeepEqual(entries[0].Params, []string{"otp:len6"}) {
		t.Fatalf("volume aggregation = %+v", entries[0])
	}
	if entries := Analyze(mk("code=123456")); len(entries) != 0 {
		t.Fatalf("generic volume flagged: %+v", entries)
	}
}

// Hostless, malformed and ordinary traffic is skipped, not
// inventoried and never panics the analysis.
func TestAnalyzeSkipsMalformedAndOrdinaryTraffic(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("nil exchanges = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: ""},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "/auth/otp?otp=123456"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/%zz?otp=123456"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/profile"},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/profile", RequestBody: "name=alice"},
		// Empty and whitespace-only code values are not codes.
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/auth/otp", RequestBody: "otp=&code=%20%20"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/auth/otp?otp="},
	})
	if len(entries) != 0 {
		t.Fatalf("malformed/ordinary traffic flagged: %+v", entries)
	}
}

// Ordering is loud first, then method, then template, then
// verdict — exercised with entries that tie on each key.
func TestAnalyzeOrderingTieBreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/auth/totp", RequestBody: "totp=123456"},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/auth/otp?otp=1234"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/auth/otp?otp=123456"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/auth/mfa?otp=1234"},
	})
	type key struct{ method, template, verdict string }
	got := make([]key, 0, len(entries))
	for _, e := range entries {
		got = append(got, key{e.Method, e.Template, e.Verdict})
	}
	want := []key{
		{"GET", "/auth/mfa", VerdictCodeInURL},
		{"GET", "/auth/mfa", VerdictShortCodeAccepted},
		{"GET", "/auth/otp", VerdictCodeInURL},
		{"POST", "/auth/otp", VerdictCodeInURL},
		{"POST", "/auth/otp", VerdictShortCodeAccepted},
		{"GET", "/auth/otp", VerdictCodeAccepted},
		{"POST", "/auth/totp", VerdictCodeAccepted},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("order = %+v, want %+v", got, want)
	}
}

// Bodies are scanned only up to maxBodyScan: a code before
// the cap is still found in a huge body, one past the cap
// is not scanned at all.
func TestBodyScanCap(t *testing.T) {
	pad := strings.Repeat("x", maxBodyScan)
	early := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/auth/otp",
			RequestBody: "otp=1234&pad=" + pad},
	})
	if len(early) != 1 || early[0].Verdict != VerdictShortCodeAccepted {
		t.Fatalf("early code in huge body = %+v", early)
	}
	late := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/auth/otp",
			RequestBody: "pad=" + pad + "&otp=1234"},
	})
	if len(late) != 0 {
		t.Fatalf("code past scan cap flagged: %+v", late)
	}
}

// Template collapsing: matrix parameters are dropped, an
// all-matrix or empty path is the root, and UUID / 24-hex /
// numeric segments group as {id}.
func TestTemplateOfEdgeCases(t *testing.T) {
	cases := map[string]string{
		"":                             "/",
		"https://app.example.test":     "/",
		"https://app.example.test/":    "/",
		"https://app.example.test/%zz": "/",
		"https://app.example.test/;jsessionid=abc":                            "/",
		"https://app.example.test/auth/otp;jsessionid=abc":                    "/auth/otp",
		"https://app.example.test/auth/;foo/otp":                              "/auth/otp",
		"https://app.example.test/users/42/otp":                               "/users/{id}/otp",
		"https://app.example.test/u/123e4567-e89b-12d3-a456-426614174000/otp": "/u/{id}/otp",
		"https://app.example.test/u/0123456789abcdefABCDEF01/otp":             "/u/{id}/otp",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Errorf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	// Near-miss ID shapes stay literal segments.
	for _, seg := range []string{
		"", "otp", "123e4567xe89b-12d3-a456-426614174000",
		"0123456789abcdefABCDEF0g", "0123456789abcdefABCDEF0",
		"42a",
	} {
		if isIDShaped(seg) {
			t.Errorf("isIDShaped(%q) = true, want false", seg)
		}
	}
	for _, seg := range []string{
		"42", "123e4567-e89b-12d3-a456-426614174000",
		"0123456789abcdefABCDEF01",
	} {
		if !isIDShaped(seg) {
			t.Errorf("isIDShaped(%q) = false, want true", seg)
		}
	}
}

// Submissions to per-user OTP URLs group under one template,
// so attempt volume is measured across identities' URLs.
func TestAttemptVolumeGroupsIDTemplates(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < attemptVolumeThreshold; i++ {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "POST", Status: 401,
			URL: fmt.Sprintf(
				"https://app.example.test/users/%d/otp", 1000+i),
			RequestBody: "otp=123456",
		})
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || entries[0].Verdict != VerdictAttemptVolume ||
		entries[0].Template != "/users/{id}/otp" ||
		entries[0].Hits != attemptVolumeThreshold {
		t.Fatalf("grouped volume = %+v", entries)
	}
}

// Endpoint recognition: whole segments and -/_ separated
// tokens count, lookalike words do not.
func TestIsOTPEndpointVariants(t *testing.T) {
	for _, path := range []string{
		"/auth/otp", "/auth/2fa/setup", "/auth/mfa", "/auth/totp",
		"/auth/otp-verify", "/auth/verify_otp", "/auth/verify-code",
		"/auth/verify_code", "/auth/one-time", "/auth/one_time",
		// Wave 47: one-time-code is an OTP endpoint shape;
		// the earlier false pin documented the old gap.
		"/auth/one-time-code", "/AUTH/OTP", "/otp",
	} {
		if !isOTPEndpoint(path) {
			t.Errorf("isOTPEndpoint(%q) = false, want true", path)
		}
	}
	for _, path := range []string{
		"", "/", "/auth/verify", "/auth/nototp", "/auth/otps",
		"/auth/code", "/profile",
	} {
		if isOTPEndpoint(path) {
			t.Errorf("isOTPEndpoint(%q) = true, want false", path)
		}
	}
}

// Accepted-code boundaries: 5-digit and alphanumeric codes
// earn no verdict, and only 2xx statuses count as accepted.
func TestAcceptedCodeBoundaries(t *testing.T) {
	mk := func(status int, body string) []models.Exchange {
		return []models.Exchange{{IdentityLabel: "alice", Method: "POST",
			Status: status, URL: "https://app.example.test/auth/otp",
			RequestBody: body}}
	}
	for _, tc := range []struct {
		status int
		body   string
		want   string // "" means no entry
	}{
		{200, "otp=12345", ""},  // 5 digits: neither short nor 6+
		{200, "otp=12ab", ""},   // alphanumeric short
		{200, "otp=abcdef", ""}, // alphanumeric long
		{199, "otp=1234", ""},   // not yet 2xx
		{300, "otp=123456", ""}, // redirect is not acceptance
		{299, "otp=123456", VerdictCodeAccepted},
		{204, "otp=1", VerdictShortCodeAccepted},
		{200, "otp=1234567", VerdictCodeAccepted},
	} {
		entries := Analyze(mk(tc.status, tc.body))
		if tc.want == "" {
			if len(entries) != 0 {
				t.Errorf("status %d body %q = %+v, want none",
					tc.status, tc.body, entries)
			}
			continue
		}
		if len(entries) != 1 || entries[0].Verdict != tc.want {
			t.Errorf("status %d body %q = %+v, want %s",
				tc.status, tc.body, entries, tc.want)
		}
	}
}

// Parameter names are normalised for case, surrounding
// space and hyphens, in query, form and JSON bodies alike.
func TestCodeNameNormalization(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/reset?Verification-Code=123456"},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/auth/otp",
			RequestBody: `{"OTP":"1234"}`},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/auth/otp",
			RequestBody: `{"verification-code":123456}`},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/auth/otp",
			RequestBody: " OTP =123456"},
	})
	by := verdicts(entries)
	if e, ok := by[VerdictCodeInURL]; !ok ||
		!reflect.DeepEqual(e.Params, []string{"verification_code:len6"}) {
		t.Fatalf("code_in_url = %+v, all = %+v", e, entries)
	}
	if e, ok := by[VerdictShortCodeAccepted]; !ok ||
		!reflect.DeepEqual(e.Params, []string{"otp:len4"}) {
		t.Fatalf("short = %+v, all = %+v", e, entries)
	}
	accepted := 0
	for _, e := range entries {
		if e.Verdict == VerdictCodeAccepted {
			accepted += e.Hits
			for _, p := range e.Params {
				if p != "verification_code:len6" && p != "otp:len6" {
					t.Fatalf("unnormalised param %q in %+v", p, e)
				}
			}
		}
	}
	if accepted != 3 {
		t.Fatalf("accepted hits = %d, all = %+v", accepted, entries)
	}
}

// Aggregation deduplicates and sorts identities, statuses
// and parameter shapes, and method spelling is normalised
// before grouping.
func TestAggregationDedupAndMethodNormalization(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "bob", Method: " post ", Status: 201,
			URL: "https://app.example.test/auth/otp", RequestBody: "otp=123"},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/auth/otp", RequestBody: "otp=1234"},
		{IdentityLabel: "bob", Method: "Post", Status: 201,
			URL:         "https://app.example.test/auth/otp",
			RequestBody: "verification-code=12"},
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Method != "POST" || e.Hits != 3 ||
		!reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 201}) ||
		!reflect.DeepEqual(e.Params,
			[]string{"otp:len3", "otp:len4", "verification_code:len2"}) {
		t.Fatalf("aggregated = %+v", e)
	}
	if d := e.Detail(); !strings.Contains(d, "alice, bob") ||
		!strings.Contains(d, "otp:len3") || strings.Contains(d, "1234") {
		t.Fatalf("detail = %s", d)
	}
}

// A 429 on an OTP template is inventoried even with no code
// submitted; a 429 elsewhere is not a throttling signal.
func TestThrottledWithoutCodeAndOffEndpoint(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 429,
			URL: "https://app.example.test/auth/otp"},
		{IdentityLabel: "alice", Method: "POST", Status: 429,
			URL: "https://app.example.test/login", RequestBody: "otp=123456"},
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictThrottled ||
		entries[0].Template != "/auth/otp" || len(entries[0].Params) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if d := entries[0].Detail(); !strings.Contains(d, "429") ||
		!strings.Contains(d, "throttling observed") {
		t.Fatalf("detail = %s", d)
	}
}

// Malformed bodies yield no code shapes; a JSON body with a
// hyphenated value keeps its full length and is not digits.
func TestBodyCodeParamsMalformed(t *testing.T) {
	for _, body := range []string{
		"", "   ", "otp=%zz", `{"otp":}`, `{"otp":""}`, "not a body",
		`{"username":"alice"}`,
	} {
		if codes := bodyCodeParams(body); len(codes) != 0 {
			t.Errorf("bodyCodeParams(%q) = %+v, want none", body, codes)
		}
	}
	codes := bodyCodeParams(`{"otp":"123-456"}`)
	if len(codes) != 1 || codes[0].name != "otp" ||
		codes[0].length != 7 || codes[0].digits {
		t.Fatalf("hyphenated JSON code = %+v", codes)
	}
	// Whitespace around a submitted value is not part of it.
	codes = bodyCodeParams("otp=%201234%20")
	if len(codes) != 1 || codes[0].length != 4 || !codes[0].digits {
		t.Fatalf("padded form code = %+v", codes)
	}
}

// Detail for an unknown verdict falls back to the quiet
// accepted-code sentence rather than rendering blank.
func TestDetailUnknownVerdictFallback(t *testing.T) {
	e := Entry{Template: "/auth/otp", Method: "POST", Verdict: "future_verdict",
		Identities: []string{"alice"}, Hits: 2, Statuses: []int{200},
		Params: []string{"otp:len6"}}
	d := e.Detail()
	if !strings.Contains(d, "POST /auth/otp") ||
		!strings.Contains(d, "otp:len6") || !strings.Contains(d, "2 hit(s)") {
		t.Fatalf("fallback detail = %s", d)
	}
}
