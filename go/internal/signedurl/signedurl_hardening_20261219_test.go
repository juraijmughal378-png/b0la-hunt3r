package signedurl

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 adversarial hardening: identity/method/host
// leakage, host-spelling aggregation, body-extraction
// shapes, signature shapes (Tencent q-signature, Akamai
// token, hmac), SAML false positive, duplicate paired
// timestamps, millisecond epochs, empty expiry values.

const h19Secret = "sk-live-9f8e7d6c5b4a3210fedcba"

// A secret-shaped, email-shaped, bidi-bearing or over-long
// identity label must never print verbatim; case /
// fullwidth / format-char spellings of one identity
// aggregate; distinct secret labels stay distinct rows.
func TestH19IdentityLeakageAndFolding(t *testing.T) {
	url := "https://bucket.example.test/o?X-Amz-Expires=900&X-Amz-Signature=x"
	entries := Analyze([]models.Exchange{
		ex(h19Secret, "GET", url, 200, ""),
		ex("ghp_0123456789abcdefghij0123456789", "GET", url, 200, ""),
		ex("alice@example.test", "GET", url, 200, ""),
		ex("Alice", "GET", url, 200, ""),
		ex("ａｌｉｃｅ", "GET", url, 200, ""),
		ex("alice\u200b\u202e", "GET", url, 200, ""),
		ex(strings.Repeat("a", 500), "GET", url, 200, ""),
	})
	e := hardeningOnly(t, entries)
	for _, leak := range []string{h19Secret, "ghp_0123", "alice@example.test", "\u202e", "\u200b"} {
		if strings.Contains(e.Detail(), leak) {
			t.Fatalf("identity leak %q in detail: %q", leak, e.Detail())
		}
		for _, id := range e.Identities {
			if strings.Contains(id, leak) || len([]rune(id)) > 128 {
				t.Fatalf("identity leak/overlong %q", id)
			}
		}
	}
	alice := 0
	redacted := 0
	for _, id := range e.Identities {
		if id == "alice" {
			alice++
		}
		if strings.HasPrefix(id, "{redacted}") {
			redacted++
		}
	}
	if alice != 1 {
		t.Fatalf("identities = %q, want alice folded to one", e.Identities)
	}
	if redacted < 3 {
		t.Fatalf("identities = %q, want distinct redacted secret labels kept distinct", e.Identities)
	}
}

// A credential recorded as the method, or glued to it,
// must not print (upper-cased or otherwise); fullwidth
// GET aggregates with GET; ordinary methods stay readable
// and distinct, digits included.
func TestH19MethodLeakageAndFolding(t *testing.T) {
	url := "https://bucket.example.test/o?X-Amz-Expires=900&X-Amz-Signature=x"
	entries := Analyze([]models.Exchange{
		ex("alice", "Bearer "+h19Secret, url, 200, ""),
		ex("alice", h19Secret, url, 200, ""),
		ex("alice", "ＧＥＴ", url, 200, ""),
		ex("alice", "GET", url, 200, ""),
		ex("alice", "PROPFIND", url, 200, ""),
		ex("alice", "GET2", url, 200, ""),
	})
	byMethod := map[string]int{}
	for _, e := range entries {
		byMethod[e.Method] += e.Hits
		if strings.Contains(strings.ToLower(e.Detail()), "sk-live") ||
			strings.Contains(e.Detail(), "9F8E7D6C") {
			t.Fatalf("method secret leaked: method=%q detail=%q", e.Method, e.Detail())
		}
	}
	if byMethod["GET"] != 2 || byMethod["PROPFIND"] != 1 || byMethod["GET2"] != 1 {
		t.Fatalf("methods = %v, want GET x2 (fullwidth folded), PROPFIND, GET2", byMethod)
	}
	if byMethod["{redacted}"] != 2 {
		t.Fatalf("methods = %v, want credential methods redacted", byMethod)
	}
}

// A token-shaped subdomain must not print in the
// endpoint; ordinary bucket names (including
// asia-pacific) stay readable.
func TestH19HostLabelLeakage(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://"+h19Secret+".example.test/o?sig=x&expires_in=900", 200, ""),
		ex("alice", "GET", "https://asia-pacific.example.test/o?sig=x&expires_in=900", 200, ""),
		ex("alice", "GET", "https://bucket.example.test/o?sig=x&expires_in=900", 200, ""),
	})
	for _, e := range entries {
		if strings.Contains(e.Endpoint, "sk-live") || strings.Contains(e.Detail(), "sk-live") {
			t.Fatalf("host secret leaked: %+v", e)
		}
	}
	found := map[string]bool{}
	for _, e := range entries {
		found[e.Endpoint] = true
	}
	if !found["https://asia-pacific.example.test"] || !found["https://bucket.example.test"] {
		t.Fatalf("ordinary endpoints mangled: %+v", entries)
	}
}

// Leading-zero default ports, repeated trailing dots and
// loopback spellings are one endpoint; non-loopback IPv6
// canonicalises compressed with brackets kept.
func TestH19HostSpellingAggregation(t *testing.T) {
	suffix := "/o?sig=x&expires_in=900"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://bucket.example.test"+suffix, 200, ""),
		ex("alice", "GET", "https://bucket.example.test:0443"+suffix, 200, ""),
		ex("alice", "GET", "https://bucket.example.test.."+suffix, 200, ""),
	})
	e := hardeningOnly(t, entries)
	if e.Hits != 3 || e.Endpoint != "https://bucket.example.test" {
		t.Fatalf("host spellings = %+v, want one entry 3 hits", e)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://localhost:8080"+suffix, 200, ""),
		ex("alice", "GET", "http://127.0.0.1:8080"+suffix, 200, ""),
		ex("alice", "GET", "http://[::1]:8080"+suffix, 200, ""),
		ex("alice", "GET", "http://[0:0:0:0:0:0:0:1]:8080"+suffix, 200, ""),
		ex("alice", "GET", "http://[::ffff:127.0.0.1]:8080"+suffix, 200, ""),
	})
	e = hardeningOnly(t, entries)
	if e.Hits != 5 {
		t.Fatalf("loopback spellings = %+v, want one entry 5 hits", e)
	}
	e = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://[2001:0db8:0000:0000:0000:0000:0000:0001]"+suffix, 200, ""),
	}))
	if e.Endpoint != "https://[2001:db8::1]" {
		t.Fatalf("ipv6 endpoint = %q, want compressed bracketed", e.Endpoint)
	}
}

// Body extraction: uppercase scheme, scheme-relative
// link, \u003d JSON escapes and numeric HTML entities
// are the same minted URL a client would use.
func TestH19BodyExtractionShapes(t *testing.T) {
	bodies := []string{
		`{"url":"HTTPS://bucket.example.test/o?X-Amz-Expires=2592000&X-Amz-Signature=x"}`,
		`{"url":"//bucket.example.test/o?sig=x&expires_in=2592000"}`,
		`{"url":"https://bucket.example.test/o?X-Amz-Expires\u003d2592000\u0026X-Amz-Signature\u003dx"}`,
		`<a href="https://bucket.example.test/o?X-Amz-Expires=2592000&#38;X-Amz-Signature=x">dl</a>`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/api/files", 200, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictLongLived {
			t.Errorf("body %s entries = %+v, want one long-lived", body, entries)
		}
	}
}

// Signature shapes beyond AWS/GCS/Azure: Tencent COS
// q-signature with q-sign-time start;end, Akamai
// __token__ st/exp/hmac, hmac beside an expiry. Padded
// and fullwidth parameter names still count. A SAML
// redirect-binding Signature is not a bearer capability.
func TestH19SignatureShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://bucket.example.test/o?q-sign-algorithm=sha1&q-ak=AKIDEXAMPLE&q-sign-time=1767225600;1769817600&q-key-time=1767225600;1769817600&q-signature=deadbeef",
			200, ""),
	})
	e := hardeningOnly(t, entries)
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
		t.Fatalf("tencent q-signature = %+v, want long-lived 2592000", e)
	}
	if strings.Contains(e.Detail(), "deadbeef") {
		t.Fatalf("q-signature value leaked: %s", e.Detail())
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://cdn.example.test/o?__token__=st=1767225600~exp=1769817600~acl=/o~hmac=deadbeef",
			200, ""),
	})
	e = hardeningOnly(t, entries)
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
		t.Fatalf("akamai token = %+v, want long-lived 2592000", e)
	}
	if strings.Contains(e.Detail(), "deadbeef") {
		t.Fatalf("akamai hmac leaked: %s", e.Detail())
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://cdn.example.test/o?hmac=deadbeef&expires_in=2592000", 200, ""),
		ex("alice", "GET", "https://cdn2.example.test/o?hmac=deadbeef", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived {
		t.Fatalf("hmac weak signature = %+v, want one long-lived", entries)
	}
	for _, raw := range []string{
		"https://b.example.test/o?X-Amz-Expires=900&X-Amz-Signature%20=x",
		"https://b.example.test/o?X-Amz-Expires=900&%EF%BC%B8-Amz-Signature=x",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", raw, 200, "")}); len(entries) != 1 {
			t.Errorf("%s: padded/fullwidth param name missed: %+v", raw, entries)
		}
	}
	// SAML redirect binding: Signature beside SigAlg and
	// SAMLRequest is a message signature, not a presigned
	// capability — quiet. Bare Signature stays inventoried
	// (pinned no-expiry behaviour).
	entries = Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://idp.example.test/sso?SAMLRequest=abc&SigAlg=http://www.w3.org/2001/04/xmldsig-more%23rsa-sha256&Signature=deadbeef",
			200, ""),
		ex("alice", "GET", "https://b.example.test/o?Signature=x", 200, ""),
	})
	if len(entries) != 1 || entries[0].Endpoint != "https://b.example.test" {
		t.Fatalf("saml signature = %+v, want only the bare-Signature entry", entries)
	}
}

// Duplicate paired timestamps: the longest provable
// lifetime wins, as with duplicate durations. A paired
// epoch beyond int64 clamps long-lived. Millisecond
// epochs (JS-minted) prove their real lifetime, not a
// thousandfold one. An empty expiry value is no expiry
// parameter at all.
func TestH19LifetimeDuplicatesUnitsEmpty(t *testing.T) {
	cases := []struct {
		raw     string
		verdict string
		life    int64
	}{
		// Duplicate exp: short first by string sort, long
		// second — longest must win.
		{"https://b.example.test/o?iat=1767225600&exp=1767226500&exp=1769817600&sig=x",
			VerdictLongLived, 2592000},
		// Duplicate se: longest window wins.
		{"https://b.example.test/o?st=2026-01-01T00:00:00Z&se=2026-01-01T01:00:00Z&se=2026-01-31T00:00:00Z&sig=x",
			VerdictLongLived, 2592000},
		// Paired epoch beyond int64 clamps, like durations.
		{"https://b.example.test/o?iat=1767225600&exp=99999999999999999999&sig=x",
			VerdictLongLived, -1},
		// Millisecond iat/exp: one hour, not 41 days.
		{"https://b.example.test/o?iat=1767225600000&exp=1767229200000&sig=x",
			VerdictShortLived, 3600},
		// Mixed units: iat seconds, exp milliseconds.
		{"https://b.example.test/o?iat=1767225600&exp=1769817600000&sig=x",
			VerdictLongLived, 2592000},
		// X-Amz-Date with millisecond Expires.
		{"https://b.example.test/o?X-Amz-Date=20260101T000000Z&Expires=1769817600000&Signature=x",
			VerdictLongLived, 2592000},
		// Padded paired values still pair.
		{"https://b.example.test/o?X-Amz-Date=%2020260101T000000Z%20&Expires=1769817600&Signature=x",
			VerdictLongLived, 2592000},
		// Empty expiry value: nothing expires it.
		{"https://b.example.test/o?Expires=&Signature=x",
			VerdictNoExpiry, 0},
		// Azure SAS zone-less timestamps read as UTC.
		{"https://b.example.test/o?st=2026-01-01T00:00:00&se=2026-01-31T00:00:00&sig=x",
			VerdictLongLived, 2592000},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{ex("alice", "GET", tc.raw, 200, "")})
		if len(entries) != 1 {
			t.Errorf("%s entries = %+v, want 1", tc.raw, entries)
			continue
		}
		e := entries[0]
		if e.Verdict != tc.verdict || (tc.life >= 0 && e.MaxLifetimeSeconds != tc.life) {
			t.Errorf("%s = verdict %s lifetime %d, want %s %d",
				tc.raw, e.Verdict, e.MaxLifetimeSeconds, tc.verdict, tc.life)
		}
	}
	// Weak signature beside an empty expiry is not a
	// minted link (empty parameter = absent parameter).
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://b.example.test/o?token=x&expires_in=", 200, ""),
	}); len(entries) != 0 {
		t.Fatalf("weak signature + empty expiry inventoried: %+v", entries)
	}
}

// Detail() is the report surface: a hand-built entry
// carrying secret-shaped identity/method/endpoint/param
// must not print them verbatim.
func TestH19DetailHandBuiltScrub(t *testing.T) {
	e := Entry{
		Method:   "Bearer " + h19Secret,
		Endpoint: "https://" + h19Secret + ".example.test",
		Verdict:  VerdictLongLived, Param: h19Secret,
		MaxLifetimeSeconds: 2592000, Hits: 1,
		Identities: []string{h19Secret, "alice\u202e"},
		Statuses:   []int{200},
	}
	d := e.Detail()
	if strings.Contains(d, "sk-live") || strings.Contains(d, "\u202e") {
		t.Fatalf("hand-built entry leaked in Detail: %q", d)
	}
	// Ordinary hand-built entries render unchanged.
	e = Entry{Method: "GET", Endpoint: "https://bucket.example.test",
		Verdict: VerdictShortLived, Param: "X-Amz-Expires",
		MaxLifetimeSeconds: 900, Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(e.Detail(), "GET exchange carried a presigned URL for https://bucket.example.test") ||
		!strings.Contains(e.Detail(), "identities alice") {
		t.Fatalf("ordinary Detail mangled: %q", e.Detail())
	}
}
