package apikeyleak

// Hardening 2026-12-19: lookalike identity/method
// spellings fabricating cross-identity serves, anonymous
// spelling variants missing public exposure, provider
// prefix shapes not yet recognised (Google OAuth client
// secret, SendGrid, npm, PyPI, DigitalOcean, Shopify),
// labelled secret names and the XML element form,
// base64 padding splitting ownership, a key-shaped URL
// scheme printed in the endpoint, email identity labels
// printed, double-encoded public segments, and
// hand-built Entry values leaking through Detail().
// All key shapes are built at runtime (secret-scanning
// lesson); no value may appear in any entry field.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	h19AWS   = "AKIA" + strings.Repeat("M", 16)
	h19Label = "Mn8Bv7Cx6Za5Lk4Jh3Gf2Ds1"
)

func h19NoLeak(t *testing.T, entries []Entry, secrets ...string) {
	t.Helper()
	if len(entries) == 0 {
		t.Fatalf("no entries; leak check would be vacuous")
	}
	hNoValueAnywhere(t, entries, secrets...)
	for _, e := range entries {
		if strings.ContainsAny(e.Detail()+e.Endpoint+e.Method, "\n\r\x1b\x00") {
			t.Fatalf("control character in output: %q / %q", e.Endpoint, e.Detail())
		}
	}
}

// Fullwidth and homoglyph spellings of the sender are
// the same identity: an own echo, never a fabricated
// loud cross-identity serve. Fullwidth methods group
// with the plain verb.
func TestH19LookalikeIdentityAndMethod(t *testing.T) {
	for _, recipient := range []string{"ａlice", "аlice", "ＡＬＩＣＥ", "alice"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/keys", 200,
				`{"api_key":"`+h19AWS+`"}`, ""),
			ex(recipient, "GET", "https://api.example.test/keys", 200,
				"", `{"k":"`+h19AWS+`"}`),
		})
		if hVerdicts(entries)[VerdictCrossIdentityServed] != 0 ||
			hVerdicts(entries)[VerdictOwnKeyEcho] != 1 {
			t.Fatalf("recipient %q = %+v, want own echo only", recipient, entries)
		}
		h19NoLeak(t, entries, h19AWS)
	}

	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/config", 200, "", `{"k":"`+h19AWS+`"}`),
		ex("alice", "ＧＥＴ", "https://api.example.test/config", 200, "", `{"k":"`+h19AWS+`"}`),
	})
	if len(entries) != 1 || entries[0].Method != "GET" || entries[0].Hits != 2 {
		t.Fatalf("fullwidth method split the group: %+v", entries)
	}
}

// Anonymous-like spellings with underscore separators or
// trailing punctuation are still anonymous: a key served
// to them is public exposure, not a quiet response body.
func TestH19AnonymousSpellings(t *testing.T) {
	for _, id := range []string{
		"anon.", "guest_user", "unauthenticated_user",
		"public-user", "anonymous-user", "Anonymous.",
	} {
		entries := Analyze([]models.Exchange{
			ex(id, "GET", "https://api.example.test/config", 200, "", `{"k":"`+h19AWS+`"}`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictPublicExposure {
			t.Fatalf("identity %q = %+v, want public exposure", id, entries)
		}
	}
	// A real identity that merely contains an anonymous
	// word stays a plain response body.
	entries := Analyze([]models.Exchange{
		ex("guesthouse-admin", "GET", "https://api.example.test/config", 200, "", `{"k":"`+h19AWS+`"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictResponseBody {
		t.Fatalf("guesthouse-admin = %+v, want response body", entries)
	}
}

// Provider prefix shapes beyond the current set, each
// unambiguous enough that shape alone is the signal.
func TestH19ProviderShapes(t *testing.T) {
	for name, tc := range map[string]struct{ value, pattern string }{
		"google oauth secret": {"GOCSPX-" + strings.Repeat("M9-_", 7), "google_oauth_secret"},
		"sendgrid":            {"SG." + strings.Repeat("M9-_", 5) + "MM." + strings.Repeat("M9-_", 10) + "MMM", "sendgrid_key"},
		"npm":                 {"npm_" + strings.Repeat("M9", 18), "npm_token"},
		"pypi":                {"pypi-" + strings.Repeat("M9-_", 12), "pypi_token"},
		"digitalocean":        {"dop_v1_" + strings.Repeat("ab12", 16), "digitalocean_token"},
		"shopify":             {"shpat_" + strings.Repeat("ab12", 8), "shopify_token"},
		"shopify shared":      {"shpss_" + strings.Repeat("ab12", 8), "shopify_token"},
	} {
		t.Run(name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				ex("alice", "GET", "https://api.example.test/settings", 200, "",
					`{"k":"`+tc.value+`"}`),
			})
			if len(entries) != 1 || entries[0].Pattern != tc.pattern {
				t.Fatalf("%s: entries = %+v, want one %s", name, entries, tc.pattern)
			}
			h19NoLeak(t, entries, tc.value)
		})
	}
	// One-short lookalikes stay quiet.
	for name, value := range map[string]string{
		"npm short":     "npm_" + strings.Repeat("M9", 17),
		"shopify short": "shpat_" + strings.Repeat("ab12", 7),
		"gocspx short":  "GOCSPX-" + strings.Repeat("M9", 6),
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "",
				`{"k":"`+value+`"}`),
		})
		if len(entries) != 0 {
			t.Fatalf("%s lookalike inventoried: %+v", name, entries)
		}
	}
}

// Labelled secret names beyond the current set and the
// XML element form; identifier suffixes stay quiet.
func TestH19LabelledSpellings(t *testing.T) {
	for name, body := range map[string]string{
		"api secret":        `{"api_secret":"` + h19Label + `"}`,
		"app secret":        `{"app_secret":"` + h19Label + `"}`,
		"consumer secret":   `{"consumer_secret":"` + h19Label + `"}`,
		"session secret":    `{"session_secret":"` + h19Label + `"}`,
		"secret token":      `{"secret_token":"` + h19Label + `"}`,
		"encryption key":    `{"encryption_key":"` + h19Label + `"}`,
		"private token":     `{"private_token":"` + h19Label + `"}`,
		"xml element":       `<config><api_key>` + h19Label + `</api_key></config>`,
		"xml camel element": `<config><clientSecret>` + h19Label + `</clientSecret></config>`,
	} {
		t.Run(name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				ex("alice", "GET", "https://api.example.test/settings", 200, "", body),
			})
			if len(entries) != 1 || entries[0].Pattern != PatternLabelledSecret {
				t.Fatalf("%s: entries = %+v, want one labelled secret", name, entries)
			}
			h19NoLeak(t, entries, h19Label)
		})
	}
	for name, body := range map[string]string{
		"api secret id":     `{"api_secret_id":"` + h19Label + `"}`,
		"encryption key id": `{"encryption_key_id":"` + h19Label + `"}`,
		"private token exp": `{"private_token_expiry":"` + h19Label + `"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "", body),
		})
		if len(entries) != 0 {
			t.Fatalf("%s inventoried: %+v", name, entries)
		}
	}
}

// Base64 padding is spelling, not material: the same
// labelled value sent padded and served unpadded is the
// same credential for ownership.
func TestH19PaddingOwnership(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200,
			`{"api_key":"`+h19Label+`=="}`, ""),
		ex("bob", "GET", "https://api.example.test/keys", 200,
			"", `{"api_key":"`+h19Label+`"}`),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 1 {
		t.Fatalf("padded-send/unpadded-serve not cross-identity: %+v", entries)
	}
	h19NoLeak(t, entries, h19Label)
}

// A key-shaped URL scheme, an email identity label and a
// double-encoded public segment: the scheme and the
// email never print, and the public shape still counts.
func TestH19SchemeEmailAndPublicSegment(t *testing.T) {
	scheme := "sk-live-" + strings.Repeat("M", 20)
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", scheme+"://api.example.test/x", 200, "", `{"k":"`+h19AWS+`"}`),
	})
	h19NoLeak(t, entries, scheme, h19AWS)
	for _, e := range entries {
		if strings.Contains(e.Endpoint, "sk-live") {
			t.Fatalf("key-shaped scheme printed: %q", e.Endpoint)
		}
	}

	entries = Analyze([]models.Exchange{
		ex("alice@example.com", "GET", "https://api.example.test/config", 200, "", `{"k":"`+h19AWS+`"}`),
	})
	h19NoLeak(t, entries, "alice@example.com", h19AWS)
	if strings.Contains(entries[0].Detail(), "@") {
		t.Fatalf("email identity printed in detail: %q", entries[0].Detail())
	}

	for _, path := range []string{"/%2570ublic/config", "/public./config"} {
		entries = Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test"+path, 200, "", `{"k":"`+h19AWS+`"}`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictPublicExposure {
			t.Fatalf("path %s = %+v, want public exposure", path, entries)
		}
	}
}

// Hand-built entries cannot leak through Detail(): a
// key-shaped identity or endpoint and control junk are
// scrubbed at render time.
func TestH19HandBuiltDetailScrubbed(t *testing.T) {
	gh := "ghp_" + strings.Repeat("M", 36)
	d := Entry{
		Method: "GET\x1b[31m", Endpoint: "https://api.example.test/" + gh,
		Verdict: VerdictResponseBody, Pattern: PatternGitHubToken,
		Location:   LocationResponseBody,
		Identities: []string{gh, "alice@example.com", "alice"},
		Hits:       1, Statuses: []int{200},
	}.Detail()
	if strings.Contains(d, gh) || strings.Contains(d, "alice@example.com") ||
		strings.ContainsAny(d, "\x1b\n\r\x00") {
		t.Fatalf("hand-built detail leaked: %q", d)
	}
	if !strings.Contains(d, "alice") {
		t.Fatalf("plain identity lost in detail: %q", d)
	}
}
