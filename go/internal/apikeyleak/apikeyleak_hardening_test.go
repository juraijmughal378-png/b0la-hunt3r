package apikeyleak

// Hardening tests (2026-12-15): adversarial identity /
// method normalising, key shapes and spellings, value
// leakage through every printed field, template/host
// grouping, determinism and immutability. Correct
// behaviour is asserted; failures are bugs for the
// parent to fix, not expectations to weaken. All key
// shapes are built at runtime so no key-shaped literal
// sits in the repo (secret-scanning lesson, 2026-12-11).

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	hAWS   = "AKIA" + strings.Repeat("Q", 16)
	hLabel = "Qw8Er7Ty6Ui5Op4As3Df2Gh1"
)

func hVerdicts(entries []Entry) map[string]int {
	out := map[string]int{}
	for _, e := range entries {
		out[e.Verdict]++
	}
	return out
}

func hNoValueAnywhere(t *testing.T, entries []Entry, secrets ...string) {
	t.Helper()
	for _, e := range entries {
		fields := []string{e.Method, e.Endpoint, e.Detail(),
			strings.Join(e.Identities, ",")}
		for _, secret := range secrets {
			for _, field := range fields {
				if strings.Contains(field, secret) ||
					strings.Contains(strings.ToLower(field), strings.ToLower(secret)) {
					t.Fatalf("value %q leaked into entry %+v detail %q",
						secret, e, e.Detail())
				}
			}
		}
	}
}

// Identity labels that differ only by surrounding
// whitespace are the same identity: trimming must apply
// to sender/recipient ownership and grouping, not only
// to the anonymous check. Otherwise an own echo is
// reported as a loud cross-identity serve, and one
// recipient served twice fabricates public exposure.
func TestHardeningIdentityWhitespaceOwnership(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex(" alice ", "POST", "https://api.example.test/keys", 200,
			`{"api_key":"`+hAWS+`"}`, ""),
		ex("alice", "GET", "https://api.example.test/keys", 200,
			"", `{"k":"`+hAWS+`"}`),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 0 {
		t.Fatalf("whitespace variant of sender reported cross-identity: %+v", entries)
	}
	if hVerdicts(entries)[VerdictOwnKeyEcho] != 1 {
		t.Fatalf("want one own_key_echo, got %+v", entries)
	}
	for _, e := range entries {
		for _, id := range e.Identities {
			if id != strings.TrimSpace(id) {
				t.Fatalf("identity %q printed untrimmed in %+v", id, e)
			}
		}
	}

	// Same recipient, whitespace variant, no sender:
	// one identity served twice is response-body review,
	// not public/shared exposure.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/config", 200, "",
			`{"k":"`+hAWS+`"}`),
		ex(" alice\t", "GET", "https://api.example.test/config", 200, "",
			`{"k":"`+hAWS+`"}`),
	})
	if hVerdicts(entries)[VerdictPublicExposure] != 0 {
		t.Fatalf("whitespace variant fabricated public exposure: %+v", entries)
	}
	if len(entries) != 1 || entries[0].Verdict != VerdictResponseBody ||
		entries[0].Hits != 2 ||
		!reflect.DeepEqual(entries[0].Identities, []string{"alice"}) {
		t.Fatalf("entries = %+v", entries)
	}
}

// An identity label is printed in Detail; a label
// carrying a newline or a key-shaped value must be
// sanitised (first token / redacted), never echoed.
func TestHardeningIdentityLabelSanitised(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice\nForged: yes", "GET", "https://api.example.test/config", 200, "",
			`{"k":"`+hAWS+`"}`),
		ex(fakeAWS, "GET", "https://api.example.test/other", 200, "",
			`{"k":"`+fakeGoogle+`"}`),
	})
	for _, e := range entries {
		if strings.Contains(e.Detail(), "\n") ||
			strings.Contains(e.Detail(), "Forged") {
			t.Fatalf("identity injected into detail: %q", e.Detail())
		}
	}
	hNoValueAnywhere(t, entries, fakeAWS, hAWS, fakeGoogle)
}

// Method is printed in Detail and used for grouping:
// control characters / extra tokens must not survive,
// and case/whitespace variants group together.
func TestHardeningMethodSanitisedAndGrouped(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", " get\r\nForged: yes", "https://api.example.test/config", 200, "",
			`{"k":"`+hAWS+`"}`),
		ex("bob", "GET", "https://api.example.test/config", 200, "",
			`{"k":"`+hAWS+`"}`),
	})
	if len(entries) != 1 || entries[0].Method != "GET" || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v, want one GET group with 2 hits", entries)
	}
	if strings.Contains(entries[0].Detail(), "Forged") ||
		strings.Contains(entries[0].Detail(), "\r") {
		t.Fatalf("method injected into detail: %q", entries[0].Detail())
	}
}

// Anonymous-like spellings beyond the exact set are
// still anonymous recipients.
func TestHardeningAnonymousSpellings(t *testing.T) {
	for _, identity := range []string{
		"guest-user", "anon-user", "unauthenticated-user",
		"visitor", "logged-out", "signed-out", "null",
		"nobody", "ANONYMOUS", " guest ",
	} {
		t.Run(identity, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				ex(identity, "GET", "https://api.example.test/config", 200, "",
					`{"k":"`+hAWS+`"}`),
			})
			if len(entries) != 1 || entries[0].Verdict != VerdictPublicExposure {
				t.Fatalf("identity %q: entries = %+v, want public exposure",
					identity, entries)
			}
		})
	}
}

// A value sent by an anonymous/empty identity and then
// served to a named identity is a public-shaped
// exposure, not a cross-identity serve of someone's
// key: there is no owner whose key leaked.
func TestHardeningAnonymousSenderNotCrossIdentity(t *testing.T) {
	for _, sender := range []string{"", "anonymous", "guest"} {
		entries := Analyze([]models.Exchange{
			ex(sender, "POST", "https://api.example.test/keys", 200,
				`{"api_key":"`+hAWS+`"}`, ""),
			ex("alice", "GET", "https://api.example.test/keys", 200,
				"", `{"k":"`+hAWS+`"}`),
		})
		if hVerdicts(entries)[VerdictCrossIdentityServed] != 0 {
			t.Fatalf("sender %q: anonymous send reported cross-identity: %+v",
				sender, entries)
		}
		if hVerdicts(entries)[VerdictPublicExposure] != 1 {
			t.Fatalf("sender %q: want one public exposure, got %+v",
				sender, entries)
		}
	}
}

// An own-key echo stays quiet even on a path with a
// public segment: the recipient sent the value, so
// nothing was exposed to anyone new.
func TestHardeningOwnEchoBeatsPublicPath(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200,
			`{"api_key":"`+hAWS+`"}`, ""),
		ex("alice", "GET", "https://api.example.test/public/keys", 200,
			"", `{"k":"`+hAWS+`"}`),
	})
	if hVerdicts(entries)[VerdictPublicExposure] != 0 ||
		hVerdicts(entries)[VerdictOwnKeyEcho] != 1 {
		t.Fatalf("own echo on public path = %+v", entries)
	}
}

// Loudest first: a key alice sent, served to bob inside
// an error response, is a cross-identity serve (the
// loudest verdict), not merely an error-response entry.
func TestHardeningErrorResponseCrossIdentity(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200,
			`{"api_key":"`+hAWS+`"}`, ""),
		ex("bob", "GET", "https://api.example.test/keys", 500,
			"", `{"error":"key `+hAWS+` rejected"}`),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 1 {
		t.Fatalf("cross-identity error serve = %+v", entries)
	}
}

// PEM ownership must compare the key material, not the
// header line: two different private keys share the
// header, so header-only hashing fabricates a
// cross-identity serve. The same full PEM served to
// another identity is a real cross-identity serve.
func TestHardeningPEMOwnershipComparesMaterial(t *testing.T) {
	pemA := "-----BEGIN PRIVATE KEY-----\n" +
		strings.Repeat("QUJD", 16) + "\n-----END PRIVATE KEY-----"
	pemB := "-----BEGIN PRIVATE KEY-----\n" +
		strings.Repeat("REVG", 16) + "\n-----END PRIVATE KEY-----"

	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200, pemA, ""),
		ex("bob", "GET", "https://api.example.test/keys", 200, "", pemB),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 0 {
		t.Fatalf("different PEMs with same header reported cross-identity: %+v",
			entries)
	}

	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200, pemA, ""),
		ex("bob", "GET", "https://api.example.test/keys", 200, "", pemA),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 1 {
		t.Fatalf("same PEM served to bob not cross-identity: %+v", entries)
	}
	hNoValueAnywhere(t, entries, strings.Repeat("QUJD", 16))
}

// Provider shapes beyond the current prefix set.
func TestHardeningProviderShapes(t *testing.T) {
	for name, tc := range map[string]struct{ body, pattern string }{
		"slack app-level":   {`{"k":"` + "xapp-" + strings.Repeat("Z9", 12) + `"}`, PatternSlackToken},
		"slack config":      {`{"k":"` + "xoxe-" + strings.Repeat("Z9", 12) + `"}`, PatternSlackToken},
		"stripe webhook":    {`{"k":"` + "whsec_" + strings.Repeat("Z9", 12) + `"}`, PatternStripeLiveSecret},
		"gitlab runner":     {`{"k":"` + "glrt-" + strings.Repeat("Z9", 12) + `"}`, PatternGitLabToken},
		"pem encrypted":     {"-----BEGIN ENCRYPTED PRIVATE KEY-----\nZZZZ\n-----END ENCRYPTED PRIVATE KEY-----", PatternPrivateKeyPEM},
		"pem dsa":           {"-----BEGIN DSA PRIVATE KEY-----\nZZZZ\n-----END DSA PRIVATE KEY-----", PatternPrivateKeyPEM},
		"aws temporary":     {`{"k":"` + "ASIA" + strings.Repeat("Z", 16) + `"}`, PatternAWSAccessKeyID},
		"github fine pat":   {`{"k":"` + "github_pat_" + strings.Repeat("Z9", 16) + `"}`, PatternGitHubToken},
		"openai svc acct":   {`{"k":"` + "sk-svcacct-" + strings.Repeat("Z9", 16) + `"}`, PatternOpenAISecret},
		"stripe restricted": {`{"k":"` + "rk_live_" + strings.Repeat("Z", 20) + `"}`, PatternStripeLiveSecret},
	} {
		t.Run(name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				ex("alice", "GET", "https://api.example.test/settings", 200, "", tc.body),
			})
			if len(entries) != 1 || entries[0].Pattern != tc.pattern {
				t.Fatalf("%s: entries = %+v, want one %s", name, entries, tc.pattern)
			}
		})
	}
}

// Labelled secret fields beyond the current name set,
// including array-valued fields.
func TestHardeningLabelledSpellings(t *testing.T) {
	for name, body := range map[string]string{
		"aws secret access key": `{"aws_secret_access_key":"` + hLabel + `"}`,
		"refresh token":         `{"refresh_token":"` + hLabel + `"}`,
		"webhook secret":        `{"webhook_secret":"` + hLabel + `"}`,
		"signing key":           `{"signing_key":"` + hLabel + `"}`,
		"shared secret":         `{"shared_secret":"` + hLabel + `"}`,
		"api keys array":        `{"api_keys":["` + hLabel + `"]}`,
		"api key array value":   `{"api_key":["` + hLabel + `"]}`,
		"x-api-key header form": `X-Api-Key: ` + hLabel,
		"python dict":           `{'api_key': '` + hLabel + `'}`,
		"form":                  `api_key=` + hLabel + `&next=/home`,
	} {
		t.Run(name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				ex("alice", "GET", "https://api.example.test/settings", 200, "", body),
			})
			if len(entries) != 1 || entries[0].Pattern != PatternLabelledSecret {
				t.Fatalf("%s: entries = %+v, want one labelled secret", name, entries)
			}
			hNoValueAnywhere(t, entries, hLabel)
		})
	}
}

// Encoded spellings a server/JSON parser decodes before
// use are the same credential.
func TestHardeningEncodedSpellings(t *testing.T) {
	// Percent-encoded underscores in a URL query key.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://api.example.test/data?k="+"sk%5Flive%5F"+strings.Repeat("Z", 20),
			200, "", `{}`),
	})
	if hVerdicts(entries)[VerdictURLServed] != 1 {
		t.Fatalf("percent-encoded URL key = %+v", entries)
	}

	// JSON unicode escape in the field name.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/settings", 200, "",
			`{"api\u005fkey":"`+hLabel+`"}`),
	})
	if len(entries) != 1 || entries[0].Pattern != PatternLabelledSecret {
		t.Fatalf("unicode-escaped field name = %+v", entries)
	}

	// JSON unicode escape in a provider prefix.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/settings", 200, "",
			`{"k":"ghp\u005f`+strings.Repeat("Z", 36)+`"}`),
	})
	if len(entries) != 1 || entries[0].Pattern != PatternGitHubToken {
		t.Fatalf("unicode-escaped provider prefix = %+v", entries)
	}

	// HTML-entity-quoted labelled field in a body.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/settings", 200, "",
			`{&quot;api_key&quot;:&quot;`+hLabel+`&quot;}`),
	})
	if len(entries) != 1 || entries[0].Pattern != PatternLabelledSecret {
		t.Fatalf("entity-quoted labelled field = %+v", entries)
	}
}

// A placeholder fragment buried inside an otherwise
// random long value does not make it documentation:
// only placeholder-shaped values are suppressed.
func TestHardeningPlaceholderFragmentInsideValue(t *testing.T) {
	value := "Qw8Er7xxxxTy6Ui5Op4As3"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/settings", 200, "",
			`{"api_key":"`+value+`"}`),
	})
	if len(entries) != 1 {
		t.Fatalf("value with buried xxxx fragment suppressed: %+v", entries)
	}
}

// Template/host grouping: the same endpoint spelled
// with a trailing-dot host, default port, matrix
// parameters, dot segments, percent-encoding or a
// short/ObjectId identifier is one group, and the
// identifier value never prints.
func TestHardeningTemplateGrouping(t *testing.T) {
	for name, tc := range map[string]struct{ first, second, hide string }{
		"trailing dot + default port": {
			"https://api.example.test.:443/keys/1",
			"https://api.example.test/keys/2", ""},
		"matrix parameter": {
			"https://api.example.test/keys;foo=bar/1",
			"https://api.example.test/keys/2", "foo=bar"},
		"dot segments": {
			"https://api.example.test/a/../keys/1",
			"https://api.example.test/./keys/2", ".."},
		"percent-encoded segment": {
			"https://api.example.test/%6beys/1",
			"https://api.example.test/keys/2", "%6beys"},
		"short prefixed id": {
			"https://api.example.test/keys/cust_42",
			"https://api.example.test/keys/cust_43", "cust_42"},
		"id with suffix": {
			"https://api.example.test/keys/42.json",
			"https://api.example.test/keys/43.json", "42.json"},
		"object id": {
			"https://api.example.test/keys/507f1f77bcf86cd799439011",
			"https://api.example.test/keys/507f1f77bcf86cd799439012",
			"507f1f77bcf86cd799439011"},
	} {
		t.Run(name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				ex("alice", "GET", tc.first, 200, "", `{"k":"`+hAWS+`"}`),
				ex("bob", "GET", tc.second, 200, "", `{"k":"`+hAWS+`"}`),
			})
			if len(entries) != 1 || entries[0].Hits != 2 {
				t.Fatalf("%s: entries = %+v, want one group of 2 hits", name, entries)
			}
			if tc.hide != "" && strings.Contains(entries[0].Endpoint, tc.hide) {
				t.Fatalf("%s: endpoint %q leaks %q", name, entries[0].Endpoint, tc.hide)
			}
		})
	}
}

// A scheme-relative URL must not render a malformed
// "://host" endpoint.
func TestHardeningSchemeRelativeEndpoint(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "//api.example.test/keys/1", 200, "",
			`{"k":"`+hAWS+`"}`),
	})
	if len(entries) != 1 || strings.HasPrefix(entries[0].Endpoint, "://") {
		t.Fatalf("entries = %+v", entries)
	}
}

// Public-segment spellings a router normalises before
// matching are still public segments.
func TestHardeningPublicSegmentSpellings(t *testing.T) {
	for _, path := range []string{
		"/%70ublic/config", "/public;foo=bar/config", "/PUBLIC/config",
	} {
		t.Run(path, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				ex("alice", "GET", "https://api.example.test"+path, 200, "",
					`{"k":"`+hAWS+`"}`),
			})
			if len(entries) != 1 || entries[0].Verdict != VerdictPublicExposure {
				t.Fatalf("path %s: entries = %+v, want public exposure", path, entries)
			}
		})
	}
}

// Value leakage through the endpoint itself: a key
// glued to a path segment, riding in userinfo or a
// fragment, or sitting in the host must never print.
func TestHardeningEndpointValueLeakage(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Key glued to a segment prefix (no word boundary
		// for the provider pattern, still a credential).
		ex("alice", "GET", "https://api.example.test/keys/x"+hAWS, 200, "",
			`{"k":"`+fakeGoogle+`"}`),
		// Key in userinfo and fragment of a served URL.
		ex("alice", "GET",
			"https://user:"+hAWS+"@api.example.test/data#api_key="+hLabel,
			200, "", `{}`),
		// Key-shaped host label.
		ex("alice", "GET",
			"https://"+strings.ToLower(hAWS)+".example.test/keys", 200, "",
			`{"k":"`+fakeGoogle+`"}`),
	})
	if len(entries) == 0 {
		t.Fatalf("no entries; leakage test is vacuous")
	}
	hNoValueAnywhere(t, entries, hAWS, hLabel, fakeGoogle)
}

// Precedence pins that already hold: cross-identity
// beats anonymous/public, and a URL sender makes a
// later serve cross-identity.
func TestHardeningPrecedencePins(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/data?k="+hAWS, 200, "", `{}`),
		ex("anonymous", "GET", "https://api.example.test/public/keys", 200, "",
			`{"k":"`+hAWS+`"}`),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 1 ||
		hVerdicts(entries)[VerdictURLServed] != 1 ||
		hVerdicts(entries)[VerdictPublicExposure] != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

// Status boundaries: 201 is served, 302 is unserved,
// 399 is unserved (not error), 400 is an error response.
func TestHardeningStatusBoundaries(t *testing.T) {
	for status, want := range map[int]string{
		201: VerdictPublicExposure, // anonymous recipient
		302: VerdictResponseUnserved,
		399: VerdictResponseUnserved,
		400: VerdictErrorResponse,
	} {
		entries := Analyze([]models.Exchange{
			ex("anonymous", "GET", "https://api.example.test/config", status, "",
				`{"k":"`+hAWS+`"}`),
		})
		if len(entries) != 1 || entries[0].Verdict != want {
			t.Fatalf("status %d: entries = %+v, want %s", status, entries, want)
		}
	}
}

// Determinism under input permutation, input
// immutability, and returned-slice independence.
func TestHardeningDeterminismAndImmutability(t *testing.T) {
	exchanges := []models.Exchange{
		ex("bob", "GET", "https://api.example.test/keys/2", 200, "",
			`{"k":"`+hAWS+`","api_key":"`+hLabel+`"}`),
		ex("alice", "POST", "https://api.example.test/keys", 201,
			`{"api_key":"`+hAWS+`"}`, `{"k":"`+fakeGitHub+`"}`),
		ex("alice", "GET", "https://api.example.test/data?k="+fakeGoogle,
			403, "", `{"error":"`+fakeStripe+`"}`),
	}
	snapshot := make([]models.Exchange, len(exchanges))
	copy(snapshot, exchanges)

	first := Analyze(exchanges)
	reversed := []models.Exchange{exchanges[2], exchanges[1], exchanges[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("permutation changed output:\n%+v\nvs\n%+v", got, first)
	}
	for i := 0; i < 10; i++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d not deterministic", i)
		}
	}
	if !reflect.DeepEqual(exchanges, snapshot) {
		t.Fatalf("input mutated: %+v vs %+v", exchanges, snapshot)
	}
	// Mutating a returned entry must not poison later runs.
	if len(first) > 0 && len(first[0].Identities) > 0 {
		first[0].Identities[0] = "mallory"
		first[0].Statuses[0] = 999
		again := Analyze(exchanges)
		for _, e := range again {
			for _, id := range e.Identities {
				if id == "mallory" {
					t.Fatalf("returned slice aliases internal state: %+v", again)
				}
			}
		}
	}
}

// An unknown verdict must not be described as
// "inventoried quiet": that claims a safety judgement
// the module never made.
func TestHardeningUnknownVerdictDetail(t *testing.T) {
	e := Entry{Method: "GET", Endpoint: "https://api.example.test/x",
		Verdict: "not_a_verdict", Pattern: PatternAWSAccessKeyID,
		Location: LocationResponseBody, Identities: []string{"alice"},
		Hits: 1, Statuses: []int{200}}
	if strings.Contains(e.Detail(), "inventoried quiet") {
		t.Fatalf("unknown verdict claimed quiet: %q", e.Detail())
	}
}
