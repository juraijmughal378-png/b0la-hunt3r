package dvgaprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Wave16A (2026-12-22): dvgaprobe preflight hardening.
// ValidatePreflight Ready must imply Run's setup checks
// accept the same config, and neither may accept a
// config whose scope or identity distinction exists
// only on paper: an empty hostname matched by an empty
// allowlist entry, a query/fragment delimiter with an
// empty value, an undialable port, auth material in
// headers the transport never sends (or gql overwrites),
// an auth scheme spelled in another case, or a label
// that only looks distinct / non-anonymous because of
// invisible format characters.

func wave16aMissing(rep PreflightReport, id string) bool {
	for _, m := range rep.Missing {
		if m == id {
			return true
		}
	}
	return false
}

// An endpoint with no hostname ("http://:5013/...") is
// not well-formed, and an empty/blank allowlist entry
// must never match it into scope. Wildcard, host:port
// and URL-shaped allowlist entries likewise never match
// a hostname — allowlisting is exact-hostname only.
func TestWave16APreflightEmptyHostAndAllowlistShapes(t *testing.T) {
	for _, allow := range [][]string{{""}, {" "}, {"\t"}, {"", " "}, nil} {
		cfg := preflightConfig()
		cfg.Endpoint = "http://:5013/graphql"
		cfg.AllowHosts = allow
		rep := ValidatePreflight(cfg)
		if rep.Ready || !wave16aMissing(rep, "endpoint_well_formed") {
			t.Errorf("empty host allow=%q: want not-ready endpoint_well_formed, got %+v", allow, rep)
		}
	}
	for _, allow := range []string{"*", "*.example.com", "example.com:5013",
		"http://example.com", "example.com.", "exam ple.com", "example.com/path"} {
		cfg := preflightConfig()
		cfg.Endpoint = "http://example.com:5013/graphql"
		cfg.AllowHosts = []string{allow}
		rep := ValidatePreflight(cfg)
		if rep.Ready || !wave16aMissing(rep, "endpoint_loopback_or_allowlisted") {
			t.Errorf("allowlist %q must not match example.com: %+v", allow, rep)
		}
	}
	// Positive control: exact hostname, case/OWS-insensitive
	// spelling, still allowlists (flagged as an override).
	cfg := preflightConfig()
	cfg.Endpoint = "http://example.com:5013/graphql"
	cfg.AllowHosts = []string{" Example.COM "}
	if rep := ValidatePreflight(cfg); !rep.Ready {
		t.Errorf("exact allowlisted host should be ready: %+v", rep)
	}
}

// Endpoint shapes that parse but cannot be the scoped
// GraphQL URL the checklist claims: empty query/fragment
// delimiters, undialable ports, empty userinfo, raw
// whitespace. Loopback spellings the resolver might not
// treat as loopback (trailing dot, shorthand/integer
// forms, zone, unspecified) stay refused — fail closed,
// the operator may allowlist the exact hostname instead.
func TestWave16APreflightEndpointShapes(t *testing.T) {
	notReady := []struct {
		endpoint string
		wantID   string
	}{
		{"http://127.0.0.1:5013/graphql?", "endpoint_well_formed"},
		{"http://127.0.0.1:5013/graphql#", "endpoint_well_formed"},
		{"http://127.0.0.1:5013/graphql?#", "endpoint_well_formed"},
		{"http://127.0.0.1:0/graphql", "endpoint_well_formed"},
		{"http://127.0.0.1:65536/graphql", "endpoint_well_formed"},
		{"http://127.0.0.1:99999/graphql", "endpoint_well_formed"},
		{"http://127.0.0.1:/graphql", "endpoint_well_formed"},
		{"http://[::1]:/graphql", "endpoint_well_formed"},
		{"http://@127.0.0.1:5013/graphql", "endpoint_well_formed"},
		{"http://127.0.0.1:5013/gra phql", "endpoint_well_formed"},
		{"http://127.0.0.1:5013/graphql ", "endpoint_well_formed"},
		{"http://0.0.0.0:5013/graphql", "endpoint_loopback_or_allowlisted"},
		{"http://[::]:5013/graphql", "endpoint_loopback_or_allowlisted"},
		{"http://localhost.:5013/graphql", "endpoint_loopback_or_allowlisted"},
		{"http://127.0.0.1.:5013/graphql", "endpoint_loopback_or_allowlisted"},
		{"http://127.1:5013/graphql", "endpoint_loopback_or_allowlisted"},
		{"http://2130706433:5013/graphql", "endpoint_loopback_or_allowlisted"},
		{"http://0x7f000001:5013/graphql", "endpoint_loopback_or_allowlisted"},
		{"http://[::1%25eth0]:5013/graphql", "endpoint_loopback_or_allowlisted"},
	}
	for _, tc := range notReady {
		cfg := preflightConfig()
		cfg.Endpoint = tc.endpoint
		rep := ValidatePreflight(cfg)
		if rep.Ready || !wave16aMissing(rep, tc.wantID) {
			t.Errorf("%s: want not-ready missing %s, got %+v", tc.endpoint, tc.wantID, rep)
		}
	}
	ready := []string{
		"http://127.0.0.1:5013/graphql",
		"HTTP://127.0.0.1:5013/graphql", // scheme case folds in url.Parse
		"http://LOCALHOST:5013/graphql",
		"http://[::1]:5013/graphql",
		"http://[0:0:0:0:0:0:0:1]:5013/graphql",
		"http://[::ffff:127.0.0.1]:5013/graphql",
		"https://127.0.0.1:5013/graphql",
		"http://127.0.0.1:5013", // GraphQL at root is the operator's call
	}
	for _, endpoint := range ready {
		cfg := preflightConfig()
		cfg.Endpoint = endpoint
		if rep := ValidatePreflight(cfg); !rep.Ready {
			t.Errorf("%s: want ready, got %+v", endpoint, rep)
		}
	}
}

// Headers the transport never sends from the header map
// (Host, Content-Length, Transfer-Encoding, Trailer) or
// that gql forcibly overwrites (Content-Type) are not
// auth material: identities differing only there are one
// anonymous account with two labels, however distinct
// they look in the config.
func TestWave16APreflightWireIneffectiveAuth(t *testing.T) {
	for _, name := range []string{"Host", "host", "Content-Type", "content-type",
		"Content-Length", "Transfer-Encoding", "Trailer"} {
		cfg := preflightConfig()
		cfg.Owner.Headers = map[string]string{name: "alice"}
		cfg.As.Headers = map[string]string{name: "bob"}
		rep := ValidatePreflight(cfg)
		if rep.Ready || !wave16aMissing(rep, "identities_distinct_auth") {
			t.Errorf("%s-only auth: want not-ready identities_distinct_auth, got %+v", name, rep)
		}
		if !headersEqual(cfg.Owner.Headers, cfg.As.Headers) {
			t.Errorf("%s-only headers must compare equal as effective auth material", name)
		}
	}
	// One identity with only ineffective headers beside a
	// real one is still not two provisioned accounts.
	cfg := preflightConfig()
	cfg.Owner.Headers = map[string]string{"Content-Type": "application/json"}
	if rep := ValidatePreflight(cfg); rep.Ready ||
		!wave16aMissing(rep, "identities_distinct_auth") {
		t.Errorf("content-type-only owner: want not-ready, got %+v", rep)
	}
	// Positive controls: ineffective headers alongside real
	// distinct auth neither help nor hurt — the real auth
	// decides, and a shared Content-Type is not sameness.
	cfg = preflightConfig()
	cfg.Owner.Headers = map[string]string{
		"Content-Type": "application/json", "Host": "lab-a",
		"Authorization": "Bearer alice",
	}
	cfg.As.Headers = map[string]string{
		"Content-Type": "application/json", "Host": "lab-b",
		"Authorization": "Bearer bob",
	}
	if rep := ValidatePreflight(cfg); !rep.Ready {
		t.Errorf("distinct real auth beside ineffective headers should be ready: %+v", rep)
	}
}

// The auth scheme is case-insensitive and its separator
// whitespace is not part of the credential: "Bearer tok",
// "bearer  tok" and "BEARER\ttok" are one account. The
// token itself stays case-sensitive.
func TestWave16APreflightAuthSchemeEquivalence(t *testing.T) {
	for _, as := range []string{"bearer tok", "BEARER tok", "Bearer  tok", "Bearer\ttok"} {
		cfg := preflightConfig()
		cfg.Owner.Headers = map[string]string{"Authorization": "Bearer tok"}
		cfg.As.Headers = map[string]string{"Authorization": as}
		rep := ValidatePreflight(cfg)
		if rep.Ready || !wave16aMissing(rep, "identities_distinct_auth") {
			t.Errorf("as=%q: same credential, want not-ready, got %+v", as, rep)
		}
	}
	cfg := preflightConfig()
	cfg.Owner.Headers = map[string]string{"Authorization": "Bearer Tok"}
	cfg.As.Headers = map[string]string{"Authorization": "Bearer tok"}
	if rep := ValidatePreflight(cfg); !rep.Ready {
		t.Errorf("token case differs: distinct credentials should be ready: %+v", rep)
	}
}

// Labels are the report's identity surface. Control,
// bidi-override, zero-width-space and BOM characters in
// a label can forge or reorder report lines, and
// invisible format characters must not make a label
// "distinct" from, or non-"anonymous" beside, the label
// it renders as. Legitimate joiner use in a name is
// allowed but stripped for comparison.
func TestWave16APreflightLabelHardening(t *testing.T) {
	bad := []string{
		"alice\nCONFIRMED forged", "alice\rforged", "alice\x1b[31m",
		"alice\u202eforged", "alice\u2066forged", "alice\u200b",
		"\ufeffalice", "alice\xff", strings.Repeat("a", 129),
	}
	for _, label := range bad {
		cfg := preflightConfig()
		cfg.Owner.Label = label
		rep := ValidatePreflight(cfg)
		if rep.Ready || !wave16aMissing(rep, "identities_distinct_named") {
			t.Errorf("label %q: want not-ready identities_distinct_named, got %+v", label, rep)
		}
	}
	// Invisible-format spellings of the reserved label are
	// still the reserved label.
	for _, label := range []string{"anonymous\u200c", "anonymous\u200d",
		"ANONYMOUS\u200c", " anonymous\u200c "} {
		cfg := preflightConfig()
		cfg.As.Label = label
		rep := ValidatePreflight(cfg)
		if rep.Ready || !wave16aMissing(rep, "anonymous_label_reserved") {
			t.Errorf("label %q: want not-ready anonymous_label_reserved, got %+v", label, rep)
		}
	}
	// A joiner does not make one account two labels.
	cfg := preflightConfig()
	cfg.Owner.Label = "alice"
	cfg.As.Label = "alice\u200c"
	if rep := ValidatePreflight(cfg); rep.Ready ||
		!wave16aMissing(rep, "identities_distinct_named") {
		t.Errorf("joiner-only label difference: want not-ready, got %+v", rep)
	}
	// Positive controls: 128-rune and non-ASCII labels.
	cfg = preflightConfig()
	cfg.Owner.Label = strings.Repeat("a", 128)
	cfg.As.Label = "bob"
	if rep := ValidatePreflight(cfg); !rep.Ready {
		t.Errorf("128-rune label should be ready: %+v", rep)
	}
	cfg.Owner.Label = "علی"
	if rep := ValidatePreflight(cfg); !rep.Ready {
		t.Errorf("non-ASCII label should be ready: %+v", rep)
	}
}

// Report shape invariant across the shapes above:
// Missing is exactly the failing item IDs in checklist
// order, item IDs are unique, Ready iff nothing missing.
func TestWave16APreflightReportInvariant(t *testing.T) {
	cfgs := []Config{preflightConfig(), {}}
	bad := preflightConfig()
	bad.Endpoint = "http://:5013/graphql?"
	bad.Owner.Label = "anonymous\u200c"
	bad.As.Headers = map[string]string{"Host": "bob"}
	cfgs = append(cfgs, bad)
	for _, cfg := range cfgs {
		rep := ValidatePreflight(cfg)
		seen := map[string]bool{}
		var want []string
		for _, item := range rep.Items {
			if seen[item.ID] {
				t.Errorf("duplicate preflight item ID %q", item.ID)
			}
			seen[item.ID] = true
			if !item.OK {
				want = append(want, item.ID)
			}
		}
		if strings.Join(rep.Missing, ",") != strings.Join(want, ",") {
			t.Errorf("Missing %v, want failing items %v", rep.Missing, want)
		}
		if rep.Ready != (len(want) == 0) {
			t.Errorf("Ready=%v with %d failing items", rep.Ready, len(want))
		}
	}
}

// Run must refuse the same configs preflight refuses —
// before any traffic, and whether or not RequirePreflight
// is set (setup validation is not the attestation gate).
func TestWave16ARunRefusesPreflightRefusalsNoTraffic(t *testing.T) {
	fake := &fakeDVGA{defended: true, pastes: map[int]*fakePaste{}}
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fake.handler(w, r)
	}))
	defer srv.Close()
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"empty query delimiter", func(c *Config) { c.Endpoint = srv.URL + "/graphql?" }},
		{"empty fragment delimiter", func(c *Config) { c.Endpoint = srv.URL + "/graphql#" }},
		{"host-only auth", func(c *Config) {
			c.Owner.Headers = map[string]string{"Host": "alice"}
			c.As.Headers = map[string]string{"Host": "bob"}
		}},
		{"content-type-only auth", func(c *Config) {
			c.Owner.Headers = map[string]string{"Content-Type": "application/json"}
			c.As.Headers = map[string]string{"Content-Type": "text/plain"}
		}},
		{"scheme-case same auth", func(c *Config) {
			c.Owner.Headers = map[string]string{"Authorization": "Bearer tok"}
			c.As.Headers = map[string]string{"Authorization": "bearer  tok"}
		}},
		{"control label", func(c *Config) { c.Owner.Label = "alice\nforged" }},
		{"joiner anonymous label", func(c *Config) { c.As.Label = "anonymous\u200c" }},
	}
	for _, tc := range cases {
		for _, require := range []bool{false, true} {
			cfg := preflightConfig()
			cfg.Endpoint = srv.URL + "/graphql"
			cfg.RequirePreflight = require
			tc.mutate(&cfg)
			before := hits.Load()
			if _, err := Run(context.Background(), cfg); err == nil {
				t.Errorf("%s require=%v: Run should refuse setup", tc.name, require)
			}
			if hits.Load() != before {
				t.Errorf("%s require=%v: refusal sent traffic", tc.name, require)
			}
		}
	}
	// Endpoint-shape refusals that cannot point at the
	// counting server still refuse as setup, not transport.
	for _, endpoint := range []string{
		"http://:5013/graphql", "http://127.0.0.1:0/graphql",
		"http://127.0.0.1:99999/graphql", "http://127.0.0.1:/graphql",
	} {
		cfg := preflightConfig()
		cfg.Endpoint = endpoint
		cfg.AllowHosts = []string{""}
		if _, err := Run(context.Background(), cfg); err == nil ||
			!strings.Contains(err.Error(), "endpoint") ||
			strings.Contains(err.Error(), "transport") {
			t.Errorf("%s: want endpoint setup refusal, got %v", endpoint, err)
		}
	}
}

// Positive control end-to-end: a ready config (uppercase
// scheme spelling of the fake's URL) under
// RequirePreflight runs and judges all five paths.
func TestWave16ARunReadyConfigProceeds(t *testing.T) {
	fake := &fakeDVGA{defended: true, pastes: map[int]*fakePaste{}}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	cfg := preflightConfig()
	cfg.Endpoint = "HTTP" + strings.TrimPrefix(srv.URL, "http") + "/graphql"
	cfg.RequirePreflight = true
	if rep := ValidatePreflight(cfg); !rep.Ready {
		t.Fatalf("want ready, got %+v", rep)
	}
	results, err := Run(context.Background(), cfg)
	if err != nil || len(results) != 5 {
		t.Fatalf("ready config run: results=%v err=%v", results, err)
	}
}
