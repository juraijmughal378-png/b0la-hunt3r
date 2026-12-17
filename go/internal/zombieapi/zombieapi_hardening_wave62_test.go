package zombieapi

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 62: identity/method padding and
// Detail-line injection, encoded/obfuscated version and
// path spellings, cross-host grouping fabrication,
// session/token values in templates, determinism under
// reversed input, and empty/malformed/huge inputs.

func TestWave62IdentityMethodPaddingAndInjection(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exHeaders(" alice \nFAKE LINE", " get\nFAKE", "https://api.example.test/v1/things", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		ex("", "  ", "https://api.example.test/v1/things", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v1/things", 200, "{}"),
		ex("\tbob\r\n", "\tpost ", "https://api.example.test/v1/things", 200, "{}"),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	e := entries[0]
	// Padded spellings aggregate with the clean ones,
	// empty identity/method are dropped, and no control
	// character survives into a field or the Detail line.
	if !reflect.DeepEqual(e.Identities, []string{"alice", "alice FAKE LINE", "bob"}) {
		t.Fatalf("identities=%q", e.Identities)
	}
	for _, id := range e.Identities {
		if id == "" || strings.TrimSpace(id) != id || strings.ContainsAny(id, "\r\n\t") {
			t.Fatalf("unclean identity %q in %q", id, e.Identities)
		}
	}
	for _, m := range e.Methods {
		if m == "" || strings.ContainsAny(m, "\r\n\t ") {
			t.Fatalf("unclean method %q in %q", m, e.Methods)
		}
	}
	if !containsString(e.Methods, "GET") || !containsString(e.Methods, "POST") {
		t.Fatalf("methods=%q", e.Methods)
	}
	if strings.ContainsAny(e.Detail(), "\r\n") {
		t.Fatalf("detail line injection: %q", e.Detail())
	}
	// A family seen only with empty identity/method
	// reports none, not a blank list entry.
	only := Analyze([]models.Exchange{
		exHeaders("  ", "", "https://api.example.test/v1/things", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
	})
	if len(only) != 1 || len(only[0].Identities) != 0 || len(only[0].Methods) != 0 {
		t.Fatalf("empty identity/method entries=%+v", only)
	}
	if strings.Contains(only[0].Detail(), "identities ,") ||
		strings.Contains(only[0].Detail(), "methods ,") {
		t.Fatalf("blank list in detail: %q", only[0].Detail())
	}
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestWave62VersionSpellingsCanonical(t *testing.T) {
	// Same version, different spellings: no old/new pair
	// may be fabricated from v02 vs v2 or v2.0 vs v2.
	for _, pair := range [][2]string{
		{"v02", "v2"}, {"v2.0", "v2"}, {"V2", "v2"},
		{"v02.00", "v2"}, {"v2.01", "v2.1"},
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/"+pair[0]+"/things", 200, "{}"),
			ex("alice", "GET", "https://api.example.test/"+pair[1]+"/things", 200, "{}"),
		})
		if len(got) != 0 {
			t.Errorf("%s vs %s fabricated a verdict: %+v", pair[0], pair[1], got)
		}
	}
	// Canonical spelling is reported for a real pair.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v01/things", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/V2.0/things", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Oldest != "v1" || entries[0].Newest != "v2" {
		t.Fatalf("canonical pair entries=%+v", entries)
	}
	// Absurd digit counts are route words, not versions:
	// no rank overflow, no fabricated oldest/newest.
	for _, seg := range []string{"v99999999999999999999", "v2.9999999", "v1234567"} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/"+seg+"/things", 200, "{}"),
			ex("alice", "GET", "https://api.example.test/v2/things", 200, "{}"),
		})
		if len(got) != 0 {
			t.Errorf("segment %s treated as version: %+v", seg, got)
		}
		if versionRank(seg) != -1 {
			t.Errorf("versionRank(%s)=%d, want -1", seg, versionRank(seg))
		}
	}
	// Double-encoded and lookalike spellings stay quiet:
	// one decoding pass is the recorded path, no more.
	for _, seg := range []string{"%2576%2531", "v2beta", "version2", "%EF%BD%962"} {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/"+seg+"/things", 200, "{}"),
			ex("alice", "GET", "https://api.example.test/v2/things", 200, "{}"),
		})
		if len(got) != 0 {
			t.Errorf("lookalike segment %s flagged: %+v", seg, got)
		}
	}
}

func TestWave62ObfuscatedPathsGroupAndRedact(t *testing.T) {
	// Dot segments, backslash separators and matrix
	// parameters are path spelling, not new families:
	// each old-version spelling must group with v2.
	for _, old := range []string{
		"https://api.example.test/v1/./things",
		"https://api.example.test/api/../v1/things",
		"https://api.example.test/%2e%2e/v1/things",
		`https://api.example.test/v1\things`,
		"https://api.example.test/v1;foo=bar/things",
		"https://api.example.test/v1/things;jsessionid=sessvalue98765",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", old, 200, "{}"),
			ex("alice", "GET", "https://api.example.test/v2/things", 200, "{}"),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed ||
			entries[0].Template != "/things" || entries[0].Oldest != "v1" {
			t.Errorf("old spelling %s entries=%+v", old, entries)
			continue
		}
		if strings.Contains(entries[0].Template+entries[0].Detail(), "sessvalue98765") {
			t.Errorf("session value leaked for %s: %+v", old, entries[0])
		}
	}
	// Session/token values never reach a template or
	// Detail, in matrix params or name=value segments,
	// and a control character in a segment cannot inject
	// a Detail line.
	entries := Analyze([]models.Exchange{
		exHeaders("alice", "GET",
			"https://api.example.test/v1/reset/token=shortvalue42", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		exHeaders("alice", "GET",
			"https://api.example.test/v1/login/password=hunter2value", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		exHeaders("alice", "GET",
			"https://api.example.test/v1/foo%0AFAKELINE", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		exHeaders("alice", "GET",
			"https://api.example.test/v1/widgets;jsessionid=sessvalue98765", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
	})
	if len(entries) != 4 {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		rendered := e.Template + " " + e.Detail()
		for _, secret := range []string{"shortvalue42", "hunter2value", "sessvalue98765"} {
			if strings.Contains(rendered, secret) {
				t.Errorf("value %s leaked: %s", secret, rendered)
			}
		}
		if strings.ContainsAny(rendered, "\r\n") {
			t.Errorf("detail line injection: %q", rendered)
		}
	}
}

func TestWave62CrossHostGroupingNoFabrication(t *testing.T) {
	// Different registrable domains are different
	// services: no verdict may be assembled across them.
	quiet := map[string][]models.Exchange{
		"old version across domains": {
			ex("alice", "GET", "https://api.example.test/v1/things", 200, "{}"),
			ex("alice", "GET", "https://api.other.test/v2/things", 200, "{}"),
		},
		"nonprod across domains": {
			ex("alice", "GET", "https://api.example.test/v2/widgets", 200, "{}"),
			ex("alice", "GET", "https://staging.api.other.test/v2/widgets", 200, "{}"),
		},
		"deprecated evidence and success across domains": {
			exHeaders("alice", "GET", "https://api.example.test/v1/things", 404,
				[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
			ex("alice", "GET", "https://api.other.test/v1/things", 200, "{}"),
		},
		"co.uk tenants": {
			ex("alice", "GET", "https://api.example.co.uk/v1/things", 200, "{}"),
			ex("alice", "GET", "https://api.other.co.uk/v2/things", 200, "{}"),
		},
		"different IPs": {
			ex("alice", "GET", "https://127.0.0.1/v1/things", 200, "{}"),
			ex("alice", "GET", "https://10.0.0.1/v2/things", 200, "{}"),
		},
		"relative vs absolute": {
			exHeaders("alice", "GET", "/v1/things", 404,
				[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
			ex("alice", "GET", "https://api.example.test/v1/things", 200, "{}"),
		},
	}
	for name, in := range quiet {
		if got := Analyze(in); len(got) != 0 {
			t.Errorf("%s fabricated: %+v", name, got)
		}
	}
	// Same registrable domain, different subdomains:
	// still one inventory family.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/things", 200, "{}"),
		ex("alice", "GET", "https://www.example.test/v2/things", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed {
		t.Fatalf("same-domain subdomains entries=%+v", entries)
	}
	// co.uk: staging subdomain of the same registrable
	// domain is sprawl; a registrable staging.co.uk is
	// not a staging subdomain of anything.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.co.uk/v2/widgets", 200, "{}"),
		ex("alice", "GET", "https://staging.example.co.uk/v2/widgets", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictNonProdHost {
		t.Fatalf("co.uk sprawl entries=%+v", entries)
	}
	if isNonProdHost("staging.co.uk") || isNonProdHost("staging.test.") {
		t.Fatalf("registrable marker label must not be non-prod")
	}
	// Trailing-dot host spelling groups and displays
	// without the dot.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test./v2/widgets", 200, "{}"),
		ex("alice", "GET", "https://staging.api.example.test/v2/widgets", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].ProdHost != "api.example.test" {
		t.Fatalf("trailing-dot entries=%+v", entries)
	}
	// Same IP, different ports: one family.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://127.0.0.1:8080/v1/things", 200, "{}"),
		ex("alice", "GET", "https://127.0.0.1:9090/v2/things", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed {
		t.Fatalf("same-IP entries=%+v", entries)
	}
}

func TestWave62DeterminismReversedAndHuge(t *testing.T) {
	input := []models.Exchange{
		ex("bob", "POST", "https://staging.api.example.test/v1/things/1", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/things/2", 200, "{}"),
		exHeaders("alice", "GET", "https://api.other.test/v1/things", 200,
			[]models.HeaderRecord{{Name: "Sunset", Present: true}}),
		exHeaders("carol", "GET", "https://api.example.test/v1/dead", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		ex("alice", "GET", "https://api.example.test/v2/hosted", 200, "{}"),
		ex("alice", "GET", "https://staging.api.example.test/v2/hosted", 200, "{}"),
	}
	reversed := make([]models.Exchange, len(input))
	for i, e := range input {
		reversed[len(input)-1-i] = e
	}
	first := Analyze(input)
	if len(first) != 4 {
		t.Fatalf("entries=%+v", first)
	}
	for i := 0; i < 20; i++ {
		if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
			t.Fatalf("reversed input differs:\n got %+v\nwant %+v", got, first)
		}
	}
	// Empty and malformed inputs stay quiet.
	for _, in := range [][]models.Exchange{
		nil,
		{},
		{{}},
		{ex("", "", "://bad", 0, "")},
		{ex("alice", "GET", "https://api.example.test/%zz/things", 200, "{")},
		// Deprecation evidence on a malformed or empty
		// URL is not a served family named "/".
		{exHeaders("alice", "GET", "://bad", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}})},
		{exHeaders("alice", "GET", "", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}})},
	} {
		if got := Analyze(in); len(got) != 0 {
			t.Errorf("malformed %v flagged: %+v", in, got)
		}
	}
	// A token-shaped host label never reaches Detail.
	tokenHost := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6.example.test/v2/widgets", 200, "{}"),
		ex("alice", "GET", "https://staging.example.test/v2/widgets", 200, "{}"),
	})
	if len(tokenHost) != 1 {
		t.Fatalf("token host entries=%+v", tokenHost)
	}
	if strings.Contains(tokenHost[0].ProdHost+tokenHost[0].Detail(),
		"a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6") {
		t.Fatalf("token host label leaked: %+v", tokenHost[0])
	}
	// Huge inputs: a deep path, many distinct versions
	// and a large body with no marker complete linearly
	// and keep the verdict; an escaped deprecated key
	// is still evidence.
	deep := "https://api.example.test/v1" + strings.Repeat("/segment", 20000)
	bigBody := `{"data":"` + strings.Repeat("x", 1<<20) + `"}`
	many := []models.Exchange{
		ex("alice", "GET", deep, 200, bigBody),
		ex("alice", "GET", "https://api.example.test/v2"+strings.Repeat("/segment", 20000), 200, "{}"),
	}
	for i := 3; i < 2000; i++ {
		many = append(many, ex("alice", "GET",
			fmt.Sprintf("https://api.example.test/v%d/things", i), 200, "{}"))
	}
	entries := Analyze(many)
	found := false
	for _, e := range entries {
		if e.Oldest == "v1" && e.Verdict == VerdictOldVersionServed {
			found = true
		}
	}
	if !found {
		t.Fatalf("huge input lost old-version verdict: %d entries", len(entries))
	}
	escaped := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/things", 200, `{"depre\u0063ated":true}`),
	})
	if len(escaped) != 1 || escaped[0].Verdict != VerdictDeprecatedServed {
		t.Fatalf("escaped deprecated key entries=%+v", escaped)
	}
}
