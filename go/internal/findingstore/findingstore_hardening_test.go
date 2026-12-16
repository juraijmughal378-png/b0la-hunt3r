package findingstore

import (
	"strings"
	"testing"
)

// Hardening wave 15 (2026-12-16): fingerprint field-boundary
// injection (the "|"-joined tuple let distinct findings
// collide and dedupe away), URL-template shapes that split
// one hole into many findings, and a Load that silently
// wiped the store on null / mistyped-key JSON.

func TestHardeningFingerprintBoundaryInjection(t *testing.T) {
	a, b := base(), base()
	a.Class, a.OwnerLabel = "bola|read", "victim"
	b.Class, b.OwnerLabel = "bola", "read|victim"
	if Fingerprint(a) == Fingerprint(b) {
		t.Fatal("class/owner boundary injection collides")
	}
	c, d := base(), base()
	c.OwnerLabel, c.AccessedAs = "vic|tim", "attacker"
	d.OwnerLabel, d.AccessedAs = "vic", "tim|attacker"
	if Fingerprint(c) == Fingerprint(d) {
		t.Fatal("owner/accessed-as boundary injection collides")
	}
	s := New()
	if !s.Add(a) || !s.Add(b) || s.Len() != 2 {
		t.Fatalf("distinct findings deduped away: Len=%d", s.Len())
	}
}

func TestHardeningTemplateURLShapes(t *testing.T) {
	cases := map[string]string{
		// Percent-encoded id / route letters are the same route.
		"https://h.test/api/orders/%31%32%33":                                  "https://h.test/api/orders/{id}",
		"https://h.test/%61pi/orders/123":                                      "https://h.test/api/orders/{id}",
		"https://h.test/api/orders/%7B550e8400-e29b-41d4-a716-446655440000%7D": "https://h.test/api/orders/{id}",
		// Slash / dot-segment / trailing-slash drift.
		"https://h.test/api//orders/123/":    "https://h.test/api/orders/{id}",
		"https://h.test/api/./orders/123":    "https://h.test/api/orders/{id}",
		"https://h.test/api/x/../orders/123": "https://h.test/api/orders/{id}",
		"/api/orders/123//":                  "/api/orders/{id}",
		// Default port and trailing-dot host are the same host;
		// a non-default port is not.
		"https://h.test:443/api/orders/123":  "https://h.test/api/orders/{id}",
		"http://h.test:80/api/orders/123":    "http://h.test/api/orders/{id}",
		"https://h.test./api/orders/123":     "https://h.test/api/orders/{id}",
		"https://h.test:8443/api/orders/123": "https://h.test:8443/api/orders/{id}",
		"//h.test/api/orders/123":            "//h.test/api/orders/{id}",
		// Signed, unicode-digit, braced-UUID, email, JWT and
		// matrix-parameter instance segments.
		"https://h.test/api/orders/-123":                                  "https://h.test/api/orders/{id}",
		"https://h.test/api/orders/١٢٣٤٥":                                 "https://h.test/api/orders/{id}",
		"https://h.test/api/users/{550e8400-e29b-41d4-a716-446655440000}": "https://h.test/api/users/{id}",
		"https://h.test/api/users/alice@example.com":                      "https://h.test/api/users/{id}",
		"https://h.test/api/sessions/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U": "https://h.test/api/sessions/{id}",
		"https://h.test/api/orders/123;jsessionid=ABC123":                                                                          "https://h.test/api/orders/{id}",
		"https://h.test/api/orders;v=2/123":                                                                                        "https://h.test/api/orders/{id}",
		// False-positive guards: route vocabulary survives.
		"https://h.test/api/v2/oauth2/token":         "https://h.test/api/v2/oauth2/token",
		"https://h.test/files/annual-report.pdf":     "https://h.test/files/annual-report.pdf",
		"https://h.test/api/administratorsettings/x": "https://h.test/api/administratorsettings/x",
		"https://h.test/api/a%2Fb/123":               "https://h.test/api/a%2Fb/{id}",
		"https://h.test/API/Orders/123":              "https://h.test/API/Orders/{id}",
	}
	for in, want := range cases {
		if got := TemplateURL(in); got != want {
			t.Errorf("TemplateURL(%q) = %q, want %q", in, got, want)
		}
	}
	// The same hole reached through drifted spellings dedupes.
	s := New()
	f := base()
	f.URL = "https://api.example.com:443/api//orders/%31%32%33/"
	if !s.Add(f) {
		t.Fatal("first Add should be new")
	}
	g := base()
	g.URL = "https://api.example.com/api/orders/98765"
	if s.Add(g) {
		t.Fatal("drifted spelling of same hole counted as new")
	}
}

func TestHardeningLoadRejectsWipeShapes(t *testing.T) {
	for _, data := range []string{
		`null`,
		`{}`,
		`{"findings":null}`,
		`{"finding":[]}`, // mistyped key used to wipe the store
		`{"findings":[],"extra":1}`,
		`{"findings":[null]}`,
		`{"findings":[]} {"findings":[]}`,
	} {
		s := New()
		s.Add(base())
		if err := s.Load([]byte(data)); err == nil {
			t.Errorf("Load(%s) succeeded, want error", data)
		}
		if s.Len() != 1 {
			t.Errorf("Load(%s) mutated store: Len=%d, want 1", data, s.Len())
		}
	}
	// A genuine empty store still round-trips.
	empty := New()
	data, err := empty.Save()
	if err != nil {
		t.Fatal(err)
	}
	s := New()
	s.Add(base())
	if err := s.Load(data); err != nil || s.Len() != 0 {
		t.Fatalf("Load(empty save) = %v, Len=%d", err, s.Len())
	}
	// Huge finding fields fingerprint without blowing up and
	// stay distinct from a one-byte change at the end.
	h1, h2 := base(), base()
	h1.OwnerLabel = strings.Repeat("é", 100000) + "a"
	h2.OwnerLabel = strings.Repeat("é", 100000) + "b"
	if Fingerprint(h1) == Fingerprint(h2) {
		t.Fatal("huge unicode owner labels collide")
	}
}
