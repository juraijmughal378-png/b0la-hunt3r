package authasym

import (
	"strings"
	"testing"
)

// Hardening 2026-12-19: adversarial FP/FN and secret-leak
// shapes not covered by earlier waves. A parameter segment
// must not be a free pass for glued secrets, HEAD must not
// override a declared GET baseline, and alternate route
// spellings (encoded dots, absolute URLs, unicode slashes)
// must group with the plain spelling.

// HEAD is the read baseline only when no GET is declared:
// a secured HEAD beside a public GET must not manufacture
// an asymmetry against a public write (false positive),
// while a secured GET still wins over a public HEAD.
func TestHardening20261219HeadDoesNotOverrideGet(t *testing.T) {
	if found := FindAsymmetries(hardeningOps(
		op("GET", "/u/{id}", "public"),
		op("HEAD", "/u/{id}", "secured"),
		op("PUT", "/u/{id}", "public"),
	)); len(found) != 0 {
		t.Fatalf("secured HEAD overrode public GET baseline: %+v", found)
	}
	found := FindAsymmetries(hardeningOps(
		op("GET", "/u/{id}", "secured"),
		op("HEAD", "/u/{id}", "public"),
		op("PUT", "/u/{id}", "public"),
	))
	if len(found) != 1 || found[0].ReadMethod != "GET" {
		t.Fatalf("found = %+v, want one GET-baseline asymmetry", found)
	}
}

// Secrets glued to a parameter segment — matrix params,
// encoded query/fragment/semicolon, a secret inside the
// braces, a token suffix — must never reach Path or
// Detail, and the write must still be flagged.
func TestHardening20261219ParamSegmentSecretsNeverReported(t *testing.T) {
	const secret = "SECRETVALUE123456"
	writes := []string{
		"/u/{id};jsessionid=" + secret,
		"/u/{id}%3Ftoken%3D" + secret,
		"/u/{id}%23" + secret,
		"/u/{id}%3Bjsessionid%3D" + secret,
		"/u/{token=" + secret + "}",
		"/u/{id}-AbCdEfGh1234567890IjKlMnOpQrStUv",
		"/u/{id}=" + secret,
	}
	for _, w := range writes {
		found := FindAsymmetries(hardeningOps(
			op("GET", "/u", "secured"),
			op("PUT", w, "public"),
		))
		if len(found) != 1 {
			t.Errorf("write %q: found = %+v, want 1 asymmetry", w, found)
			continue
		}
		if strings.Contains(found[0].Path, secret) ||
			strings.Contains(found[0].Detail(), secret) ||
			strings.Contains(found[0].Path, "AbCdEfGh") {
			t.Errorf("write %q leaked secret: %q / %s", w, found[0].Path, found[0].Detail())
		}
	}
	// A benign suffixed template keeps its shape.
	found := FindAsymmetries(hardeningOps(
		op("GET", "/docs", "secured"),
		op("DELETE", "/docs/{id}.json", "public"),
	))
	if len(found) != 1 || found[0].Path != "/docs/{id}.json" {
		t.Fatalf("benign suffix mangled: %+v", found)
	}
}

// Matrix parameters on a literal segment are not route
// identity: /u;jsessionid=... is /u, grouped and reported
// without the session id.
func TestHardening20261219MatrixParamLiteralGroups(t *testing.T) {
	found := FindAsymmetries(hardeningOps(
		op("GET", "/u", "secured"),
		op("PUT", "/u;jsessionid=SECRETVALUE123456", "public"),
	))
	if len(found) != 1 || found[0].Path != "/u" {
		t.Fatalf("found = %+v, want one asymmetry on /u", found)
	}
}

// Encoded dot segments, absolute URLs (userinfo must never
// be reported), scheme-relative userinfo, unicode slash
// and brace lookalikes, and an encoded backslash are the
// same route as the plain spelling.
func TestHardening20261219AlternateSpellingsGroup(t *testing.T) {
	found := FindAsymmetries(hardeningOps(
		op("GET", "/users", "secured"),
		op("PUT", "/api/%2e%2e/users/{id}", "public"),
		op("GET", "/docs", "secured"),
		op("DELETE", "https://user:SECRETVALUE123456@host.example/docs/{id}", "public"),
		op("GET", "https://host.example/notes", "secured"),
		op("PATCH", "/notes/{id}", "public"),
		op("GET", "/items", "secured"),
		op("PUT", "/items／｛id｝", "public"),
		op("GET", "/tags", "secured"),
		op("DELETE", `/tags%5C{id}`, "undeclared"),
		op("GET", "/files", "secured"),
		op("PUT", "//user:SECRETVALUE123456@host.example/files/{id}", "public"),
	))
	if len(found) != 6 {
		t.Fatalf("found = %+v, want 6 grouped asymmetries", found)
	}
	for _, a := range found {
		if strings.Contains(a.Path, "SECRET") || strings.Contains(a.Detail(), "SECRET") ||
			strings.Contains(a.Path, "host.example") || strings.Contains(a.Path, "..") {
			t.Errorf("authority/secret/dot leaked: %q", a.Path)
		}
	}
}

// Same path and verb with different write states must
// order deterministically, not by map iteration.
func TestHardening20261219SortTieDeterministic(t *testing.T) {
	inv := hardeningOps(
		op("GET", "/u/{id}", "secured"),
		op("PUT", "/u/{id}", "public"),
		op("PUT", "/u/{id}", "undeclared"),
		op("PUT", "/u/{id}", "mystery"),
	)
	first := FindAsymmetries(inv)
	if len(first) != 3 {
		t.Fatalf("found = %+v, want 3", first)
	}
	for i := 0; i < 200; i++ {
		got := FindAsymmetries(inv)
		for j := range first {
			if got[j] != first[j] {
				t.Fatalf("run %d order changed: %+v vs %+v", i, got, first)
			}
		}
	}
}
