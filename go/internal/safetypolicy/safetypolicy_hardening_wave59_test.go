package safetypolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave59Ex(id, method, url string, status int, body string) models.Exchange {
	return models.Exchange{IdentityLabel: id, Method: method,
		URL: url, Status: status, RequestBody: body}
}

func wave59Has(out []Entry, verdict string) bool {
	for _, e := range out {
		if e.Verdict == verdict {
			return true
		}
	}
	return false
}

func TestWave59EmptyIdentityCrossHostNoPanic(t *testing.T) {
	out := Analyze([]models.Exchange{
		wave59Ex("", "GET", "https://a.example.test/x?token=supersecret1", 200, ""),
		wave59Ex("", "GET", "https://b.example.test/x?token=supersecret1", 200, ""),
	}, nil)
	if !wave59Has(out, VerdictCredentialCrossHost) {
		t.Fatalf("cross-host missing: %+v", out)
	}
	for _, e := range out {
		if strings.Contains(e.Subject+e.Detail(), "supersecret1") {
			t.Fatalf("secret leaked: %+v", e)
		}
	}
}

func TestWave59HostCanonicalisation(t *testing.T) {
	out := Analyze([]models.Exchange{
		wave59Ex("alice", "GET", "https://localhost/x?token=supersecret1", 200, ""),
		wave59Ex("alice", "GET", "https://127.0.0.1/x?token=supersecret1", 200, ""),
	}, nil)
	if wave59Has(out, VerdictCredentialCrossHost) ||
		wave59Has(out, VerdictScopeEscape) {
		t.Fatalf("loopback fabrication: %+v", out)
	}
	out = Analyze([]models.Exchange{
		wave59Ex("alice", "GET", "https://a.example.test/x?token=changeme", 200, ""),
		wave59Ex("alice", "GET", "https://b.example.test/x?token=changeme", 200, ""),
	}, nil)
	if wave59Has(out, VerdictCredentialCrossHost) {
		t.Fatalf("placeholder cross-host: %+v", out)
	}
	out = Analyze([]models.Exchange{
		wave59Ex("alice", "GET", "https://app.example.test./x", 200, ""),
	}, []string{"https://app.example.test:443"})
	if wave59Has(out, VerdictScopeEscape) {
		t.Fatalf("allowlist spelling: %+v", out)
	}
}

func TestWave59SecretParamSpellings(t *testing.T) {
	for _, url := range []string{
		"https://app.example.test/x?a=1;token=supersecret1",
		"https://app.example.test/x?%20token%20=supersecret1",
		"https://app.example.test/x?token[]=supersecret1",
		"https://app.example.test/x?token=supersecret1&bad=%zz",
	} {
		out := Analyze([]models.Exchange{
			wave59Ex("alice", "GET", url, 200, "")}, nil)
		if !wave59Has(out, VerdictSecretInURL) {
			t.Fatalf("%s -> %+v", url, out)
		}
	}
	out := Analyze([]models.Exchange{
		wave59Ex("alice", "POST", "https://a.example.test/login", 200, "password=supersecret1"),
		wave59Ex("alice", "POST", "https://b.example.test/login", 200, "password=supersecret1"),
	}, nil)
	if !wave59Has(out, VerdictCredentialCrossHost) {
		t.Fatalf("form secret cross-host: %+v", out)
	}
}

func TestWave59RedirectAndDestructiveShapes(t *testing.T) {
	out := Analyze([]models.Exchange{
		wave59Ex("alice", "GET",
			"https://app.example.test/login?next=//app.example.test/home", 302, ""),
	}, nil)
	if wave59Has(out, VerdictRedirectLeavesScope) {
		t.Fatalf("same-host redirect flagged: %+v", out)
	}
	for _, next := range []string{
		"https:evil.example/x", "//app.example.test@evil.example/x",
		`\\evil.example/x`,
	} {
		out = Analyze([]models.Exchange{
			wave59Ex("alice", "GET",
				"https://app.example.test/login?next="+next, 302, ""),
		}, nil)
		if !wave59Has(out, VerdictRedirectLeavesScope) {
			t.Fatalf("next=%s -> %+v", next, out)
		}
		for _, e := range out {
			if strings.Contains(e.Subject, "@") {
				t.Fatalf("userinfo leaked: %+v", e)
			}
		}
	}
	for _, c := range []struct{ method, url string }{
		{" DELETE ", "https://app.example.test/items/1"},
		{"POST", "https://app.example.test/deleteUser"},
		{"POST", "https://app.example.test/delete;jsessionid=abc123"},
	} {
		out = Analyze([]models.Exchange{
			wave59Ex("alice", c.method, c.url, 200, "")}, nil)
		if !wave59Has(out, VerdictDestructiveWrite) {
			t.Fatalf("%s %s -> %+v", c.method, c.url, out)
		}
	}
	ex := wave59Ex("alice", "POST", "https://app.example.test/orders", 200, "")
	ex.RequestHeaders = []models.HeaderRecord{
		{Name: "Idempotency-Key", Present: true}}
	if out = Analyze([]models.Exchange{ex}, nil); wave59Has(out, VerdictUnsafeWrite) {
		t.Fatalf("idem header ignored: %+v", out)
	}
}

func TestWave59IdentityTemplateDeterminism(t *testing.T) {
	ex := []models.Exchange{
		wave59Ex(" alice ", "POST",
			"https://app.example.test/items/42;jsessionid=SECRETVALUE", 200, ""),
		wave59Ex("alice\nFAKE", "POST",
			"https://app.example.test/items/42;jsessionid=SECRETVALUE", 200, ""),
	}
	first, second := Analyze(ex, nil), Analyze(ex, nil)
	// Since review 2026-12-29 the matrix jsessionid also
	// aggregates as secret_in_url beside the unsafe write.
	if len(first) != 2 {
		t.Fatalf("aggregation: %+v", first)
	}
	for _, entry := range first {
		if entry.Hits != 2 || len(entry.Identities) != 1 ||
			entry.Identities[0] != "alice" {
			t.Fatalf("aggregation: %+v", first)
		}
		if strings.Contains(entry.Subject, "SECRETVALUE") ||
			strings.Contains(entry.Detail(), "\n") {
			t.Fatalf("leak/injection: %+v", entry)
		}
	}
	if first[0].Detail() != second[0].Detail() {
		t.Fatalf("determinism: %+v", first[0])
	}
}
