package cookieprefix

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 41 (extra CT, reviewer second pass): BOM-prefixed
// URLs, unicode separator drift in prefix category and
// header name, compound credential-pair template/identity
// leakage, mathematical/circled lookalike folding, and
// bounded hand-built Detail lists.
func TestWave41BOMPrefixedURL(t *testing.T) {
	hostOK := models.CookieFlags{Prefix: "host", Secure: true,
		PathPresent: true, PathRoot: true}
	entries := Analyze([]models.Exchange{
		exchange("GET", "\ufeffhttp://app.example.test/login", 200, hostOK)})
	if len(entries) != 1 || entries[0].Verdict != VerdictHostViolation ||
		entries[0].Template != "/login" ||
		!strings.Contains(strings.Join(entries[0].Shapes, ","),
			"insecure-transport") {
		t.Fatalf("BOM http entries = %+v, want insecure-transport /login", entries)
	}
	entries = Analyze([]models.Exchange{
		exchange("GET", "\ufeffhttps://app.example.test/login", 200, hostOK)})
	if len(entries) != 1 || entries[0].Verdict != VerdictHostOK ||
		entries[0].Template != "/login" {
		t.Fatalf("BOM https entries = %+v, want host-ok /login", entries)
	}
}

func TestWave41PrefixAndHeaderDrift(t *testing.T) {
	for _, prefix := range []string{
		"host\u00a0case", "host\tcase", "host\u2010case",
		"host.case", "𝐡𝐨𝐬𝐭", "ⓢⓔⓒⓤⓡⓔ",
	} {
		entries := Analyze([]models.Exchange{exchange("GET",
			"https://app.example.test/", 200,
			models.CookieFlags{Prefix: prefix})})
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("prefix %q entries = %+v, want loud", prefix, entries)
		}
	}
	// Boundaries kept: the literal prefix name and a
	// trailing-dash category are not categories.
	for _, prefix := range []string{"__Host-", "secure-", "hostx"} {
		entries := Analyze([]models.Exchange{exchange("GET",
			"https://app.example.test/", 200,
			models.CookieFlags{Prefix: prefix})})
		if len(entries) != 0 {
			t.Fatalf("prefix %q entries = %+v, want none", prefix, entries)
		}
	}
	for _, name := range []string{
		"set\u2010cookie", "set -cookie", "Set-Cookie:",
		"set\t-cookie", "𝐬𝐞𝐭-𝐜𝐨𝐨𝐤𝐢𝐞",
	} {
		ex := exchange("GET", "https://app.example.test/", 200,
			models.CookieFlags{Prefix: "secure"})
		ex.ResponseHeaders[0].Name = name
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 1 ||
			entries[0].Verdict != VerdictSecureViolation {
			t.Fatalf("header %q entries = %+v", name, entries)
		}
	}
	// set_cookie is a different header, never judged.
	ex := exchange("GET", "https://app.example.test/", 200,
		models.CookieFlags{Prefix: "secure"})
	ex.ResponseHeaders[0].Name = "set_cookie"
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("set_cookie entries = %+v, want none", entries)
	}
}

func TestWave41CompoundCredentialPairLeakage(t *testing.T) {
	hostOK := models.CookieFlags{Prefix: "host", Secure: true,
		PathPresent: true, PathRoot: true}
	for _, raw := range []string{
		"https://app.example.test/jsessionid=shortsecret/login",
		"https://app.example.test/phpsessid=shortsecret/login",
		"https://app.example.test/client_secret=shortsecret/login",
		"https://app.example.test/refresh_token=shortsecret/login",
		"https://app.example.test/access_token:shortsecret/login",
		"https://app.example.test/session_key=shortsecret/login",
	} {
		entries := Analyze([]models.Exchange{
			exchange("GET", raw, 200, hostOK)})
		if len(entries) != 1 ||
			strings.Contains(entries[0].Template, "shortsecret") ||
			strings.Contains(entries[0].Detail(), "shortsecret") {
			t.Fatalf("url %q leaked: %+v", raw, entries)
		}
	}
	// Benign lookalikes keep their route structure.
	entries := Analyze([]models.Exchange{
		exchange("GET", "https://app.example.test/tokenizer=fast/login",
			200, hostOK),
		exchange("GET", "https://app.example.test/password-reset/login",
			200, hostOK),
	})
	templates := map[string]bool{}
	for _, e := range entries {
		templates[e.Template] = true
	}
	if !templates["/tokenizer=fast/login"] ||
		!templates["/password-reset/login"] {
		t.Fatalf("benign templates folded: %+v", entries)
	}
	// Credential-pair identity labels redact, distinct
	// pairs stay distinct, plain labels survive.
	mk := func(label string) models.Exchange {
		e := exchange("GET", "https://app.example.test/login", 200, hostOK)
		e.IdentityLabel = label
		return e
	}
	entries = Analyze([]models.Exchange{
		mk("token=shortsecret"), mk("access_token:othersecret"),
		mk("alice"),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 3 ||
		strings.Contains(entries[0].Detail(), "shortsecret") ||
		strings.Contains(entries[0].Detail(), "othersecret") ||
		!strings.Contains(entries[0].Detail(), "alice") {
		t.Fatalf("identity entries = %+v detail %s",
			entries, entries[0].Detail())
	}
}

func TestWave41DetailBounded(t *testing.T) {
	ids := make([]string, 0, 500)
	for i := 0; i < 500; i++ {
		ids = append(ids, fmt.Sprintf("user%d", i))
	}
	statuses := make([]int, 0, 500)
	for i := 0; i < 500; i++ {
		statuses = append(statuses, 200+i)
	}
	e := Entry{Template: "/login", Method: "GET",
		Verdict: VerdictHostOK, Identities: ids, Hits: -3,
		Statuses: statuses,
		Shapes:   []string{"host-contract-kept", "host-contract-kept"}}
	d := e.Detail()
	if strings.Count(d, "host-contract-kept") != 1 ||
		strings.Contains(d, "user499") ||
		strings.Contains(d, "-3 hit") ||
		len(d) > 4096 {
		t.Fatalf("unbounded Detail (%d bytes): %s", len(d), d)
	}
}
