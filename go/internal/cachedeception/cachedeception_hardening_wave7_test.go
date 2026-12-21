package cachedeception

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave7 R: dot segments resolve as a browser/cache keys
// them — a popped private segment is not a deception
// shape, and spellings of one resolved path group.
func TestWave7DotSegmentResolution(t *testing.T) {
	for _, url := range []string{
		"https://app.example.test/account/../static/app.css",
		"https://app.example.test/account/%2e%2e/static/app.css",
		"https://app.example.test/account.css/..",
	} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", url, 200, privateBody),
		}); len(got) != 0 {
			t.Fatalf("%s inventoried after resolution: %+v", url, got)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/public/../account.css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/./account.css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/account.css", 200, privateBody),
	}))
	if e.Endpoint != "https://app.example.test/account" || e.Hits != 3 {
		t.Fatalf("resolved spellings split: %+v", e)
	}
}

// Wave7 R: a percent-encoded host must not decode into a
// forged path segment, and numeric ports canonicalise
// (:000 is port 0, never an empty "host:" port).
func TestWave7HostForgeAndPortCanonical(t *testing.T) {
	// A forbidden host decoding is ignored outright,
	// never rendered as a forged path segment.
	for _, entry := range Analyze([]models.Exchange{
		ex("alice", "GET", "https://app%2faccount.example.test/account.css", 200, privateBody),
	}) {
		if strings.Contains(entry.Endpoint, "app/account") {
			t.Fatalf("host decoded into path: %+v", entry)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test:08080/account.css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test:8080/account.css", 200, privateBody),
	}))
	if e.Endpoint != "https://app.example.test:8080/account" || e.Hits != 2 {
		t.Fatalf("port spellings split: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test:000/account.css", 200, privateBody),
	}))
	if e.Endpoint != "https://app.example.test:0/account" {
		t.Fatalf("zero port rendered empty: %+v", e)
	}
}

// Wave7 R: identity labels carrying an email/credential
// never print (distinct labels stay distinct), case /
// fullwidth / format spellings aggregate, oversized
// labels are bounded, and Detail re-scrubbing is
// idempotent.
func TestWave7IdentityHygiene(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("victim@example.test", "GET", "https://app.example.test/account.css", 200, privateBody),
		ex("other@example.test", "GET", "https://app.example.test/account.css", 200, privateBody),
		ex("Alice", "G\u200bET", "https://app.example.test/account.css", 200, privateBody),
		ex("ａｌｉｃｅ", "ＧＥＴ", "https://app.example.test/account.css", 200, privateBody),
	}))
	if e.Method != "GET" || e.Hits != 4 || len(e.Identities) != 3 {
		t.Fatalf("entry = %+v", e)
	}
	for _, leak := range []string{"victim@", "other@"} {
		if strings.Contains(e.Detail(), leak) ||
			strings.Contains(strings.Join(e.Identities, ","), leak) {
			t.Fatalf("identity leaked %q: %+v detail %q", leak, e, e.Detail())
		}
	}
	// Detail shows the same redacted labels Analyze stored.
	for _, id := range e.Identities {
		if !strings.Contains(e.Detail(), id) {
			t.Fatalf("detail identity %q not idempotent: %q", id, e.Detail())
		}
	}
	long := only(t, Analyze([]models.Exchange{
		ex(strings.Repeat("a", 500), "GET", "https://app.example.test/account.css", 200, privateBody),
	}))
	if len([]rune(long.Identities[0])) > 137 ||
		!strings.Contains(long.Detail(), long.Identities[0]) {
		t.Fatalf("oversized label unbounded/non-idempotent: %q", long.Identities[0])
	}
}

// Wave7 R: a credential name=value segment under a
// private path is redacted from the endpoint, and a
// hand-built Entry cannot inject through Detail.
func TestWave7CredentialSegmentAndDetailScrub(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account/password=pw-value-123.css", 200, privateBody),
	}))
	if e.Endpoint != "https://app.example.test/account/{redacted}" ||
		strings.Contains(e.Detail(), "pw-value-123") {
		t.Fatalf("credential segment printed: %+v %q", e, e.Detail())
	}
	hand := Entry{
		Method: "GET\nFAKE", Endpoint: "https://app.example.test/account x",
		Suffix: ".css\nFAKE", Verdict: VerdictStaticSuffixRefused,
		Identities: []string{"victim@example.test"}, Statuses: []int{404},
	}
	if d := hand.Detail(); strings.Contains(d, "\n") ||
		strings.Contains(d, "victim@") || strings.Contains(d, ".css") {
		t.Fatalf("hand-built detail injection: %q", d)
	}
}

// Wave7 R: helper boundaries — only real suffixes pass
// Detail scrubbing; ordinary route words are not
// credential segments.
func TestWave7HelperBoundaries(t *testing.T) {
	for in, want := range map[string]string{
		".css": ".css", ";.js": ";.js", "/.png": "/.png",
		"": "", ".html": "{redacted}", "css": "{redacted}",
		";.cssx": "{redacted}",
	} {
		if got := scrubSuffix(in); got != want {
			t.Fatalf("scrubSuffix(%q) = %q, want %q", in, got, want)
		}
	}
	for _, seg := range []string{"account", "token", "auth", "settings"} {
		if secretSegment(seg) {
			t.Fatalf("route word %q judged secret", seg)
		}
	}
	for _, seg := range []string{"token=abc", "api-key:abc", "x-ghp_abc"} {
		if !secretSegment(seg) {
			t.Fatalf("credential segment %q missed", seg)
		}
	}
}
