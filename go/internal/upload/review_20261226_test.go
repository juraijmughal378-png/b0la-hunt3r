package upload

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(identity, method, rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: rawURL,
		Status: 200, RequestBody: body}
}

const reviewBody = "Content-Disposition: form-data; name=\"f\"; filename=\"shell.php\""

// Disguised method, filename marker, JSON field and path
// segment spellings inventory like the plain forms.
func TestReviewDisguisedSpellings(t *testing.T) {
	for _, method := range []string{"ＰＯＳＴ", "𝐏𝐎𝐒𝐓", "PОST", "ⓅⓄⓈⓉ"} {
		entries := Analyze([]models.Exchange{reviewEx("alice", method,
			"https://app.example/upload", reviewBody)})
		if len(entries) != 1 || entries[0].Verdict != VerdictExecutableUploadServed ||
			entries[0].Method != "POST" {
			t.Fatalf("method %q: %+v", method, entries)
		}
	}
	entries := Analyze([]models.Exchange{reviewEx("alice", "POST",
		"https://app.example/upload",
		"Content-Disposition: form-data; ｆｉｌｅｎａｍｅ=\"shell.php\"")})
	if len(entries) != 1 || entries[0].Extension != "php" {
		t.Fatalf("fullwidth filename marker: %+v", entries)
	}
	entries = Analyze([]models.Exchange{reviewEx("alice", "POST",
		"https://app.example/api", `{"𝐟𝐢𝐥𝐞𝐧𝐚𝐦𝐞":"shell.php"}`)})
	if len(entries) != 1 || entries[0].Extension != "php" {
		t.Fatalf("math json field: %+v", entries)
	}
	entries = Analyze([]models.Exchange{reviewEx("alice", "POST",
		"https://app.example/ｕｐｌｏａｄ", "")})
	if len(entries) != 1 {
		t.Fatalf("fullwidth path segment: %+v", entries)
	}
	// Backslash and percent-encoded-host URL spellings.
	entries = Analyze([]models.Exchange{reviewEx("alice", "POST",
		`https:\\app.example\upload`, reviewBody)})
	if len(entries) != 1 || entries[0].Extension != "php" {
		t.Fatalf("backslash url: %+v", entries)
	}
	entries = Analyze([]models.Exchange{reviewEx("alice", "POST",
		"https://app%2eexample/upload", reviewBody)})
	if len(entries) != 1 || entries[0].Extension != "php" {
		t.Fatalf("percent host: %+v", entries)
	}
	// Positive control.
	entries = Analyze([]models.Exchange{reviewEx("alice", "POST",
		"https://app.example/upload", reviewBody)})
	if len(entries) != 1 || entries[0].Verdict != VerdictExecutableUploadServed {
		t.Fatalf("control: %+v", entries)
	}
}

func TestReviewIdentityLeaks(t *testing.T) {
	for _, id := range []string{"alice@localhost", "password=hunter2secret",
		"alice:hunter2secret", "whsec_abc123def456", "npm_abc123def456", "alice,bob"} {
		entries := Analyze([]models.Exchange{reviewEx(id, "POST",
			"https://app.example/upload", reviewBody)})
		joined := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
		for _, leak := range []string{"alice@localhost", "hunter2secret",
			"whsec_abc123def456", "npm_abc123def456", "alice,bob"} {
			if strings.Contains(joined, leak) {
				t.Fatalf("identity %q leaked %q: %s", id, leak, joined)
			}
		}
	}
	entries := Analyze([]models.Exchange{reviewEx("alice", "POST",
		"https://app.example/upload", reviewBody)})
	if len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("control identity: %+v", entries[0].Identities)
	}
}

// Punycode and unicode spellings of one host group.
func TestReviewPunycodeGrouping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "POST", "https://xn--bcher-kva.example/upload", reviewBody),
		reviewEx("alice", "POST", "https://bücher.example/upload", reviewBody),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("punycode split: %+v", entries)
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{Method: "POST", Endpoint: "https://app.example/upload",
		Verdict: VerdictExecutableUploadServed, Extension: "png",
		Identities: []string{"alice", "alice"}, Hits: -1,
		Statuses: []int{403, 403}}.Detail()
	if strings.Contains(d, "executable-extension upload") ||
		strings.Contains(d, "-1") {
		t.Fatalf("hand-built detail overclaims: %s", d)
	}
	d = Entry{Method: "POST", Endpoint: "https://app.example/upload",
		Verdict: VerdictUploadRefused, Extension: "php",
		Statuses: []int{200}}.Detail()
	if strings.Contains(d, "every recorded upload attempt") {
		t.Fatalf("refused claim contradicted: %s", d)
	}
	d = Entry{Method: "POST", Endpoint: "https://app.example/upload",
		Verdict: VerdictExecutableUploadServed, Extension: "php",
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}.Detail()
	if !strings.Contains(d, "executable-extension upload (.php) answered 2xx") {
		t.Fatalf("control detail changed: %s", d)
	}
}
