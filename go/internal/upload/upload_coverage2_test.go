package upload

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were extensionOf's query/fragment
// strip, over-long, digit, non-alphanumeric and
// no-letter cases, jsonFilenames' malformed JSON,
// onlyRefused's empty list, lastSegment's empty path,
// and the sort's extension tiebreak.
func TestExtensionOfEdges(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		{"file.php?x=1", "php"},
		{"file.php#frag", "php"},
		{"file.PHP", "php"},
		{"shell.php.", "php"},
		{"file.p7", "p7"},
		{"file.abcdefghijk", ""},
		{"file.p-p", ""},
		{"file.123", ""},
		{"file", ""},
		{"file.", ""},
		{"/path/to/avatar.png", "png"},
		{`C:\uploads\evil.exe`, "exe"},
	}
	for _, tc := range cases {
		if got := extensionOf(tc.name); got != tc.want {
			t.Errorf("extensionOf(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestJSONFilenamesMalformed(t *testing.T) {
	if got := jsonFilenames("{bad json"); got != nil {
		t.Fatalf("malformed = %v", got)
	}
	if got := jsonFilenames("not json"); got != nil {
		t.Fatalf("plain text = %v", got)
	}
}

func TestOnlyRefusedEdges(t *testing.T) {
	if onlyRefused(nil) {
		t.Fatalf("empty statuses must not be refused-only")
	}
	if !onlyRefused([]int{403, 404}) {
		t.Fatalf("all-4xx must be refused-only")
	}
	if onlyRefused([]int{403, 500}) {
		t.Fatalf("4xx mixed with 5xx must not be refused-only")
	}
}

func TestLastSegmentEdges(t *testing.T) {
	if got := lastSegment("/"); got != "" {
		t.Fatalf("root = %q", got)
	}
	if got := lastSegment("/a/b/"); got != "b" {
		t.Fatalf("trailing slash = %q", got)
	}
	if got := lastSegment("file.php"); got != "file.php" {
		t.Fatalf("bare = %q", got)
	}
}

func TestSortExtensionTiebreak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/upload", 200, multipart("evil.php")),
		ex("alice", "POST", "https://api.example.test/v1/upload", 200, multipart("evil.jsp")),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2: %+v", len(entries), entries)
	}
	// Same verdict, endpoint and method: extension
	// order decides — jsp before php.
	if entries[0].Extension != "jsp" || entries[1].Extension != "php" {
		t.Fatalf("order = %s, %s", entries[0].Extension, entries[1].Extension)
	}
}
