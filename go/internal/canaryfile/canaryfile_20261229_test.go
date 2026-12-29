package canaryfile

// Lane Q 2026-12-29: errors redact marker spellings in a
// caller-supplied path, but the marker's bare 32-hex body
// (the whole secret; the prefix is public) in a path
// component echoed verbatim into Write/Read errors and
// CheckPermissions details.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

func TestLaneQ20261229HexBodyInPathRedacted(t *testing.T) {
	marker := canary.MarkerPrefix + "9f2c41aa07b34d5e8c1f6a2b3d4e5f60"
	body := strings.TrimPrefix(marker, canary.MarkerPrefix)
	dir := t.TempDir()

	// Write under a blocker file named by the hex body.
	blocker := filepath.Join(dir, body)
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Write(filepath.Join(blocker, "m.txt"), marker, false)
	if err == nil {
		t.Fatal("Write under a file succeeded")
	}
	if strings.Contains(strings.ToLower(err.Error()), body) {
		t.Errorf("Write error leaks hex body: %v", err)
	}

	// CheckPermissions on a missing file under the body.
	if ok, detail := CheckPermissions(filepath.Join(dir, body, "missing.txt")); ok ||
		strings.Contains(strings.ToLower(detail), body) {
		t.Errorf("CheckPermissions = %v %q, want redacted refusal", ok, detail)
	}

	// Read of a too-open marker file named by the body.
	open := filepath.Join(dir, "open-"+strings.ToUpper(body)+".txt")
	if err := os.WriteFile(open, []byte(marker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(open); err == nil ||
		strings.Contains(strings.ToLower(err.Error()), body) {
		t.Errorf("Read error leaks hex body: %v", err)
	}

	// Positive controls: ordinary round-trip still works
	// and an ordinary missing path is still named.
	good := filepath.Join(dir, "marker.txt")
	if err := Write(good, marker, false); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(good); err != nil || got != marker {
		t.Errorf("round-trip = %q, %v", got, err)
	}
	if ok, detail := CheckPermissions(filepath.Join(dir, "nope.txt")); ok ||
		!strings.Contains(detail, "nope.txt") {
		t.Errorf("ordinary CheckPermissions detail mangled: %v %q", ok, detail)
	}
}
