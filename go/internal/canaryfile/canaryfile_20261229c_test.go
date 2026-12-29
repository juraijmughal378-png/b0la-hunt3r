package canaryfile

// Lane BD third pass 2026-12-29: lane Q redacted the
// bare 32-hex marker body in a caller-supplied path,
// but encoded spellings of a hex body — percent-encoded
// per character, fullwidth, base64, \u escapes — echoed
// verbatim into errors/CheckPermissions details.

import (
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

func TestLaneBD20261229cEncodedHexBodyInPathRedacted(t *testing.T) {
	marker := canary.MarkerPrefix + "9f2c41aa07b34d5e8c1f6a2b3d4e5f60"
	body := strings.TrimPrefix(marker, canary.MarkerPrefix)
	var pct, uni strings.Builder
	for i := 0; i < len(body); i++ {
		fmt.Fprintf(&pct, "%%%02x", body[i])
		fmt.Fprintf(&uni, `\u%04x`, body[i])
	}
	fullwidth := strings.Map(func(r rune) rune {
		if '0' <= r && r <= '9' {
			return '０' + r - '0'
		}
		return 'ａ' + r - 'a'
	}, body)
	dir := t.TempDir()

	variants := map[string]string{
		"percent":     pct.String(),
		"unicode esc": uni.String(),
		"fullwidth":   fullwidth,
		"base64":      base64.StdEncoding.EncodeToString([]byte(body)),
		"base64 raw":  base64.RawURLEncoding.EncodeToString([]byte(body)),
	}
	for name, v := range variants {
		if ok, detail := CheckPermissions(filepath.Join(dir, v, "missing.txt")); ok ||
			strings.Contains(detail, v) {
			t.Errorf("%s: CheckPermissions = %v %q, want redacted refusal", name, ok, detail)
		}
		if _, err := Read(filepath.Join(dir, v, "missing.txt")); err == nil ||
			strings.Contains(err.Error(), v) {
			t.Errorf("%s: Read error leaks encoded body: %v", name, err)
		}
	}

	// Positive controls: an ordinary missing path is still
	// named, and a short percent sequence is untouched.
	if ok, detail := CheckPermissions(filepath.Join(dir, "nope.txt")); ok ||
		!strings.Contains(detail, "nope.txt") {
		t.Errorf("ordinary detail mangled: %v %q", ok, detail)
	}
	if ok, detail := CheckPermissions(filepath.Join(dir, "%61%62", "missing.txt")); ok ||
		!strings.Contains(detail, "%61%62") {
		t.Errorf("short percent detail mangled: %v %q", ok, detail)
	}
	good := filepath.Join(dir, "marker.txt")
	if err := Write(good, marker, false); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(good); err != nil || got != marker {
		t.Errorf("round-trip = %q, %v", got, err)
	}
}
