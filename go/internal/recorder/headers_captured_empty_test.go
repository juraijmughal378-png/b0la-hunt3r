package recorder

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Captured-but-empty headers must survive sanitisation and
// export loading as a non-nil empty slice: nil means "not
// captured" (unjudgeable) to every header inventory, and
// collapsing the two silently downgrades judgeable
// recordings (found 2026-12-12 via raceguard).
func TestCapturedEmptyHeadersPreserved(t *testing.T) {
	if got := SanitizeHeaders(nil); got != nil {
		t.Fatalf("nil (not captured) must stay nil: %v", got)
	}
	got := SanitizeHeaders([]models.HeaderRecord{})
	if got == nil || len(got) != 0 {
		t.Fatalf("captured-empty must stay non-nil empty: %#v", got)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "export.json")
	raw := `[{"identity_label":"alice","method":"POST",` +
		`"url":"http://127.0.0.1:4000/api/v1/coupons/redeem",` +
		`"status":200,"request_body":"{}","response_body":"{}",` +
		`"request_headers":[]}]`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	exchanges, err := LoadExchanges(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(exchanges) != 1 || exchanges[0].RequestHeaders == nil {
		t.Fatalf("loaded captured-empty headers became nil: %+v", exchanges)
	}
	if exchanges[0].ResponseHeaders != nil {
		t.Fatalf("absent response headers must stay nil: %+v", exchanges[0])
	}
}
