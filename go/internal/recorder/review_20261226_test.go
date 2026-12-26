package recorder

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Wave-7 review 2026-12-26: credential keys in disguised
// or compound spellings, and XML/multipart bodies, must
// not export their values.
func TestReviewCredentialKeySpellings(t *testing.T) {
	bodies := []string{
		`{"signing_key":"s3cr3tvalue"}`,
		`{"authcode":"s3cr3tvalue"}`,
		`{"backup_code":"s3cr3tvalue"}`,
		`{"ｐassword":"s3cr3tvalue"}`, // fullwidth p
		`{"passwоrd":"s3cr3tvalue"}`, // Cyrillic o
		`{"𝐩𝐚𝐬𝐬𝐰𝐨𝐫𝐝":"s3cr3tvalue"}`, // math-bold
		"<login><password>s3cr3tvalue</password></login>",
		"--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\ns3cr3tvalue\r\n--b--",
	}
	for _, body := range bodies {
		if out := scrubBodyForExport(body); strings.Contains(out, "s3cr3tvalue") {
			t.Errorf("export body leaks: %s -> %s", body, out)
		}
	}
	// Positive controls: ordinary fields survive.
	for _, body := range []string{
		`{"author":"alice","monkey":"george","keyboard":"qwerty"}`,
		"<note><title>hello</title></note>",
	} {
		if out := scrubBodyForExport(body); out != body {
			t.Errorf("clean body changed: %s -> %s", body, out)
		}
	}
	// Credential-named URL param in fullwidth spelling.
	if out := scrubRecordedURL("https://h.test/x?ｔoken=s3cr3tvalue&ok=1"); strings.Contains(out, "s3cr3tvalue") {
		t.Errorf("recorded URL leaks: %s", out)
	}
}

func TestReviewMethodErrorAndLabel(t *testing.T) {
	r := NewRecorder(models.Identity{Label: "alice"}, scope.DefaultScope())
	_, err := r.Request("whsec_abc123secret", "http://127.0.0.1:1/", nil, "")
	if err == nil || strings.Contains(err.Error(), "whsec_abc123secret") {
		t.Errorf("method error leaks: %v", err)
	}
	// Fullwidth identity twin folds; secret label redacts.
	if got := normalizeLabel("ａlice"); got != "alice" {
		t.Errorf("fullwidth label = %q, want alice", got)
	}
	if got := normalizeLabel("whsec_abc123secret"); strings.Contains(got, "whsec_") {
		t.Errorf("secret label kept: %q", got)
	}
	if got := normalizeLabel("alice,bob"); strings.Contains(got, ",") {
		t.Errorf("comma label kept: %q", got)
	}
}

// A FIFO recording path must error, not block forever.
func TestReviewLoadFifoRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rec.json")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := LoadExchanges(path)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO load succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("FIFO load blocked")
	}
	_ = os.Remove(path)
}
