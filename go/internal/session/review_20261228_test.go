package session

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Review 2026-12-28 (wave F): readConfigFile opened
// the path before stat-ing it, so a FIFO config hung
// the loader forever; identities/canaryfile stat
// first and refuse promptly.
func TestReview20261228LoadRefusesFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "creds.yaml")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := LoadCredentials(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO credentials file loaded without error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("LoadCredentials blocked on FIFO")
	}

	// Positive control: a regular file still loads.
	regular := filepath.Join(t.TempDir(), "creds.yaml")
	if err := os.WriteFile(regular, []byte(
		"credentials:\n  alice:\n    email: alice@example.com\n    password: hunter2xyz\n"),
		0o600); err != nil {
		t.Fatal(err)
	}
	creds, err := LoadCredentials(regular)
	if err != nil || len(creds) != 1 {
		t.Fatalf("regular credentials file failed: %v (%d entries)", err, len(creds))
	}
}
