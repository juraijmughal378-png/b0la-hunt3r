//go:build unix

package recorder

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Wave 20B (unix): a FIFO at the export path must be
// refused, never opened — O_WRONLY on a FIFO with no
// reader blocks forever, hanging the recording export.
func TestWave20BDumpRefusesFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "exp.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- DumpExchanges(wave20BExchange("x"), fifo) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("DumpExchanges wrote to a FIFO")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("DumpExchanges blocked opening a FIFO")
	}
	if info, err := os.Lstat(fifo); err != nil ||
		info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("FIFO replaced: mode=%v err=%v", info.Mode(), err)
	}
	wave20BAssertNoTempLitter(t, dir, []string{"exp.json"})
}

// Wave 20B (unix): when the replacement cannot be staged
// (read-only directory), the previous recording must stay
// whole — truncation in place destroyed it before the
// failure was known. Root bypasses directory modes, so
// this only runs unprivileged.
func TestWave20BDumpFailureKeepsPreviousRecording(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permission")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "exp.json")
	if err := DumpExchanges(wave20BExchange("previous"), path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := DumpExchanges(wave20BExchange("replacement"), path); err == nil {
		t.Fatal("dump into a read-only directory succeeded")
	}
	loaded, err := LoadExchanges(path)
	if err != nil || len(loaded) != 1 || loaded[0].ResponseBody != "previous" {
		t.Fatalf("previous recording torn by failed dump: %+v err=%v", loaded, err)
	}
}
