package recorder

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 20B hardening (2026-12-22): DumpExchanges wrote via
// os.OpenFile(O_CREATE|O_TRUNC) on the destination itself.
// A symlink planted at the export path was followed, so a
// recording (private response bodies, canary markers) was
// written — and the target chmodded 0600 — wherever the
// link pointed, outside the directory the operator chose;
// the CLI's refuseSymlinkTarget pre-check was the only
// guard, and it is check-then-open (TOCTOU) and absent for
// library callers. Truncation in place also tore the
// previous recording on a crash/write error, truncated
// every hard link to the destination, and blocked forever
// opening a FIFO. The dump must now refuse a final
// component that exists as anything but a regular file
// and replace a regular file atomically (same-directory
// temp + fsync + rename), so even a swap raced in after
// the check is replaced, never followed.

func wave20BExchange(body string) []models.Exchange {
	return []models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "http://127.0.0.1/x", Status: 200,
		ResponseBody: body,
	}}
}

func wave20BDirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func wave20BAssertNoTempLitter(t *testing.T, dir string, want []string) {
	t.Helper()
	got := wave20BDirNames(t, dir)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("dir entries %v, want %v (temp litter or missing file)", got, want)
	}
}

func TestWave20BDumpRefusesSymlinkTargetUntouched(t *testing.T) {
	outside := t.TempDir()
	target := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(target, []byte("sentinel"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o644); err != nil { // umask-proof
		t.Fatal(err)
	}
	dir := t.TempDir()
	// A secret-shaped link name must not echo into the error.
	link := filepath.Join(dir, "token-SECRETVALUE123.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	err := DumpExchanges(wave20BExchange("private-body"), link)
	if err == nil {
		t.Fatal("DumpExchanges followed a planted symlink")
	}
	if strings.Contains(err.Error(), "SECRETVALUE123") {
		t.Fatalf("error echoes the output path: %v", err)
	}
	raw, rerr := os.ReadFile(target)
	if rerr != nil || string(raw) != "sentinel" {
		t.Fatalf("symlink target modified: %q err=%v", raw, rerr)
	}
	if info, _ := os.Stat(target); info.Mode().Perm() != 0o644 {
		t.Fatalf("symlink target chmodded to %04o", info.Mode().Perm())
	}
	if info, lerr := os.Lstat(link); lerr != nil ||
		info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("link itself replaced: mode=%v err=%v", info.Mode(), lerr)
	}
	wave20BAssertNoTempLitter(t, dir, []string{"token-SECRETVALUE123.json"})
}

func TestWave20BDumpRefusesDanglingSymlink(t *testing.T) {
	outside := t.TempDir()
	target := filepath.Join(outside, "created-by-dump.json")
	dir := t.TempDir()
	link := filepath.Join(dir, "exp.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := DumpExchanges(wave20BExchange("private-body"), link); err == nil {
		t.Fatal("DumpExchanges followed a dangling symlink")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("dangling target was created (lstat err=%v)", err)
	}
	wave20BAssertNoTempLitter(t, dir, []string{"exp.json"})
}

func TestWave20BDumpHardLinkSiblingUntouched(t *testing.T) {
	dir := t.TempDir()
	orig := filepath.Join(dir, "orig.txt")
	if err := os.WriteFile(orig, []byte("sentinel"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "exp.json")
	if err := os.Link(orig, path); err != nil {
		t.Skipf("hard link unavailable: %v", err)
	}
	if err := DumpExchanges(wave20BExchange("private-body"), path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(orig)
	if err != nil || string(raw) != "sentinel" {
		t.Fatalf("hard-link sibling truncated: %q err=%v", raw, err)
	}
	origInfo, _ := os.Stat(orig)
	pathInfo, _ := os.Stat(path)
	if os.SameFile(origInfo, pathInfo) {
		t.Fatal("dump truncated in place instead of replacing the entry")
	}
	if pathInfo.Mode().Perm() != 0o600 {
		t.Fatalf("dump mode %04o, want 0600", pathInfo.Mode().Perm())
	}
	loaded, err := LoadExchanges(path)
	if err != nil || len(loaded) != 1 || loaded[0].ResponseBody != "private-body" {
		t.Fatalf("dump did not round-trip: %+v err=%v", loaded, err)
	}
	wave20BAssertNoTempLitter(t, dir, []string{"exp.json", "orig.txt"})
}

func TestWave20BDumpDirectoryRefusedNoLitter(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "exp.json")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := DumpExchanges(wave20BExchange("x"), sub); err == nil {
		t.Fatal("DumpExchanges onto a directory succeeded")
	}
	wave20BAssertNoTempLitter(t, dir, []string{"exp.json"})
	wave20BAssertNoTempLitter(t, sub, nil)
}

func TestWave20BDumpEmptyAndMissingDirRefused(t *testing.T) {
	if err := DumpExchanges(wave20BExchange("x"), ""); err == nil {
		t.Fatal("DumpExchanges with empty path succeeded")
	}
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope", "exp.json")
	if err := DumpExchanges(wave20BExchange("x"), missing); err == nil {
		t.Fatal("DumpExchanges into a missing directory succeeded")
	}
	// The parent must not be silently created: the operator
	// named the directory, a typo must fail, not relocate
	// a private recording.
	wave20BAssertNoTempLitter(t, dir, nil)
}

func TestWave20BDumpConcurrentWritersWholeFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exp.json")
	bodies := []string{
		strings.Repeat("a", 64<<10),
		strings.Repeat("b", 64<<10),
		strings.Repeat("c", 64<<10),
		strings.Repeat("d", 64<<10),
	}
	var wg sync.WaitGroup
	errs := make([]error, len(bodies))
	for i, body := range bodies {
		wg.Add(1)
		go func(i int, body string) {
			defer wg.Done()
			errs[i] = DumpExchanges(wave20BExchange(body), path)
		}(i, body)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent dump %d: %v", i, err)
		}
	}
	loaded, err := LoadExchanges(path)
	if err != nil || len(loaded) != 1 {
		t.Fatalf("concurrent dumps tore the file: %+v err=%v", loaded, err)
	}
	whole := false
	for _, body := range bodies {
		if loaded[0].ResponseBody == body {
			whole = true
		}
	}
	if !whole {
		t.Fatal("final recording is an interleave of concurrent dumps")
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("dump mode %04o, want 0600", info.Mode().Perm())
	}
	wave20BAssertNoTempLitter(t, dir, []string{"exp.json"})
}
