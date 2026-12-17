package canaryfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

func TestWave54ReadRefusesTooOpen(t *testing.T) {
	dir := t.TempDir()
	marker, _ := canary.Mint()
	p := filepath.Join(dir, "m.txt")
	if err := os.WriteFile(p, []byte(marker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(p); err == nil {
		t.Fatalf("Read(0644) = %q, want refusal", got)
	}
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(p); err == nil {
		t.Fatal("Read(0640) accepted")
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(p); err != nil || got != marker {
		t.Fatalf("Read(0600) = %q, %v", got, err)
	}
}

func TestWave54ReadBOMBothEnds(t *testing.T) {
	dir := t.TempDir()
	marker, _ := canary.Mint()
	p := filepath.Join(dir, "m.txt")
	if err := os.WriteFile(p, []byte("\xef\xbb\xbf"+marker+"\xef\xbb\xbf\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(p); err != nil || got != marker {
		t.Fatalf("Read(BOM both ends) = %q, %v", got, err)
	}
}

func TestWave54WriteRefusesSymlinkedAndExposedParent(t *testing.T) {
	base := t.TempDir()
	marker, _ := canary.Mint()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := Write(filepath.Join(link, "m.txt"), marker, false); err == nil {
		t.Fatal("Write through symlinked parent accepted")
	}
	// A 0700 directory inside an other-writable
	// non-sticky parent can be renamed away and
	// substituted; Write must refuse the chain.
	exposed := filepath.Join(base, "exposed")
	if err := os.Mkdir(exposed, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(exposed, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := Write(filepath.Join(exposed, "sub", "m.txt"), marker, false); err == nil {
		t.Fatal("Write under other-writable ancestor accepted")
	}
	if err := Write(filepath.Join(real, "m.txt"), marker, false); err != nil {
		t.Fatalf("Write into clean dir refused: %v", err)
	}
}

func TestWave54ErrorUnwrapRedactsMarkerPath(t *testing.T) {
	marker, _ := canary.Mint()
	p := filepath.Join(t.TempDir(), marker, "m.txt")
	_, err := Read(p)
	if err == nil {
		t.Fatal("Read(missing) succeeded")
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatalf("error leaks raw marker: %v", err)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ErrNotExist wrapping lost: %v", err)
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && strings.Contains(pathErr.Path, marker) {
		t.Fatalf("unwrapped PathError leaks raw marker: %q", pathErr.Path)
	}
}

func TestWave54ForceSymlinkAndModePins(t *testing.T) {
	dir := t.TempDir()
	marker, _ := canary.Mint()
	target := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(target, []byte("ORIGINAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := Write(link, marker, true); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(target); string(raw) != "ORIGINAL" {
		t.Fatalf("force write followed symlink: target %q", raw)
	}
	if info, _ := os.Lstat(link); info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("force-written path mode %v", info.Mode())
	}
	// Force over a too-open file ends owner-only.
	p := filepath.Join(dir, "open.txt")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Write(p, marker, true); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(p); info.Mode().Perm() != 0o600 {
		t.Fatalf("force overwrite mode %04o", info.Mode().Perm())
	}
}
