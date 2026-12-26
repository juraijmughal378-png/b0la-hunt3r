package canaryfile

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// Marker spellings other than the exact canonical form in a
// path (upper-case, percent-encoded, base64) must not echo
// into errors or CheckPermissions details.
func TestReview20261226EncodedMarkerInPathRedacted(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	hexBody := strings.TrimPrefix(marker, canary.MarkerPrefix)
	spellings := map[string]string{
		"upper":   strings.ToUpper(marker),
		"percent": "b0la%2dcanary%2d" + hexBody,
		"base64":  base64.StdEncoding.EncodeToString([]byte(marker)),
		"rot13":   "o0yn-pnanel-" + hexBody,
	}
	dir := t.TempDir()
	for name, spelling := range spellings {
		p := filepath.Join(dir, spelling, "m.txt")
		// Parent component is not a directory: Write must
		// refuse without echoing the spelling. Create the
		// blocker file first where the name is a valid
		// single component.
		blocker := filepath.Join(dir, spelling)
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := Write(p, marker, false)
		if err == nil {
			t.Fatalf("%s: Write under a file succeeded", name)
		}
		if strings.Contains(err.Error(), spelling) || strings.Contains(err.Error(), marker) {
			t.Fatalf("%s: Write error leaks marker spelling: %v", name, err)
		}
		if ok, detail := CheckPermissions(blocker + "-missing"); ok ||
			strings.Contains(detail, spelling) {
			t.Fatalf("%s: CheckPermissions = %v %q, want redacted refusal", name, ok, detail)
		}
	}
}

// Write must not create directories through a symlinked
// ancestor: the direct-parent symlink refusal was bypassed
// by asking for a new subdirectory under the link, which
// also created directories in the link target.
func TestReview20261226WriteDoesNotCreateThroughSymlink(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	err = Write(filepath.Join(link, "newsub", "m.txt"), marker, false)
	if err == nil {
		t.Fatal("Write created a marker through a symlinked ancestor")
	}
	if _, statErr := os.Lstat(filepath.Join(real, "newsub")); !os.IsNotExist(statErr) {
		t.Fatal("refused Write still created directories in the symlink target")
	}
}

// CheckPermissions must not call a marker locked down when
// its directory lets anyone replace it (other-writable
// ancestor or symlinked parent) — Read refuses those, and
// the two must agree.
func TestReview20261226CheckPermissionsAgreesWithRead(t *testing.T) {
	base := t.TempDir()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	exposed := filepath.Join(base, "exposed")
	if err := os.Mkdir(exposed, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(exposed, 0o777); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(exposed, "m.txt")
	if err := os.WriteFile(p, []byte(marker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, detail := CheckPermissions(p); ok {
		t.Fatalf("CheckPermissions under other-writable dir = true (%s), Read refuses it", detail)
	}
	if _, err := Read(p); err == nil {
		t.Fatal("Read under other-writable dir succeeded")
	}

	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(real, "m.txt")
	if err := Write(good, marker, false); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if ok, detail := CheckPermissions(filepath.Join(link, "m.txt")); ok {
		t.Fatalf("CheckPermissions through symlinked parent = true (%s), Read refuses it", detail)
	}
}

// Positive control: plant/read round-trip and permissions.
func TestReview20261226NormalPlantReadStillWorks(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "sub", "m.txt")
	if err := Write(p, marker, false); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(p); err != nil || got != marker {
		t.Fatalf("Read = %q, %v", got, err)
	}
	if ok, detail := CheckPermissions(p); !ok {
		t.Fatalf("CheckPermissions = false (%s)", detail)
	}
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
	if err := Write(p, marker, false); err == nil {
		t.Fatal("second Write without force succeeded")
	}
}
