package identities

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadIdentitiesFileErrors(t *testing.T) {
	if _, err := LoadIdentities(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("missing file must error")
	} else {
		var cfgErr *IdentityConfigError
		if !errors.As(err, &cfgErr) || !strings.Contains(cfgErr.Error(), "Cannot read") {
			t.Fatalf("err = %v", err)
		}
	}
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("identities: [unclosed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentities(bad); err == nil || !strings.Contains(err.Error(), "not valid YAML") {
		t.Fatalf("bad yaml err = %v", err)
	}
	good := filepath.Join(t.TempDir(), "good.yaml")
	if err := os.WriteFile(good, []byte(validConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	ids, err := LoadIdentities(good)
	if err != nil || len(ids) != 2 || ids[0].Label != "alice" {
		t.Fatalf("ids=%+v err=%v", ids, err)
	}
}
