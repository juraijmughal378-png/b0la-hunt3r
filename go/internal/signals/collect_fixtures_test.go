package signals

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
)

// TestCollectOverSampleFixtures exercises the roll-up
// branches against every shipped sample export: the
// fixtures were built to trigger their module, so the
// union must surface a broad module set, loud first,
// with remediation text for every signal.
func TestCollectOverSampleFixtures(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "examples")
	exports, err := filepath.Glob(filepath.Join(dir, "*-sample-export.json"))
	if err != nil || len(exports) == 0 {
		t.Fatalf("sample exports: %v (%d)", err, len(exports))
	}
	var exchanges []models.Exchange
	for _, path := range exports {
		loaded, err := recorder.LoadExchanges(path)
		if err != nil {
			t.Fatalf("load %s: %v", path, err)
		}
		exchanges = append(exchanges, loaded...)
	}
	var spec map[string]any
	raw, err := os.ReadFile(filepath.Join(dir, "shadow-sample-spec.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}

	found := Collect(exchanges, spec)
	if len(found) == 0 {
		t.Fatal("no signals from sample fixtures")
	}
	modules := map[string]bool{}
	seenQuiet := false
	for _, s := range found {
		modules[s.Module] = true
		if !s.Loud {
			seenQuiet = true
		}
		if seenQuiet && s.Loud {
			t.Fatalf("loud signal after quiet: %+v", found)
		}
		if Remediation(s.Module, s.Verdict) == "" {
			t.Fatalf("empty remediation for %s/%s", s.Module, s.Verdict)
		}
		if s.Subject == "" || s.Detail == "" || s.Verdict == "" {
			t.Fatalf("incomplete signal: %+v", s)
		}
	}
	// Fixtures exist for these modules; each must surface.
	for _, want := range []string{
		"actionlevel", "adminpath", "chainleak", "enumeration",
		"fieldvis", "graphql", "methodmix", "rebind", "redirect",
		"safetypolicy", "tenantid", "versiondrift", "workflow",
	} {
		if !modules[want] {
			t.Errorf("module %s missing from roll-up; got %v", want, modules)
		}
	}
	t.Logf("fixtures: %d exchanges, %s, modules=%d", len(exchanges), Summary(found), len(modules))
}
