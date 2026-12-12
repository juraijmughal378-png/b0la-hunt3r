package signals

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
)

// Roll-up invariants over every bundled sample export
// (2026-12-12 extra): Collect is deterministic, loud
// signals sort before quiet ones, and every signal
// carries a distinct remediation.
func TestCollectInvariantsOverSamples(t *testing.T) {
	dir := "../../../examples"
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	generic := Remediation("no-such-module", "")
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, "-sample-export.json") {
			continue
		}
		exchanges, err := recorder.LoadExchanges(filepath.Join(dir, name))
		if err != nil {
			continue // spec/contract fixtures are not exports
		}
		first := Collect(exchanges, nil)
		second := Collect(exchanges, nil)
		if !reflect.DeepEqual(first, second) {
			t.Fatalf("%s: Collect not deterministic", name)
		}
		seenQuiet := false
		for _, s := range first {
			if !s.Loud {
				seenQuiet = true
			}
			if s.Loud && seenQuiet {
				t.Fatalf("%s: loud signal after quiet: %+v", name, first)
			}
			if Remediation(s.Module, s.Verdict) == generic {
				t.Fatalf("%s: module %s has no distinct remediation", name, s.Module)
			}
		}
		checked++
	}
	if checked < 17 {
		t.Fatalf("only %d sample exports checked", checked)
	}
}
