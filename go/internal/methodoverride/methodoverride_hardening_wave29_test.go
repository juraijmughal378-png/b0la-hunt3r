package methodoverride

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave29Ex(method, url string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: method, URL: url, Status: status}
}

// Wave 29: identity labels and methods were recorded
// verbatim, so a label carrying a newline injected
// lines into Detail. Both normalise like pushguard.
func TestWave29LabelAndMethodInjectionNormalised(t *testing.T) {
	ex := wave29Ex("get", "https://lab.example/api/notes/42?_method=DELETE", 200)
	ex.IdentityLabel = " alice\nFAKE-LOG-LINE "
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictMutatingTunnel {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "\n") ||
		len(entries[0].Identities) != 1 ||
		strings.Contains(entries[0].Identities[0], "\n") {
		t.Errorf("injection survived: %+v detail %q", entries[0], entries[0].Detail())
	}
}

// A NBSP-padded verb is not a verb any framework
// honours; ASCII padding still counts.
func TestWave29UnicodeSpaceVerbNotInvented(t *testing.T) {
	for _, u := range []string{
		"https://lab.example/api/notes/42?_method=%C2%A0DELETE",
		"https://lab.example/api/notes/42?_method=DELETE%C2%A0",
		"https://lab.example/api/notes/42?_method=%E2%80%83DELETE",
	} {
		if got := Analyze([]models.Exchange{wave29Ex("GET", u, 200)}); len(got) != 0 {
			t.Errorf("Analyze(%q) = %+v, want none", u, got)
		}
	}
	got := Analyze([]models.Exchange{wave29Ex("GET",
		"https://lab.example/api/notes/42?_method=%20delete%09", 200)})
	if len(got) != 1 || got[0].Verdict != VerdictMutatingTunnel {
		t.Errorf("ASCII-padded verb = %+v, want mutating tunnel", got)
	}
}

// A BOM before a JSON body is accepted by several
// stacks; the _method field must not be missed.
func TestWave29BOMJSONBody(t *testing.T) {
	ex := wave29Ex("POST", "https://lab.example/api/notes/42", 200)
	ex.RequestBody = "\ufeff {\"_method\":\"DELETE\"}"
	got := Analyze([]models.Exchange{ex})
	if len(got) != 1 || got[0].Verdict != VerdictMutatingTunnel {
		t.Errorf("BOM JSON = %+v, want mutating tunnel", got)
	}
	// Duplicate keys: every spelling is read.
	ex.RequestBody = `{"_method":"GET","_method":"DELETE"}`
	got = Analyze([]models.Exchange{ex})
	if len(got) != 1 || got[0].Verdict != VerdictMutatingTunnel {
		t.Errorf("duplicate-key JSON = %+v, want mutating tunnel", got)
	}
}

// OPTIONS is a safe verb: a mutating tunnel through it
// rides past the same verb-keyed controls as GET.
func TestWave29OptionsTunnelIsLoud(t *testing.T) {
	for _, u := range []string{
		"https://lab.example/api/notes/42?_method=DELETE",
		"https://lab.example/api/notes/42?_method=POST",
	} {
		got := Analyze([]models.Exchange{wave29Ex("OPTIONS", u, 200)})
		if len(got) != 1 || got[0].Verdict != VerdictMutatingTunnel || !got[0].Loud {
			t.Errorf("OPTIONS %q = %+v, want loud mutating tunnel", u, got)
		}
	}
}

func TestWave29StatusBoundariesDeterminismAndFolding(t *testing.T) {
	u := "https://lab.example/api/notes/42?_method=DELETE"
	for status, want := range map[int]int{
		199: 0, 200: 1, 299: 1, 300: 0, 399: 0,
		400: 1, 499: 1, 500: 0,
	} {
		if got := Analyze([]models.Exchange{wave29Ex("GET", u, status)}); len(got) != want {
			t.Errorf("status %d: %d entries, want %d", status, len(got), want)
		}
	}
	// A token-shaped path segment must not leak into
	// the template; output is deterministic.
	secret := "Ab3dEf6hIj9KlMnOpQrStUvWx"
	ex := wave29Ex("GET", "https://lab.example/api/"+secret+"?_method=DELETE", 200)
	first, second := Analyze([]models.Exchange{ex}), Analyze([]models.Exchange{ex})
	if !reflect.DeepEqual(first, second) {
		t.Fatal("Analyze is not deterministic")
	}
	if len(first) == 1 && strings.Contains(first[0].Template+first[0].Detail(), secret) {
		t.Errorf("template leaks token segment: %+v", first[0])
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil exchanges = %+v", got)
	}
}
