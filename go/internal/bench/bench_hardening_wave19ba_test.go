package bench

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 19 BA (2026-12-20).

// The same export listed twice would be loaded twice by the
// caller, doubling exchanges and signals per iteration while
// looking like a wider recording set. Exact duplicates are a
// usage error; case variants stay distinct (filesystem
// semantics are the caller's, not the parser's).
func TestWave19BAParseArgsDuplicateExportsRejected(t *testing.T) {
	for _, argv := range [][]string{
		{"a.json", "a.json"},
		{"a.json", "b.json", "a.json"},
		{"--iterations=2", "a.json", "--spec", "s.json", "a.json"},
	} {
		if args, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%q) = %+v, want duplicate-export error", argv, args)
		}
	}
	args, err := ParseArgs([]string{"a.json", "A.json", "a.json.bak"})
	if err != nil || len(args.Exports) != 3 {
		t.Fatalf("distinct exports rejected: %+v, %v", args, err)
	}
}

// Control and bidi/zero-width format characters in an export
// or spec name can forge lines when the caller echoes the
// path in a read error. Reject them in both flag forms and
// never echo the name in the parse error.
func TestWave19BAParseArgsControlNamesRejected(t *testing.T) {
	for _, argv := range [][]string{
		{"evil\nERROR: forged.json"},
		{"evil\x1b[31m.json"},
		{"case\u202eevil.json"},
		{"zero\u200bwidth.json"},
		{"tab\tname.json"},
		{"--spec", "evil\nspec.json", "a.json"},
		{"--spec=evil\u2066spec.json", "a.json"},
	} {
		_, err := ParseArgs(argv)
		if err == nil {
			t.Errorf("ParseArgs(%q) accepted control/format name", argv)
		} else if strings.ContainsAny(err.Error(), "\n\x1b\u202e\u200b\u2066") {
			t.Errorf("error echoes hostile name: %q", err.Error())
		}
	}
	// Ordinary unicode names and the flag-like --spec= form
	// still parse.
	args, err := ParseArgs([]string{"--spec=-spéc.json", "éxport-ü.json"})
	if err != nil || args.SpecPath != "-spéc.json" || len(args.Exports) != 1 {
		t.Fatalf("unicode/flag-like names rejected: %+v, %v", args, err)
	}
}

// A hand-built Result above the iteration cap renders and
// divides by the clamped count Run could have produced,
// not by an impossible one.
func TestWave19BAResultIterationsClampedToCap(t *testing.T) {
	r := Result{Iterations: MaxIterations + 5000, Exchanges: 1,
		Signals: 1, Total: time.Duration(MaxIterations) * time.Millisecond}
	if r.PerIterationMs() != 1 || r.PerExchangeMs() != 1 {
		t.Fatalf("per-iteration/exchange = %v/%v, want 1/1",
			r.PerIterationMs(), r.PerExchangeMs())
	}
	text := r.Text()
	if !strings.Contains(text, "iterations: 10000\n") ||
		strings.Contains(text, "15000") {
		t.Fatalf("Text renders uncapped iterations:\n%s", text)
	}
}

// Run must not mutate the spec map or exchange headers it
// only reads: the caller reuses both after the timing loop.
func TestWave19BARunDoesNotMutateSpecOrHeaders(t *testing.T) {
	exchanges := []models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:             "http://127.0.0.1:3000/api/admin/users",
		ResponseBody:    `[{"id":1}]`,
		ResponseHeaders: []models.HeaderRecord{{Name: "X-Test", Value: "1", Present: true}},
	}}
	spec := map[string]any{
		"paths": map[string]any{"/api/admin/users": map[string]any{"get": map[string]any{}}},
		"tags":  []any{"admin"},
	}
	wantExchanges := []models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:             "http://127.0.0.1:3000/api/admin/users",
		ResponseBody:    `[{"id":1}]`,
		ResponseHeaders: []models.HeaderRecord{{Name: "X-Test", Value: "1", Present: true}},
	}}
	wantSpec := map[string]any{
		"paths": map[string]any{"/api/admin/users": map[string]any{"get": map[string]any{}}},
		"tags":  []any{"admin"},
	}
	if _, err := Run(exchanges, spec, 3, nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(exchanges, wantExchanges) {
		t.Fatalf("Run mutated exchanges: %+v", exchanges)
	}
	if !reflect.DeepEqual(spec, wantSpec) {
		t.Fatalf("Run mutated spec: %+v", spec)
	}
}
