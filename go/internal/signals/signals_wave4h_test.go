package signals

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening extra wave4 H (2026-12-20): total sort order
// (detail tiebreak), remediation coverage over every
// module Collect can emit — parsed from the source so a
// new module without a fix fails here, not in a client
// report — malformed spec/exchange shapes, input-mutation
// and concurrent-Collect safety.

// Two signals can share loud/module/subject/verdict and
// differ only in detail; the roll-up order must still be
// total, so every permutation sorts to the same slice and
// exact duplicates are preserved, not deduplicated.
func TestWave4HSortSignalsTotalOrder(t *testing.T) {
	base := []Signal{
		{Module: "fieldvis", Verdict: "v", Subject: "GET /a", Detail: "field b", Loud: true},
		{Module: "fieldvis", Verdict: "v", Subject: "GET /a", Detail: "field a", Loud: true},
		{Module: "fieldvis", Verdict: "v", Subject: "GET /a", Detail: "field a", Loud: true},
		{Module: "adminpath", Verdict: "v", Subject: "GET /z", Detail: "d", Loud: true},
		{Module: "adminpath", Verdict: "a", Subject: "GET /z", Detail: "d", Loud: true},
		{Module: "adminpath", Verdict: "a", Subject: "GET /a", Detail: "d", Loud: false},
		{Module: "aaa", Verdict: "a", Subject: "GET /a", Detail: "d", Loud: false},
	}
	want := append([]Signal(nil), base...)
	sortSignals(want)
	if len(want) != len(base) {
		t.Fatalf("sort changed length: %d -> %d", len(base), len(want))
	}
	// Loud band first even though quiet modules sort earlier.
	if !want[0].Loud || want[len(want)-1].Loud {
		t.Fatalf("loud band not first: %+v", want)
	}
	// Detail tiebreak: "field a" rows precede "field b".
	var details []string
	for _, s := range want {
		if s.Module == "fieldvis" {
			details = append(details, s.Detail)
		}
	}
	if !reflect.DeepEqual(details, []string{"field a", "field a", "field b"}) {
		t.Fatalf("detail order = %v, want [field a field a field b]", details)
	}
	for rot := 0; rot < len(base); rot++ {
		permuted := append(append([]Signal(nil), base[rot:]...), base[:rot]...)
		sortSignals(permuted)
		if !reflect.DeepEqual(permuted, want) {
			t.Fatalf("rotation %d sorted differently:\n got %+v\nwant %+v", rot, permuted, want)
		}
	}
	reversed := make([]Signal, len(base))
	for i, s := range base {
		reversed[len(base)-1-i] = s
	}
	sortSignals(reversed)
	if !reflect.DeepEqual(reversed, want) {
		t.Fatalf("reversed sorted differently:\n got %+v\nwant %+v", reversed, want)
	}
	sortSignals(nil)
	sortSignals([]Signal{})
	// The live roll-up obeys the same total order.
	found := Collect(hardeningFixture(), nil)
	for i := 1; i < len(found); i++ {
		a, b := found[i-1], found[i]
		less := a.Loud != b.Loud && a.Loud ||
			a.Loud == b.Loud && (a.Module < b.Module ||
				a.Module == b.Module && (a.Subject < b.Subject ||
					a.Subject == b.Subject && (a.Verdict < b.Verdict ||
						a.Verdict == b.Verdict && a.Detail <= b.Detail)))
		if !less {
			t.Fatalf("Collect order violated at %d: %+v before %+v", i, a, b)
		}
	}
}

// Every module name Collect can emit (add("...") in
// signals.go) must have a distinct, module-specific
// remediation, and every remediation case must name a
// module Collect actually emits — no orphan fix text.
// The hand-maintained list in remediation_test.go covers
// only the early modules; this guards the full set.
func TestWave4HRemediationCoversEmittedModules(t *testing.T) {
	src, err := os.ReadFile("signals.go")
	if err != nil {
		t.Fatal(err)
	}
	emitted := map[string]bool{}
	for _, m := range regexp.MustCompile(`add\("([a-z0-9]+)"`).FindAllStringSubmatch(string(src), -1) {
		emitted[m[1]] = true
	}
	if len(emitted) < 100 {
		t.Fatalf("only %d emitted modules parsed; source shape changed?", len(emitted))
	}
	generic := Remediation("no-such-module", "")
	byText := map[string]string{}
	for module := range emitted {
		fix := Remediation(module, "")
		if fix == "" || fix == generic {
			t.Errorf("module %s has no specific remediation", module)
		}
		if fix != strings.TrimSpace(fix) {
			t.Errorf("module %s remediation has surrounding whitespace: %q", module, fix)
		}
		if other, dup := byText[fix]; dup {
			t.Errorf("modules %s and %s share remediation text", other, module)
		}
		byText[fix] = module
	}
	remSrc, err := os.ReadFile("remediation.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`(?m)^\tcase "([a-z0-9]+)":`).FindAllStringSubmatch(string(remSrc), -1) {
		if !emitted[m[1]] {
			t.Errorf("remediation case %q is never emitted by Collect", m[1])
		}
	}
	// Module/verdict matching is exact: case or padding
	// variants fall back, never to a wrong module's fix.
	for _, module := range []string{"", "GraphQL", " graphql", "graphql ", "GRAPHQL"} {
		if got := Remediation(module, ""); got != generic {
			t.Errorf("Remediation(%q) = %q, want generic fallback", module, got)
		}
	}
	if Remediation("graphql", "INTROSPECTION_SERVED") == Remediation("graphql", "introspection_served") {
		t.Error("verdict matching must be case-sensitive")
	}
	// Known module, unknown verdict: module fix, stable.
	if a, b := Remediation("graphql", "no-such-verdict"), Remediation("graphql", ""); a != b || a == generic {
		t.Errorf("unknown verdict remediation = %q, want module default %q", a, b)
	}
}

func TestWave4HSummaryEdges(t *testing.T) {
	for _, tc := range []struct {
		in   []Signal
		want string
	}{
		{nil, "0 signal(s), 0 loud"},
		{[]Signal{}, "0 signal(s), 0 loud"},
		{[]Signal{{Loud: true}}, "1 signal(s), 1 loud"},
		{[]Signal{{}, {}, {Loud: true}}, "3 signal(s), 1 loud"},
	} {
		if got := Summary(tc.in); got != tc.want {
			t.Errorf("Summary(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Malformed specs and exchanges — wrong types at every
// level, invalid URLs, control bytes, invalid UTF-8,
// out-of-range statuses — must roll up deterministically
// without panicking, and anything emitted still carries a
// remediation.
func TestWave4HCollectMalformedShapes(t *testing.T) {
	specs := []map[string]any{
		{"paths": "nope"},
		{"paths": map[string]any{"/x": 42}},
		{"paths": map[string]any{"/x": map[string]any{"get": nil}}},
		{"paths": map[string]any{"/x": map[string]any{"get": "nope", "post": []any{1, nil}}}},
		{"openapi": 123, "paths": map[string]any{"/api/admin": map[string]any{"get": map[string]any{"security": []any{}}}}},
		{"components": []any{"x"}, "paths": map[string]any{}},
		{"paths": map[string]any{"": map[string]any{"": map[string]any{}}}},
	}
	exchanges := []models.Exchange{
		{},
		{IdentityLabel: "\xff\xfe", Method: "", URL: "://bad url\x00", Status: -1, ResponseBody: "\xff\xfe"},
		{IdentityLabel: "alice", Method: "get\n", URL: "http://lab/api/admin/users", Status: 99999, ResponseBody: strings.Repeat("x", 100000)},
		{IdentityLabel: "bob", Method: "GET", URL: "http://lab/%zz", Status: 200, ResponseBody: `{"id":`},
		ex("alice", "GET", "http://lab/api/admin/users", 200, `[]`),
	}
	for i, spec := range specs {
		first := Collect(exchanges, spec)
		second := Collect(exchanges, spec)
		if !reflect.DeepEqual(first, second) {
			t.Fatalf("spec %d: Collect not deterministic", i)
		}
		for _, s := range first {
			if Remediation(s.Module, s.Verdict) == "" {
				t.Fatalf("spec %d: signal without remediation: %+v", i, s)
			}
		}
	}
	// Spec-only (no exchanges) with declared operations.
	spec := map[string]any{"paths": map[string]any{
		"/api/admin": map[string]any{"get": map[string]any{"responses": map[string]any{"200": map[string]any{}}}},
	}}
	if a, b := Collect(nil, spec), Collect(nil, spec); !reflect.DeepEqual(a, b) {
		t.Fatalf("spec-only Collect not deterministic: %+v vs %+v", a, b)
	}
}

// Collect documents inputs-never-mutated: exchanges
// (headers included) and the spec must be byte-identical
// after the roll-up, the returned slice is the caller's
// own, and concurrent Collect over one recording agrees
// with the single-threaded answer (race detector bait).
func TestWave4HCollectNoMutationAndConcurrent(t *testing.T) {
	exchanges := hardeningFixture()
	exchanges[0].RequestHeaders = []models.HeaderRecord{
		{Name: "Accept", Present: true, Value: "application/json"},
	}
	exchanges[0].ResponseHeaders = []models.HeaderRecord{
		{Name: "Content-Type", Present: true, Value: "application/json"},
		{Name: "Set-Cookie", Present: true},
	}
	spec := map[string]any{"paths": map[string]any{
		"/api/profile": map[string]any{"get": map[string]any{"responses": map[string]any{"200": map[string]any{}}}},
	}}
	beforeEx, err := json.Marshal(exchanges)
	if err != nil {
		t.Fatal(err)
	}
	beforeSpec, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	want := Collect(exchanges, spec)
	if len(want) == 0 {
		t.Fatal("fixture produced no signals; checks would be vacuous")
	}
	afterEx, _ := json.Marshal(exchanges)
	afterSpec, _ := json.Marshal(spec)
	if string(beforeEx) != string(afterEx) {
		t.Fatal("Collect mutated the exchanges")
	}
	if string(beforeSpec) != string(afterSpec) {
		t.Fatal("Collect mutated the spec")
	}
	// Mutating the returned slice must not poison the next run.
	want[0].Module = "mutated"
	fresh := Collect(exchanges, spec)
	if fresh[0].Module == "mutated" {
		t.Fatal("Collect returns shared state across calls")
	}
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if got := Collect(exchanges, spec); !reflect.DeepEqual(got, fresh) {
					errs <- "concurrent Collect differs"
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
}
