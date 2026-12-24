package main

// Lane X review 2026-12-24: REST bound second run.
// ConfirmTwiceBound bound the object URL + proof hash
// only — method and request body were not bound, so a
// POST read (GraphQL/QUERY/search) confirming on body
// object 1 and again on body object 2, or GET vs POST
// on one URL, reproduced as one finding. The write
// paths (verify-write, authz-matrix write checks) used
// plain ConfirmTwice with no binding at all. These tests
// pin the caller-level bar: confirmTwiceBound now takes
// both runs' actual exchanges and binds method + URL +
// body hash; write pairs go through the same helper.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func restBoundExchange(method, url, body string) models.Exchange {
	return models.Exchange{Method: method, URL: url, RequestBody: body}
}

func TestRestBoundReviewSwappedSecondRunDowngrades(t *testing.T) {
	d := boundDecision() // private-value read, alice/bob
	base := restBoundExchange("POST",
		"https://api.example.test/graphql",
		`{"query":"{ document(id: 1) { title } }"}`)
	cases := []struct {
		name       string
		second     models.Exchange
		reportable bool
		rule       string
	}{
		{"identical POST body reproduces", base, true, ""},
		{"swapped body object downgrades",
			restBoundExchange("POST", base.URL,
				`{"query":"{ document(id: 2) { title } }"}`),
			false, oracle.RuleRequestBindingMismatch},
		{"swapped method downgrades",
			restBoundExchange("GET", base.URL, base.RequestBody),
			false, oracle.RuleRequestBindingMismatch},
		{"method case folds",
			restBoundExchange("post", base.URL, base.RequestBody),
			true, ""},
		{"swapped query object downgrades",
			restBoundExchange("GET",
				"https://api.example.test/items?id=2", ""),
			false, oracle.RuleObjectBindingMismatch},
		{"swapped path object downgrades",
			restBoundExchange("GET",
				"https://api.example.test/items/43", ""),
			false, oracle.RuleObjectBindingMismatch},
	}
	// Query/path cases pair against their own first run.
	firsts := map[string]models.Exchange{
		"swapped query object downgrades": restBoundExchange(
			"GET", "https://api.example.test/items?id=1", ""),
		"swapped path object downgrades": restBoundExchange(
			"GET", "https://api.example.test/items/42", ""),
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first := base
			if f, ok := firsts[tc.name]; ok {
				first = f
			}
			got := confirmTwiceBound(d, d, first, tc.second)
			if got.Reportable != tc.reportable {
				t.Fatalf("reportable=%v want %v: %+v",
					got.Reportable, tc.reportable, got)
			}
			if tc.rule != "" && got.Rule != tc.rule {
				t.Fatalf("rule=%q want %q: %+v", got.Rule, tc.rule, got)
			}
			if tc.reportable &&
				!strings.Contains(got.Reason, "request binding matched") {
				t.Fatalf("reason must attest request binding: %q", got.Reason)
			}
			if strings.Contains(got.Reason, "document(id:") {
				t.Fatalf("reason leaks request body: %q", got.Reason)
			}
		})
	}
}

func TestRestBoundReviewCacheBusterAndMarker(t *testing.T) {
	d := boundDecision()
	// A b0la_cache_buster already recorded on both runs is
	// operator data: identical values bind, differing
	// values mismatch. REST bound runs are the two
	// non-fresh legs; the fresh leg is ClassifyCache's,
	// never bound here, so no buster is stripped.
	same := restBoundExchange("GET",
		"https://api.example.test/items/42?b0la_cache_buster=111-1", "")
	if got := confirmTwiceBound(d, d, same, same); !got.Reportable {
		t.Fatalf("identical recorded buster must reproduce: %+v", got)
	}
	fresh := restBoundExchange("GET",
		"https://api.example.test/items/42?b0la_cache_buster=222-2", "")
	if got := confirmTwiceBound(d, d, same, fresh); got.Reportable ||
		got.Rule != oracle.RuleObjectBindingMismatch {
		t.Fatalf("differing recorded buster must downgrade: %+v", got)
	}
	// Templated marker in the URL binds literally on both
	// runs; a raw marker in the URL never enters the reason.
	tmpl := restBoundExchange("GET",
		"https://api.example.test/search?q={{marker}}", "")
	if got := confirmTwiceBound(d, d, tmpl, tmpl); !got.Reportable {
		t.Fatalf("templated marker URL must reproduce: %+v", got)
	}
	raw := restBoundExchange("GET",
		"https://api.example.test/search?q=b0la-canary-secretvalue", "")
	got := confirmTwiceBound(d, d, raw, raw)
	if !got.Reportable {
		t.Fatalf("raw marker URL must reproduce: %+v", got)
	}
	if strings.Contains(got.Reason, "b0la-canary-secretvalue") {
		t.Fatalf("reason leaks raw marker: %q", got.Reason)
	}
}

func TestRestBoundReviewWritePairBinds(t *testing.T) {
	// verify-write / matrix write second runs restore the
	// same object and re-run the identical write, so the
	// pair binds like a read pair. (Fresh-object designs —
	// delete-lab, markerless — deliberately do not use
	// this helper; their marker/token + removal gates bind.)
	w := oracle.Decision{
		Verdict: oracle.Confirmed, Reportable: true,
		OwnerLabel: "alice", AccessedAs: "bob",
		Class: oracle.ClassObjectWrite, Rule: oracle.RuleStateAltered,
		MarkerHash: oracle.ProofValueHash("b0la-canary-marker"),
	}
	write := restBoundExchange("PUT",
		"https://api.example.test/items/42", `{"title":"pwned"}`)
	if got := confirmTwiceBound(w, w, write, write); !got.Reportable {
		t.Fatalf("identical write pair must reproduce: %+v", got)
	}
	swapped := restBoundExchange("PUT",
		"https://api.example.test/items/43", `{"title":"pwned"}`)
	if got := confirmTwiceBound(w, w, write, swapped); got.Reportable ||
		got.Rule != oracle.RuleObjectBindingMismatch {
		t.Fatalf("swapped write object must downgrade: %+v", got)
	}
	swappedBody := restBoundExchange("PUT",
		"https://api.example.test/items/42", `{"title":"other"}`)
	if got := confirmTwiceBound(w, w, write, swappedBody); got.Reportable ||
		got.Rule != oracle.RuleRequestBindingMismatch {
		t.Fatalf("swapped write body must downgrade: %+v", got)
	}
}
