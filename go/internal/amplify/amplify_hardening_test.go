package amplify

import (
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests (2026-12-15). Passing tests pin the
// documented contract; failing tests encode real bugs
// found by probing, reported to the parent, not fixed
// here.

func hardeningOnly(t *testing.T, entries []Entry, verdict string) *Entry {
	t.Helper()
	en := find(entries, verdict)
	if en == nil {
		t.Fatalf("no %s entry in %+v", verdict, entries)
	}
	return en
}

func TestHardeningStatusBoundariesExact(t *testing.T) {
	for _, status := range []int{-1, 0, 100, 199, 300, 301, 400, 401, 403, 404, 429, 500, 503} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, status, gqlBody(aliasQuery("verifyOtp", 5))),
		})
		if len(entries) != 0 {
			t.Errorf("status %d flagged: %+v, want served-only", status, entries)
		}
	}
	for _, status := range []int{200, 201, 204, 299} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", gqlURL, status, gqlBody(aliasQuery("verifyOtp", 5))),
		})
		en := hardeningOnly(t, entries, VerdictSensitiveAlias)
		if en.MaxSensitiveRepeats != 5 || en.Hits != 1 {
			t.Errorf("status %d entry = %+v, want 5 repeats 1 hit", status, en)
		}
	}
}

func TestHardeningEmptyDeterministicImmutable(t *testing.T) {
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil input = %+v, want non-nil empty", got)
	}
	input := []models.Exchange{
		ex("bob", "POST", gqlURL, 200, batchBody(12, "mutation { redeem { ok } }")),
		ex("alice", "POST", gqlURL, 201, gqlBody(aliasQuery("verifyOtp", 4))),
		ex("alice", "POST", "https://api.example.test/items", 200, restPackBody(11, 0)),
	}
	snapshot := append([]models.Exchange{}, input...)
	first := Analyze(input)
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", got, first)
	}
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatalf("input mutated: %+v", input)
	}
	// Mutating a returned entry must not poison re-runs.
	if len(first) > 0 && len(first[0].Identities) > 0 {
		first[0].Identities[0] = "MUTATED"
		if got := Analyze(input); len(got) > 0 && len(got[0].Identities) > 0 && got[0].Identities[0] == "MUTATED" {
			t.Fatalf("returned slice aliases internal state")
		}
	}
}

func TestHardeningValuesNeverRecorded(t *testing.T) {
	canary := "canary" + "secretvalue123"
	body, _ := json.Marshal(map[string]any{
		"query":     aliasQuery("verifyOtp", 3),
		"variables": map[string]any{"code": canary},
	})
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://user:"+canary+"@api.example.test/graphql?token="+canary, 200, string(body)),
		ex("alice", "POST", "https://api.example.test/items/"+canary, 200, restPackBody(10, 0)),
	})
	for _, en := range entries {
		rendered := fmt.Sprintf("%+v %s", en, en.Detail())
		if strings.Contains(rendered, canary) {
			t.Fatalf("canary leaked in %+v", en)
		}
	}
	if find(entries, VerdictSensitiveAlias) == nil {
		t.Fatalf("sensitive alias missing: %+v", entries)
	}
}

func TestHardeningTemplateOpaqueIDs(t *testing.T) {
	for _, seg := range []string{"wallet-abcdef-123", "a1b2c3d4e5", "-123456", "12345"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/wallets/"+seg+"/graphql", 200,
				gqlBody(aliasQuery("verifyOtp", 3))),
		})
		en := hardeningOnly(t, entries, VerdictSensitiveAlias)
		if strings.Contains(en.Template, seg) || !strings.Contains(en.Template, "{id}") {
			t.Errorf("segment %q template = %q, want {id} collapse", seg, en.Template)
		}
	}
}

// BUG: method case is not normalised. "post"/"POST" on
// one template split into separate entries, and a loud
// POST does not suppress the quiet post entry (the
// suppression key carries raw method case).
func TestHardeningMethodCaseGroupsTogether(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "post", gqlURL, 200, gqlBody("{ a: me { id } }")),
		ex("alice", "POST", gqlURL, 200, gqlBody(aliasQuery("verifyOtp", 3))),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveAlias || entries[0].Method != "POST" {
		t.Fatalf("method case split/suppression failure: %+v, want one loud POST entry", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "get", gqlURL+"?query="+url.QueryEscape("{ a: me { id } }"), 200, ""),
		ex("alice", "GET", gqlURL+"?query="+url.QueryEscape("{ a: me { id } }"), 200, ""),
	})
	if len(entries) != 1 || entries[0].Hits != 2 || entries[0].Method != "GET" {
		t.Fatalf("GET case split: %+v, want one GET entry 2 hits", entries)
	}
}

// BUG: a sensitive alias inside a fragment spread
// several times executes once per spread, but the
// scanner counts the fragment definition once — the
// alias brute-force shape through fragments is missed.
func TestHardeningFragmentSpreadMultipliesAliases(t *testing.T) {
	q := "mutation { ...F ...F ...F } fragment F on Mutation { a: verifyOtp { ok } }"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(q)),
	})
	en := find(entries, VerdictSensitiveAlias)
	if en == nil || en.MaxSensitiveRepeats != 3 {
		t.Fatalf("fragment-spread sensitive aliases = %+v, want sensitive_alias x3", entries)
	}
}

// BUG: aliases in an unused fragment definition are
// counted even though they never execute.
func TestHardeningUnusedFragmentNotCounted(t *testing.T) {
	q := "{ me { id } } fragment F on Query { a: verifyOtp b: verifyOtp c: verifyOtp }"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(q)),
	})
	if len(entries) != 0 {
		t.Fatalf("unused fragment aliases counted: %+v, want none", entries)
	}
}

// BUG: a multi-operation document executes only the
// operation named by operationName; aliases in the
// other operations are counted anyway.
func TestHardeningOperationNameSelectsOneOperation(t *testing.T) {
	body, _ := json.Marshal(map[string]any{
		"query":         "query A { me { id } } mutation B { a: verifyOtp b: verifyOtp c: verifyOtp }",
		"operationName": "A",
	})
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, string(body)),
	})
	if len(entries) != 0 {
		t.Fatalf("unexecuted operation aliases counted: %+v, want none", entries)
	}
}

// BUG: a large batch of unaliased sensitive fields is
// not marked dangerous — batchDangerous only sees
// aliased field names, so 10 verifyOtp operations in
// one batch verdict quiet batch_served.
func TestHardeningLargeBatchUnaliasedSensitive(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, batchBody(10, "{ verifyOtp { ok } }")),
	})
	en := find(entries, VerdictLargeBatch)
	if en == nil || !en.Loud {
		t.Fatalf("large sensitive batch = %+v, want loud large_batch", entries)
	}
}

// BUG: @skip(if: true) aliases never execute but are
// counted toward the sensitive threshold.
func TestHardeningSkippedAliasesNotCounted(t *testing.T) {
	q := "mutation { a: verifyOtp @skip(if: true) b: verifyOtp @skip(if: true) c: verifyOtp @skip(if: true) }"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", gqlURL, 200, gqlBody(q)),
	})
	if find(entries, VerdictSensitiveAlias) != nil {
		t.Fatalf("skipped aliases counted: %+v, want no sensitive_alias", entries)
	}
}

func TestHardeningVolumeExact(t *testing.T) {
	input := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		input = append(input, ex("alice", "POST", gqlURL, 200, batchBody(10, "mutation { redeem { ok } }")))
	}
	entries := Analyze(input)
	en := hardeningOnly(t, entries, VerdictLargeBatch)
	if en.Hits != 1000 || en.MaxBatch != 10 {
		t.Fatalf("volume entry = %+v, want 1000 hits max 10", en)
	}
}
