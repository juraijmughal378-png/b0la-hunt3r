package secondpath

// Hardening tests (2026-12-15): documented contract only.
// Failing tests encode real bugs, reported not fixed.

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardeningFamily(t *testing.T, fams []Family, objectID string) Family {
	t.Helper()
	for _, f := range fams {
		if f.ObjectID == objectID {
			return f
		}
	}
	t.Fatalf("no family for object %q in %+v", objectID, fams)
	return Family{}
}

// Opaque/separator-bearing ID segments must collapse in
// templates, never print verbatim (value-free guardrail;
// same bug class fixed in chainleak/shadow/hpp/raceguard
// earlier today).
func TestHardeningOpaqueIDValuesNeverPrinted(t *testing.T) {
	for _, id := range []string{
		"wallet-abcdef-123", "wallet_abcdef_123",
		"wallet.abcdef.123", "a1b2c3d4e5", "-123456",
	} {
		tmpl := pathTemplate("http://lab/api/wallets/" + id + "/export")
		if strings.Contains(tmpl, id) {
			t.Errorf("template %q leaks ID value %q", tmpl, id)
		}
	}
	// End to end: the object on detail + export routes is
	// one family and no template carries the value.
	fams := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/wallets/wallet-abcdef-123", 200, "", `{"id":"wallet-abcdef-123"}`),
		ex("alice", "GET", "http://lab/api/wallets/wallet-abcdef-123/export", 200, "", `{}`),
	})
	if len(fams) != 1 {
		t.Fatalf("families = %+v, want 1", fams)
	}
	for _, p := range fams[0].Paths {
		if strings.Contains(p.Template, "wallet-abcdef-123") {
			t.Fatalf("second path template leaks ID: %q", p.Template)
		}
	}
	if strings.Contains(fams[0].Primary, "wallet-abcdef-123") {
		t.Fatalf("primary template leaks ID: %q", fams[0].Primary)
	}
}

// A bare-array request body is a bulk call: batchSize must
// count it (same bug fixed in bulk earlier today).
func TestHardeningBareArrayBodyIsBulk(t *testing.T) {
	if got := batchSize(`[1,2,3,4,5]`); got != 5 {
		t.Errorf("batchSize(bare ids) = %d, want 5", got)
	}
	if got := batchSize(`[{"id":1},{"id":2},{"id":3}]`); got != 3 {
		t.Errorf("batchSize(bare objects) = %d, want 3", got)
	}
	fams := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/123", 200, "", `{"id":123}`),
		ex("alice", "POST", "http://lab/api/documents/batch", 200, `[123,124,125]`, `{}`),
	})
	f := hardeningFamily(t, fams, "123")
	if len(f.Paths) != 1 || f.Paths[0].Kind != KindBulk || f.Paths[0].MaxBatch != 3 {
		t.Fatalf("paths = %+v, want one bulk path MaxBatch 3", f.Paths)
	}
}

// Family order must be deterministic: query-string ID
// extraction must not leak map iteration order.
func TestHardeningDeterministicFamilyOrder(t *testing.T) {
	collections := []string{"documents", "orders", "users", "projects",
		"invoices", "tickets", "wallets", "accounts", "reports",
		"files", "groups", "teams"}
	exchanges := []models.Exchange{}
	for i, c := range collections {
		exchanges = append(exchanges,
			ex("alice", "GET", fmt.Sprintf("http://lab/api/%s/%d", c, 100+i), 200, "", `{}`))
	}
	q := "http://lab/api/search?"
	for i, c := range collections {
		singular := strings.TrimSuffix(c, "s")
		q += fmt.Sprintf("%s_id=%d&", singular, 100+i)
	}
	// Search exchange first: family creation order comes
	// from query extraction, the map-iteration risk.
	exchanges = append([]models.Exchange{
		ex("alice", "GET", q, 200, "", `{}`),
	}, exchanges...)
	base := Analyze(exchanges)
	if len(base) != len(collections) {
		t.Fatalf("families=%d want %d: %+v", len(base), len(collections), base)
	}
	for run := 0; run < 100; run++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, base) {
			t.Fatalf("run %d differs:\n%+v\nvs\n%+v", run, got, base)
		}
	}
}

// Check evidence is exactly 401/403/404.
func TestHardeningCheckEvidenceBoundaries(t *testing.T) {
	for _, tc := range []struct {
		status   int
		evidence bool
	}{
		{200, false}, {400, false}, {401, true}, {403, true},
		{404, true}, {405, false}, {409, false}, {422, false},
		{429, false}, {500, false}, {0, false},
	} {
		fams := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/documents/123", 200, "", `{}`),
			ex("alice", "GET", "http://lab/api/documents/123/export", tc.status, "", `{}`),
		})
		f := hardeningFamily(t, fams, "123")
		if len(f.Paths) != 1 || f.Paths[0].CheckEvidence != tc.evidence {
			t.Errorf("status %d: paths=%+v, want evidence=%v", tc.status, f.Paths, tc.evidence)
		}
		want := VerdictUnchecked
		if tc.evidence {
			want = VerdictChecked
		}
		if f.Verdict != want {
			t.Errorf("status %d: verdict=%q want %q", tc.status, f.Verdict, want)
		}
	}
}

// Kind classification: bulk wins, then first path word,
// nested shapes, search query.
func TestHardeningClassifyKindPrecedence(t *testing.T) {
	cases := []struct {
		template string
		bulk     bool
		search   bool
		want     string
	}{
		{"/api/documents/{id}/export", true, false, KindBulk},
		{"/api/admin/documents/{id}/export", false, false, KindAdmin},
		{"/api/documents/{id}/export", false, false, KindExport},
		{"/api/documents/search", false, false, KindSearch},
		{"/api/documents", false, true, KindSearch},
		{"/api/webhooks/documents/{id}", false, false, KindWebhook},
		{"/api/documents/{id}/comments/{id}", false, false, KindNested},
		{"/api/documents/{id}/comments", false, false, KindNested},
		{"/api/documents/{id}", false, false, KindOther},
		{"/api/documents", false, false, KindOther},
	}
	for _, tc := range cases {
		if got := classifyKind(tc.template, "GET", tc.bulk, tc.search); got != tc.want {
			t.Errorf("classifyKind(%q,bulk=%v,search=%v)=%q want %q",
				tc.template, tc.bulk, tc.search, got, tc.want)
		}
	}
}

// One exchange touching a family via path + response IDs
// counts once; identities deduped in first-seen order.
func TestHardeningExchangeCountedOncePerFamily(t *testing.T) {
	fams := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/123", 200, "", `{"id":123,"document_id":123}`),
		ex("bob", "GET", "http://lab/api/documents/123/export", 200, "", `{"id":123}`),
		ex("alice", "GET", "http://lab/api/documents/123/export", 200, "", `{"id":123}`),
		ex("bob", "GET", "http://lab/api/documents/123/export", 403, "", `{}`),
	})
	f := hardeningFamily(t, fams, "123")
	if len(f.Paths) != 1 {
		t.Fatalf("paths=%+v", f.Paths)
	}
	p := f.Paths[0]
	if p.Exchanges != 3 {
		t.Errorf("export exchanges=%d want 3", p.Exchanges)
	}
	if !reflect.DeepEqual(p.Identities, []string{"bob", "alice"}) {
		t.Errorf("identities=%v want [bob alice]", p.Identities)
	}
	if !p.CheckEvidence || f.Verdict != VerdictChecked {
		t.Errorf("evidence/verdict wrong: %+v %q", p, f.Verdict)
	}
}

// Numeric collision across collections stays distinct;
// floating short ID with no evidence stays own family.
func TestHardeningAttributionRules(t *testing.T) {
	fams := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/7", 200, "", `{}`),
		ex("alice", "GET", "http://lab/api/orders/7", 200, "", `{}`),
		ex("alice", "GET", "http://lab/api/dashboard", 200, "", `{"id":7}`),
		ex("alice", "GET", "http://lab/api/documents/7/export", 200, "", `{}`),
	})
	// documents/7 family: detail+export. orders/7 and
	// dashboard/7 single-template: not reported.
	if len(fams) != 1 || fams[0].Collection != "documents" {
		t.Fatalf("families=%+v want only documents/7", fams)
	}
	// Hinted floating ID joins anchored family.
	fams = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/7", 200, "", `{}`),
		ex("alice", "POST", "http://lab/api/annotate", 200, `{"document_id":7}`, `{}`),
	})
	f := hardeningFamily(t, fams, "7")
	if len(f.Paths) != 1 || f.Paths[0].Template != "POST /api/annotate" {
		t.Fatalf("hinted paths=%+v", f.Paths)
	}
	// Long UUID floating ID joins anchored family.
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	fams = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/"+uuid, 200, "", `{}`),
		ex("alice", "GET", "http://lab/api/dashboard", 200, "", `{"ref":"`+uuid+`"}`),
	})
	f = hardeningFamily(t, fams, uuid)
	if len(f.Paths) != 1 {
		t.Fatalf("uuid paths=%+v", f.Paths)
	}
}

// camelCase ID keys (documentId) name objects too.
func TestHardeningCamelCaseIDKeys(t *testing.T) {
	fams := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/7", 200, "", `{}`),
		ex("alice", "POST", "http://lab/api/annotate", 200, `{"documentId":7}`, `{}`),
	})
	if len(fams) != 1 {
		t.Fatalf("families=%+v, want documentId to join documents/7", fams)
	}
}

// UUID case must not split one object into two families.
func TestHardeningUUIDCaseOneFamily(t *testing.T) {
	lower := "123e4567-e89b-12d3-a456-426614174000"
	upper := strings.ToUpper(lower)
	fams := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/"+lower, 200, "", `{}`),
		ex("alice", "GET", "http://lab/api/documents/"+upper+"/export", 200, "", `{}`),
	})
	if len(fams) != 1 || len(fams[0].Paths) != 1 {
		t.Fatalf("families=%+v, want one family one path", fams)
	}
}

// Empty/malformed inputs, immutability, concurrency.
func TestHardeningEmptyMalformedConcurrentImmutable(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil: %+v", got)
	}
	junk := []models.Exchange{
		ex("alice", "GET", "://bad url", 200, "{bad json", "["),
		ex("", "", "", 0, "", ""),
		ex("alice", "GET", "http://lab/api/documents/123", 200, "", `{"id":123`),
	}
	_ = Analyze(junk) // must not panic

	exchanges := []models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/123", 200, "", `{"id":123}`),
		ex("bob", "GET", "http://lab/api/documents/123/export", 403, "", `{}`),
	}
	snapshot := append([]models.Exchange{}, exchanges...)
	base := Analyze(exchanges)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if got := Analyze(exchanges); !reflect.DeepEqual(got, base) {
					t.Errorf("concurrent result differs")
					return
				}
			}
		}()
	}
	wg.Wait()
	if !reflect.DeepEqual(exchanges, snapshot) {
		t.Fatal("input mutated")
	}
	// Mutating a returned path must not poison re-runs.
	if len(base) == 1 && len(base[0].Paths) == 1 && len(base[0].Paths[0].Identities) > 0 {
		base[0].Paths[0].Identities[0] = "MUTATED"
		if got := Analyze(exchanges); got[0].Paths[0].Identities[0] == "MUTATED" {
			t.Fatal("returned slice aliases internal state")
		}
	}
}

// Method case normalises; primary prefers GET detail over
// list and over admin detail of same shape is documented
// behaviour pinned either way via template check.
func TestHardeningMethodCaseAndPrimary(t *testing.T) {
	fams := Analyze([]models.Exchange{
		ex("alice", "get", "http://lab/api/documents", 200, "", `{"items":[{"id":123}]}`),
		ex("alice", "GET", "http://lab/api/documents/123", 200, "", `{"id":123}`),
		ex("alice", "GeT", "http://lab/api/documents/123/export", 200, "", `{}`),
	})
	f := hardeningFamily(t, fams, "123")
	if f.Primary != "GET /api/documents/{id}" {
		t.Fatalf("primary=%q want GET detail", f.Primary)
	}
	for _, p := range f.Paths {
		if !strings.HasPrefix(p.Template, "GET ") {
			t.Fatalf("method not normalised: %q", p.Template)
		}
	}
}

// Batch size shapes.
func TestHardeningBatchSizeShapes(t *testing.T) {
	cases := map[string]int{
		`{"ids":[1,2,3]}`:                   3,
		`{"document_ids":["a","b"]}`:        2,
		`{"items":[{"id":1},{"id":2}]}`:     2,
		`{"items":[{"id":1},{"name":"x"}]}`: 0,
		`{"ids":[]}`:                        0,
		`{"ids":[1,"x",null]}`:              0,
		`{"nested":{"ids":[1,2,3,4]}}`:      4,
		`not json`:                          0,
		``:                                  0,
		`{"ids":[1,2],"other_ids":[1,2,3]}`: 3,
	}
	for body, want := range cases {
		if got := batchSize(body); got != want {
			t.Errorf("batchSize(%s)=%d want %d", body, got, want)
		}
	}
}
