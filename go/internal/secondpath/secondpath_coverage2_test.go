package secondpath

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were SecondPath.Detail's bulk
// (207 / no-207), nested, search, webhook, admin and
// default kinds, checkSuffix's evidence-true form,
// Family.Detail's checked verdict, pathSegments'
// unparseable URL, idString's non-integer/bool forms,
// batchSize's empty/invalid bodies, idArrayLen's
// empty/mixed/non-object forms, classifyKind's
// two-ID nested shape, and betterPrimary's
// id-segments and first-seen tiebreaks.
func TestDetailEveryKind(t *testing.T) {
	cases := []struct {
		path SecondPath
		want string
	}{
		{SecondPath{Kind: KindBulk, Template: "POST /api/docs/batch", MaxBatch: 25, PartialSuccess: true}, "207 multi-status was observed"},
		{SecondPath{Kind: KindBulk, Template: "POST /api/docs/batch", MaxBatch: 25}, "no 207 multi-status was observed"},
		{SecondPath{Kind: KindNested, Template: "GET /api/docs/{id}/comments"}, "nested"},
		{SecondPath{Kind: KindSearch, Template: "GET /api/search"}, "search"},
		{SecondPath{Kind: KindWebhook, Template: "POST /api/hooks"}, "webhook"},
		{SecondPath{Kind: KindAdmin, Template: "GET /admin/docs/{id}"}, "admin"},
		{SecondPath{Kind: KindOther, Template: "GET /api/docs/{id}/raw"}, "second path"},
		{SecondPath{Kind: KindNested, Template: "GET /api/docs/{id}/comments", CheckEvidence: true}, "a 401/403/404 was observed"},
	}
	for _, tc := range cases {
		got := tc.path.Detail("123")
		if !strings.Contains(got, tc.want) || !strings.Contains(got, "123") {
			t.Errorf("Detail(%s) = %q, want %q", tc.path.Kind, got, tc.want)
		}
	}
	checked := Family{ObjectID: "123", Collection: "documents", Primary: "GET /api/documents/{id}",
		Paths: []SecondPath{{Kind: KindNested, Template: "GET /api/documents/{id}/comments", CheckEvidence: true}}, Verdict: VerdictChecked}
	if got := checked.Detail(); !strings.Contains(got, "every second path showed a 401/403/404") {
		t.Fatalf("checked family detail = %q", got)
	}
}

func TestPathSegmentsUnparseable(t *testing.T) {
	if got := pathSegments("://bad url"); got != nil {
		t.Fatalf("unparseable = %v, want nil", got)
	}
	if got := pathTemplateFromMethodTemplate("GET /api/documents/{id}"); got != "/api/documents/{id}" {
		t.Fatalf("strip = %q", got)
	}
	if got := pathTemplateFromMethodTemplate("/api/documents/{id}"); got != "/api/documents/{id}" {
		t.Fatalf("no-space = %q", got)
	}
}

func TestIDStringAndBatchSizeEdges(t *testing.T) {
	if _, ok := idString(json.Number("1.5")); ok {
		t.Fatalf("non-integer number must not be an ID")
	}
	if _, ok := idString(true); ok {
		t.Fatalf("bool must not be an ID")
	}
	if s, ok := idString(json.Number("42")); !ok || s != "42" {
		t.Fatalf("integer number = %q, %v", s, ok)
	}
	if n := batchSize(""); n != 0 {
		t.Fatalf("empty body batch = %d", n)
	}
	if n := batchSize("{invalid json"); n != 0 {
		t.Fatalf("invalid body batch = %d", n)
	}
	if n := idArrayLen([]any{}, "ids"); n != 0 {
		t.Fatalf("empty array = %d", n)
	}
	if n := idArrayLen([]any{"123", 42}, "ids"); n != 0 {
		t.Fatalf("non-ID element must kill the batch: %d", n)
	}
	if n := idArrayLen([]any{"not an object"}, "items"); n != 0 {
		t.Fatalf("non-object element must kill the batch: %d", n)
	}
	parsed, err := jsonx.Parse([]byte(`[{"title": "x"}]`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if n := idArrayLen(parsed.([]any), "items"); n != 0 {
		t.Fatalf("object without id must kill the batch: %d", n)
	}
	if got := classifyKind("/api/a/{id}/b/{id}", "GET", false, false); got != KindNested {
		t.Fatalf("two-ID template = %q, want nested", got)
	}
}

func TestBetterPrimaryTiebreaks(t *testing.T) {
	// Same rank (both GET detail shape): fewer ID
	// segments wins.
	a := &templateStats{method: "GET", template: "/api/a/{id}/b/{id}", idSegments: 2, firstSeen: 0}
	b := &templateStats{method: "GET", template: "/api/a/{id}", idSegments: 1, firstSeen: 5}
	if !betterPrimary(b, a) || betterPrimary(a, b) {
		t.Fatalf("fewer ID segments must win")
	}
	// Same rank, same segments, same length: earlier
	// first-seen wins.
	c := &templateStats{method: "GET", template: "/api/a/{id}", idSegments: 1, firstSeen: 1}
	d := &templateStats{method: "GET", template: "/api/b/{id}", idSegments: 1, firstSeen: 9}
	if !betterPrimary(c, d) || betterPrimary(d, c) {
		t.Fatalf("earlier first-seen must win")
	}
	// Non-GET ranks below GET.
	e := &templateStats{method: "POST", template: "/api/a/{id}", idSegments: 1, firstSeen: 0}
	if betterPrimary(e, c) {
		t.Fatalf("POST must not beat GET")
	}
	// Same rank, different ID segments: the
	// idSegments comparison decides — both GETs
	// without the detail shape (rank 1), 0 segments
	// beats 2. (The earlier "fewer wins" case was
	// actually decided by rank: 1 segment is rank 0.)
	list := &templateStats{method: "GET", template: "/api/a", idSegments: 0, firstSeen: 0}
	nested := &templateStats{method: "GET", template: "/api/a/{id}/b/{id}", idSegments: 2, firstSeen: 0}
	if !betterPrimary(list, nested) || betterPrimary(nested, list) {
		t.Fatalf("fewer ID segments must win at equal rank")
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were anchoredRefs' dedupe,
// templateCollection's empty template, floatingRefs'
// empty query id, and collectBodyIDs' empty id value.
func TestAnchoredRefsDedupe(t *testing.T) {
	refs := anchoredRefs(ex("alice", "GET", "https://api.example.test/orders/42/orders/42", 200, "", ""))
	if len(refs) != 1 || refs[0].id != "42" || refs[0].collection != "orders" {
		t.Fatalf("deduped refs = %+v, want one 42/orders", refs)
	}
}

func TestTemplateCollectionEdges(t *testing.T) {
	if got := templateCollection("/"); got != "/" {
		t.Fatalf("empty template = %q", got)
	}
	if got := templateCollection("/api/documents/batch"); got != "documents" {
		t.Fatalf("batch = %q", got)
	}
	if got := templateCollection("/api/orders/{id}"); got != "orders" {
		t.Fatalf("id template = %q", got)
	}
}

func TestFloatingRefsEmptyID(t *testing.T) {
	refs := floatingRefs(ex("alice", "GET", "https://api.example.test/api/orders?id=", 200, "", ""))
	if len(refs) != 0 {
		t.Fatalf("empty query id = %+v", refs)
	}
	refs = floatingRefs(ex("alice", "GET", "https://api.example.test/api/orders?id=42", 200, "", ""))
	if len(refs) != 1 || refs[0].id != "42" {
		t.Fatalf("query id = %+v", refs)
	}
}

func TestCollectBodyIDsEmptyID(t *testing.T) {
	parsed, err := jsonx.Parse([]byte(`{"id": ""}`))
	if err != nil {
		t.Fatal(err)
	}
	out := []objectRef{}
	seen := map[string]bool{}
	collectBodyIDs(parsed, "orders", &out, seen)
	if len(out) != 0 {
		t.Fatalf("empty id = %+v", out)
	}
	parsed, err = jsonx.Parse([]byte(`{"id": "42"}`))
	if err != nil {
		t.Fatal(err)
	}
	out = nil
	collectBodyIDs(parsed, "orders", &out, seen)
	if len(out) != 1 || out[0].id != "42" {
		t.Fatalf("id 42 = %+v", out)
	}
}
