package secondpath

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, reqBody, respBody string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   reqBody,
		ResponseBody:  respBody,
	}
}

func TestEmptyInputReturnsNoFamilies(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("Analyze(nil) = %d families, want 0", len(got))
	}
}

func TestSingleTemplateObjectIsNotReported(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/things/42", 200, "", `{"id": 42, "name": "x"}`),
		ex("bob", "GET", "http://127.0.0.1:3000/api/things/42", 200, "", `{"id": 42, "name": "x"}`),
	}
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("single-template object reported %d families, want 0", len(got))
	}
}

// TestDetailPlusNested: the same object on the detail route and
// a sub-resource route is a family; the shorter GET is primary
// and the sub-resource route classifies as nested.
func TestDetailPlusNested(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123/comments", 200, "", `{"items": []}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 {
		t.Fatalf("families = %d, want 1", len(got))
	}
	f := got[0]
	if f.ObjectID != "123" {
		t.Fatalf("ObjectID = %q, want 123", f.ObjectID)
	}
	if f.Primary != "GET /api/documents/{id}" {
		t.Fatalf("Primary = %q, want GET /api/documents/{id}", f.Primary)
	}
	if len(f.Paths) != 1 || f.Paths[0].Kind != KindNested {
		t.Fatalf("Paths = %+v, want one nested path", f.Paths)
	}
	if f.Verdict != VerdictUnchecked {
		t.Fatalf("Verdict = %q, want %q (no refusal observed)", f.Verdict, VerdictUnchecked)
	}
}

// TestPrimaryPrefersGetOverPost: when the object is first seen
// on a POST and later on a GET detail route, the GET is primary.
func TestPrimaryPrefersGetOverPost(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "POST", "http://127.0.0.1:3000/api/documents/123/share", 200, `{"document_id": 123}`, `{}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 {
		t.Fatalf("families = %d, want 1", len(got))
	}
	if got[0].Primary != "GET /api/documents/{id}" {
		t.Fatalf("Primary = %q, want the GET detail route", got[0].Primary)
	}
}

func TestExportClassification(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123/export", 200, "", `{"id": 123}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 || len(got[0].Paths) != 1 || got[0].Paths[0].Kind != KindExport {
		t.Fatalf("Paths = %+v, want one export path", got)
	}
}

func TestSearchByPathSegment(t *testing.T) {
	// A UUID in the search response: long IDs attribute freely,
	// because a collision across collections is negligible.
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/11111111-1111-1111-1111-111111111111", 200, "", `{"id": "11111111-1111-1111-1111-111111111111"}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/search?q=report", 200, "", `{"items": [{"id": "11111111-1111-1111-1111-111111111111"}]}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 || len(got[0].Paths) != 1 || got[0].Paths[0].Kind != KindSearch {
		t.Fatalf("Paths = %+v, want one search path", got)
	}
}

// TestSearchByQueryParam: a plain list route with a q= query
// parameter is a search route, not a plain list route. The
// object is a UUID, so the search hit attributes to its family.
func TestSearchByQueryParam(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/11111111-1111-1111-1111-111111111111", 200, "", `{"id": "11111111-1111-1111-1111-111111111111"}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents?q=11111111-1111-1111-1111-111111111111", 200, "", `{"items": [{"id": "11111111-1111-1111-1111-111111111111"}]}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 || len(got[0].Paths) != 1 || got[0].Paths[0].Kind != KindSearch {
		t.Fatalf("Paths = %+v, want one search path", got)
	}
}

func TestWebhookClassification(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
		ex("alice", "POST", "http://127.0.0.1:3000/api/webhooks/deliver", 200, `{"document_id": 123}`, `{}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 || len(got[0].Paths) != 1 || got[0].Paths[0].Kind != KindWebhook {
		t.Fatalf("Paths = %+v, want one webhook path", got)
	}
}

// TestAdminClassification: an admin/internal route to the same
// object is the panel shape that bypasses the service layer.
func TestAdminClassification(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/admin/documents/123", 200, "", `{"id": 123}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 || len(got[0].Paths) != 1 || got[0].Paths[0].Kind != KindAdmin {
		t.Fatalf("Paths = %+v, want one admin path", got)
	}
	if !strings.Contains(got[0].Paths[0].Detail("123"), "bypasses the service layer") {
		t.Fatalf("admin detail missing panel sentence: %q", got[0].Paths[0].Detail("123"))
	}
}

// TestBulkIdsArray: a POST carrying an ids array is a bulk
// second path with the largest array recorded as MaxBatch.
func TestBulkIdsArray(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
		ex("alice", "POST", "http://127.0.0.1:3000/api/documents/batch", 200, `{"ids": [123, 124, 125]}`, `{}`),
		ex("alice", "POST", "http://127.0.0.1:3000/api/documents/batch", 200, `{"ids": [123, 124, 125, 126, 127]}`, `{}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 || len(got[0].Paths) != 1 {
		t.Fatalf("families = %+v, want one family with one path", got)
	}
	p := got[0].Paths[0]
	if p.Kind != KindBulk {
		t.Fatalf("Kind = %q, want bulk", p.Kind)
	}
	if p.MaxBatch != 5 {
		t.Fatalf("MaxBatch = %d, want 5", p.MaxBatch)
	}
	if p.PartialSuccess {
		t.Fatal("PartialSuccess = true, want false (no 207 observed)")
	}
}

// TestBulkArrayOfObjects: an array of objects each carrying an
// id field is a bulk call too.
func TestBulkArrayOfObjects(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
		ex("alice", "PUT", "http://127.0.0.1:3000/api/documents/bulk-update", 200, `{"items": [{"id": 123, "title": "a"}, {"id": 124, "title": "b"}]}`, `{}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 || len(got[0].Paths) != 1 || got[0].Paths[0].Kind != KindBulk {
		t.Fatalf("Paths = %+v, want one bulk path", got)
	}
	if got[0].Paths[0].MaxBatch != 2 {
		t.Fatalf("MaxBatch = %d, want 2", got[0].Paths[0].MaxBatch)
	}
}

// TestBulkPartialSuccess: a 207 multi-status on a bulk template
// is recorded — per-item outcomes are visible there.
func TestBulkPartialSuccess(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
		ex("alice", "POST", "http://127.0.0.1:3000/api/documents/batch", 207, `{"ids": [123, 124]}`, `{}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 || !got[0].Paths[0].PartialSuccess {
		t.Fatalf("PartialSuccess not recorded: %+v", got)
	}
}

// TestMixedArrayIsNotBulk: an array that mixes objects with and
// without an id field is a data payload, not a bulk call.
func TestMixedArrayIsNotBulk(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
		ex("alice", "POST", "http://127.0.0.1:3000/api/documents/annotate", 200, `{"notes": [{"id": 123, "text": "a"}, {"text": "no id"}]}`, `{}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 || got[0].Paths[0].Kind == KindBulk {
		t.Fatalf("mixed array classified as bulk: %+v", got)
	}
}

// TestCheckEvidence: a 403 on the second path is evidence a
// check exists there, so the family verdict is checked.
func TestCheckEvidence(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
		ex("bob", "GET", "http://127.0.0.1:3000/api/documents/123/export", 403, "", `{"error": "forbidden"}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 {
		t.Fatalf("families = %d, want 1", len(got))
	}
	if !got[0].Paths[0].CheckEvidence {
		t.Fatal("CheckEvidence = false, want true (403 observed)")
	}
	if got[0].Verdict != VerdictChecked {
		t.Fatalf("Verdict = %q, want %q", got[0].Verdict, VerdictChecked)
	}
}

// TestListPlusDetailGrouping: a list response serving the object
// and the detail route share one family — the list is a second
// path to the same object.
func TestListPlusDetailGrouping(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents", 200, "", `{"items": [{"id": 123, "title": "a"}, {"id": 124, "title": "b"}]}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 {
		t.Fatalf("families = %d, want 1 (list + detail group together)", len(got))
	}
	if got[0].Primary != "GET /api/documents/{id}" {
		t.Fatalf("Primary = %q, want the detail route", got[0].Primary)
	}
	if len(got[0].Paths) != 1 || got[0].Paths[0].Kind != KindOther {
		t.Fatalf("Paths = %+v, want one other-kind list path", got[0].Paths)
	}
}

// TestNumericCollisionAcrossCollections: numeric 7 as a product
// and numeric 7 as an order are different families.
func TestNumericCollisionAcrossCollections(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/products/7", 200, "", `{"id": 7}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/products/7/reviews", 200, "", `{}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/orders/7", 200, "", `{"id": 7}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/orders/7/items", 200, "", `{}`),
	}
	got := Analyze(exchanges)
	if len(got) != 2 {
		t.Fatalf("families = %d, want 2 (products/7 and orders/7 are distinct)", len(got))
	}
}

// TestShortNumericNotMergedAcrossCollections: the crAPI case
// that forced the attribution rule — a bare "id": 6 in the
// dashboard and vehicles responses is NOT order 6, so with no
// hint and no collection match the dashboard hit must not join
// the orders family.
func TestShortNumericNotMergedAcrossCollections(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "PUT", "http://127.0.0.1:3000/api/orders/6", 200, `{"product_id": 3}`, `{"id": 6}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/dashboard", 200, "", `{"id": 6, "name": "alice"}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/vehicles", 200, "", `{"items": [{"id": 6}]}`),
	}
	got := Analyze(exchanges)
	if len(got) != 0 {
		t.Fatalf("families = %+v, want none — bare numeric 6 must not merge dashboard/vehicles into orders", got)
	}
}

// TestHintMatchesCollection: a bulk call naming document_ids
// joins the documents family — the field name is positive
// evidence even for a short numeric ID.
func TestHintMatchesCollection(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
		ex("alice", "POST", "http://127.0.0.1:3000/api/documents/batch", 200, `{"document_ids": [123, 124]}`, `{}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 || len(got[0].Paths) != 1 || got[0].Paths[0].Kind != KindBulk {
		t.Fatalf("Paths = %+v, want one bulk path via the field hint", got)
	}
}

// TestIdentitiesListedPerPath: both identities that hit a second
// path are listed on it.
func TestIdentitiesListedPerPath(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123/export", 200, "", `{"id": 123}`),
		ex("bob", "GET", "http://127.0.0.1:3000/api/documents/123/export", 200, "", `{"id": 123}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 || len(got[0].Paths[0].Identities) != 2 {
		t.Fatalf("Identities = %+v, want [alice bob]", got)
	}
}

// TestDetailSentences: Detail() names the object, the route,
// and the evidence state.
func TestDetailSentences(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123}`),
		ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123/export", 200, "", `{"id": 123}`),
	}
	got := Analyze(exchanges)
	if len(got) != 1 {
		t.Fatalf("families = %d, want 1", len(got))
	}
	if !strings.Contains(got[0].Paths[0].Detail("123"), "no 401/403/404 was ever observed") {
		t.Fatalf("path detail missing evidence sentence: %q", got[0].Paths[0].Detail("123"))
	}
	if !strings.Contains(got[0].Detail(), "at least one second path never showed a 401/403/404") {
		t.Fatalf("family detail missing verdict sentence: %q", got[0].Detail())
	}
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := []models.Exchange{}
	for i := 0; i < 400; i++ {
		exchanges = append(exchanges,
			ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123", 200, "", `{"id": 123, "title": "a"}`),
			ex("alice", "GET", "http://127.0.0.1:3000/api/documents/123/export", 200, "", `{"id": 123}`),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(exchanges)
	}
}
