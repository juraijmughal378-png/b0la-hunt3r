package xloc

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(method, url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: method, URL: url, Status: 200, RequestBody: body}
}

func kinds(conflicts []Conflict) []string {
	out := []string{}
	for _, c := range conflicts {
		out = append(out, c.Kind+":"+c.Parameter)
	}
	return out
}

func TestPathVsQueryConflict(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://127.0.0.1:3000/api/orders/1043?order_id=1044", ""),
	})
	if len(found) != 1 || found[0].Kind != KindCrossLocation || found[0].Parameter != "order" {
		t.Fatalf("got %+v, want one cross-location conflict on order", found)
	}
	if got := found[0].Locations["path"]; len(got) != 1 || got[0] != "1043" {
		t.Fatalf("path values = %v, want [1043]", got)
	}
	if got := found[0].Locations["query"]; len(got) != 1 || got[0] != "1044" {
		t.Fatalf("query values = %v, want [1044]", got)
	}
}

func TestQueryVsBodyConflict(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("PUT", "http://127.0.0.1:3000/api/users/7", `{"user_id": 9}`),
	})
	if len(found) != 1 || found[0].Kind != KindCrossLocation || found[0].Parameter != "user" {
		t.Fatalf("got %+v, want one cross-location conflict on user", found)
	}
}

func TestBareIDBodyMatchesPathResource(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("PUT", "http://127.0.0.1:3000/api/orders/1043", `{"id": 1044}`),
	})
	if len(found) != 1 || found[0].Kind != KindCrossLocation {
		t.Fatalf("got %+v, want one cross-location conflict via the path id alias", found)
	}
}

func TestAliasedNamesAreOneParameter(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://127.0.0.1:3000/api/things?userId=1", `{"user_id": 2}`),
	})
	if len(found) != 1 || found[0].Kind != KindCrossLocation || found[0].Parameter != "user" {
		t.Fatalf("got %+v, want one cross-location conflict on user (userId == user_id)", found)
	}
}

func TestDuplicateQueryParam(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://127.0.0.1:3000/api/order?user_id=123&user_id=456&status=pending", ""),
	})
	if len(found) != 1 || found[0].Kind != KindDuplicateParam || found[0].Parameter != "user" {
		t.Fatalf("got %+v, want one duplicate-param conflict on user", found)
	}
	if got := found[0].Locations["query"]; len(got) != 2 || got[0] != "123" || got[1] != "456" {
		t.Fatalf("query values = %v, want [123 456]", got)
	}
}

func TestDuplicateFormBodyParam(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("POST", "http://127.0.0.1:3000/api/order", "user_id=5&user_id=6"),
	})
	if len(found) != 1 || found[0].Kind != KindDuplicateParam {
		t.Fatalf("got %+v, want one duplicate-param conflict from the form body", found)
	}
}

func TestArrayIDBody(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("POST", "http://127.0.0.1:3000/api/users", `{"user_id": [42, 99]}`),
	})
	if len(found) != 1 || found[0].Kind != KindArrayID || found[0].Parameter != "user" {
		t.Fatalf("got %+v, want one array-id conflict on user", found)
	}
	if !strings.Contains(found[0].Detail(), "2 distinct IDs") {
		t.Fatalf("detail = %q, want the batch size named", found[0].Detail())
	}
}

func TestSameValueEverywhereIsNoConflict(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("PUT", "http://127.0.0.1:3000/api/orders/1043?order_id=1043", `{"order_id": 1043}`),
	})
	if len(found) != 0 {
		t.Fatalf("got %+v, want no conflicts when every location agrees", found)
	}
}

func TestNonIDParametersIgnored(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://127.0.0.1:3000/api/products?page=2&limit=10&q=apple", `{"name": "x", "price": 10}`),
	})
	if len(found) != 0 {
		t.Fatalf("got %+v, want no conflicts for pagination and plain fields", found)
	}
}

func TestUUIDPathVsQueryConflict(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://127.0.0.1:3000/api/docs/11111111-1111-4111-8111-111111111111?doc_id=22222222-2222-4222-8222-222222222222", ""),
	})
	if len(found) != 1 || found[0].Kind != KindCrossLocation || found[0].Parameter != "doc" {
		t.Fatalf("got %+v, want one cross-location conflict on doc", found)
	}
}

func TestSessionNamesNeverCollected(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("GET", "http://127.0.0.1:3000/api/things?session=11111111-1111-4111-8111-111111111111&token=22222222-2222-4222-8222-222222222222", ""),
	})
	if len(found) != 0 {
		t.Fatalf("got %+v, want no observations under session/token names", found)
	}
}

func TestNestedBodyFieldPath(t *testing.T) {
	found := FindConflicts([]models.Exchange{
		ex("PUT", "http://127.0.0.1:3000/api/orders/5", `{"items": {"order_id": 6}}`),
	})
	if len(found) != 1 || found[0].Kind != KindCrossLocation || found[0].Parameter != "order" {
		t.Fatalf("got %+v, want one cross-location conflict on nested order_id", found)
	}
}

func TestConflictsAreDeterministic(t *testing.T) {
	exchanges := []models.Exchange{
		ex("GET", "http://127.0.0.1:3000/api/orders/1?order_id=2", ""),
		ex("GET", "http://127.0.0.1:3000/api/users/3?user_id=4", ""),
		ex("POST", "http://127.0.0.1:3000/api/x", `{"user_id": [1, 2]}`),
	}
	first := FindConflicts(exchanges)
	second := FindConflicts(exchanges)
	if fmt.Sprint(first) != fmt.Sprint(second) {
		t.Fatalf("non-deterministic output:\n%+v\n%+v", first, second)
	}
	if len(first) != 3 {
		t.Fatalf("got %d conflicts, want 3", len(first))
	}
	if first[0].ExchangeIndex != 0 || first[1].ExchangeIndex != 1 || first[2].ExchangeIndex != 2 {
		t.Fatalf("exchange order not preserved: %+v", kinds(first))
	}
}

func TestEmptyExchanges(t *testing.T) {
	if found := FindConflicts(nil); len(found) != 0 {
		t.Fatalf("got %+v, want none", found)
	}
	if found := FindConflicts([]models.Exchange{ex("GET", "http://127.0.0.1:3000/api/health", "")}); len(found) != 0 {
		t.Fatalf("got %+v, want none for an exchange with no IDs", found)
	}
}

func BenchmarkFindConflicts(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 200)
	for i := 0; i < 200; i++ {
		exchanges = append(exchanges,
			ex("GET", fmt.Sprintf("http://127.0.0.1:3000/api/orders/%d?order_id=%d", i, i+1), ""),
			ex("PUT", fmt.Sprintf("http://127.0.0.1:3000/api/users/%d", i), fmt.Sprintf(`{"user_id": %d}`, i+1)),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := FindConflicts(exchanges); len(got) != 400 {
			b.Fatalf("got %d conflicts, want 400", len(got))
		}
	}
}
