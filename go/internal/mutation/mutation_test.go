package mutation

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func kinds(ms []Mutation) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.Kind
	}
	return out
}

func TestMutatePathSegment(t *testing.T) {
	ex := models.Exchange{Method: "GET", URL: "https://lab.test/api/users/42/profile"}
	ms := Mutate(ex, "42", "99")
	if len(ms) != 1 {
		t.Fatalf("got %d mutations, want 1: %+v", len(ms), ms)
	}
	m := ms[0]
	if m.Kind != KindPath || m.Method != "GET" ||
		m.URL != "https://lab.test/api/users/99/profile" || m.Body != "" ||
		m.Headers != nil {
		t.Errorf("unexpected mutation: %+v", m)
	}
	if strings.Contains(m.Description, "42") || strings.Contains(m.Description, "99") {
		t.Errorf("description embeds an ID: %q", m.Description)
	}
}

func TestMutatePathEmbeddedAndBoundary(t *testing.T) {
	// Embedded behind a separator counts; part of a larger
	// token does not.
	ex := models.Exchange{Method: "GET", URL: "https://lab.test/files/user-42.json"}
	ms := Mutate(ex, "42", "99")
	if len(ms) != 1 || ms[0].URL != "https://lab.test/files/user-99.json" {
		t.Errorf("embedded ID: %+v", ms)
	}
	ex.URL = "https://lab.test/api/users/123"
	if ms := Mutate(ex, "12", "99"); len(ms) != 0 {
		t.Errorf("owner 12 must not match inside 123: %+v", ms)
	}
	ex.URL = "https://lab.test/api/users/x42y"
	if ms := Mutate(ex, "42", "99"); len(ms) != 0 {
		t.Errorf("owner 42 must not match inside x42y: %+v", ms)
	}
}

func TestMutatePathEscapedID(t *testing.T) {
	ex := models.Exchange{Method: "GET", URL: "https://lab.test/api/docs/a%20b"}
	ms := Mutate(ex, "a b", "c d")
	if len(ms) != 1 || ms[0].URL != "https://lab.test/api/docs/c%20d" {
		t.Errorf("escaped path ID: %+v", ms)
	}
}

func TestMutateQueryValue(t *testing.T) {
	ex := models.Exchange{
		Method: "GET",
		URL:    "https://lab.test/api/search?user_id=42&debug&page=2#42",
	}
	ms := Mutate(ex, "42", "99")
	if len(ms) != 1 {
		t.Fatalf("got %d mutations, want 1: %+v", len(ms), ms)
	}
	if ms[0].Kind != KindQuery ||
		ms[0].URL != "https://lab.test/api/search?user_id=99&debug&page=2#42" {
		t.Errorf("unexpected mutation: %+v", ms[0])
	}
	// The key is not a value: "?42=x" names no object.
	ex.URL = "https://lab.test/api/search?42=x"
	if ms := Mutate(ex, "42", "99"); len(ms) != 0 {
		t.Errorf("query key must not be swapped: %+v", ms)
	}
	// Authority is not a path segment.
	ex.URL = "https://42.lab.test/api/search"
	if ms := Mutate(ex, "42", "99"); len(ms) != 0 {
		t.Errorf("authority must not be swapped: %+v", ms)
	}
}

func TestMutateJSONStringField(t *testing.T) {
	ex := models.Exchange{
		Method:      "POST",
		URL:         "https://lab.test/api/notes",
		RequestBody: `{"owner_id": "42", "nested": {"ref": "note-42"}, "42": "key"}`,
	}
	ms := Mutate(ex, "42", "99")
	if len(ms) != 2 {
		t.Fatalf("got %d mutations, want 2: %+v", len(ms), ms)
	}
	for _, m := range ms {
		if m.Kind != KindJSONBody || m.URL != ex.URL {
			t.Errorf("unexpected mutation: %+v", m)
		}
	}
	if ms[0].Body != `{"owner_id": "99", "nested": {"ref": "note-42"}, "42": "key"}` {
		t.Errorf("first JSON mutation: %s", ms[0].Body)
	}
	if ms[1].Body != `{"owner_id": "42", "nested": {"ref": "note-99"}, "42": "key"}` {
		t.Errorf("second JSON mutation: %s", ms[1].Body)
	}
}

func TestMutateJSONNumberField(t *testing.T) {
	ex := models.Exchange{
		Method:      "PUT",
		URL:         "https://lab.test/api/notes/7",
		RequestBody: `{"owner_id": 42, "count": 420, "ratio": 42.0}`,
	}
	ms := Mutate(ex, "42", "99")
	if len(ms) != 2 {
		t.Fatalf("got %d mutations, want 2: %+v", len(ms), ms)
	}
	if ms[0].Body != `{"owner_id": 99, "count": 420, "ratio": 42.0}` {
		t.Errorf("number mutation: %s", ms[0].Body)
	}
	if ms[1].Body != `{"owner_id": 42, "count": 420, "ratio": 99}` {
		t.Errorf("42.0 mutation: %s", ms[1].Body)
	}
	// A non-numeric other ID cannot take a number field's
	// place without changing the body's shape.
	if ms := Mutate(ex, "42", "abc"); len(ms) != 0 {
		t.Errorf("non-numeric other ID in number field: %+v", ms)
	}
}

func TestMutateFormBody(t *testing.T) {
	ex := models.Exchange{
		Method:      "POST",
		URL:         "https://lab.test/api/notes",
		RequestBody: "owner_id=42&title=hello+42",
	}
	ms := Mutate(ex, "42", "99")
	if len(ms) != 2 {
		t.Fatalf("got %d mutations, want 2: %+v", len(ms), ms)
	}
	if ms[0].Kind != KindFormBody || ms[0].Body != "owner_id=99&title=hello+42" {
		t.Errorf("first form mutation: %+v", ms[0])
	}
	if ms[1].Body != "owner_id=42&title=hello+99" {
		t.Errorf("second form mutation: %+v", ms[1])
	}
	// Plain text is not form data.
	ex.RequestBody = "the answer is 42 today"
	if ms := Mutate(ex, "42", "99"); len(ms) != 0 {
		t.Errorf("plain text body: %+v", ms)
	}
	// A recorded non-form content type is respected.
	ex.RequestBody = "owner_id=42"
	ex.RequestHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/plain"},
	}
	if ms := Mutate(ex, "42", "99"); len(ms) != 0 {
		t.Errorf("text/plain body read as form: %+v", ms)
	}
	ex.RequestHeaders[0].Value = "application/x-www-form-urlencoded; charset=utf-8"
	if ms := Mutate(ex, "42", "99"); len(ms) != 1 || ms[0].Body != "owner_id=99" {
		t.Errorf("explicit form content type: %+v", ms)
	}
}

func TestMutateHeader(t *testing.T) {
	ex := models.Exchange{
		Method: "GET",
		URL:    "https://lab.test/api/notes",
		RequestHeaders: []models.HeaderRecord{
			{Name: "x-object-id", Present: true, Value: "42"},
			{Name: "x-tenant-id", Present: true, Value: "tenant-42"},
			{Name: "x-request-id", Present: true, Value: "42"},
			{Name: "x-user-id", Present: true, Value: ""}, // redacted: no value
			{Name: "x-account-id", Present: false, Value: "42"},
		},
	}
	ms := Mutate(ex, "42", "99")
	if len(ms) != 2 {
		t.Fatalf("got %d mutations, want 2: %+v", len(ms), ms)
	}
	if ms[0].Kind != KindHeader || ms[0].Headers["x-object-id"] != "99" ||
		ms[0].URL != ex.URL || ms[0].Body != "" {
		t.Errorf("first header mutation: %+v", ms[0])
	}
	if ms[1].Headers["x-tenant-id"] != "tenant-99" {
		t.Errorf("second header mutation: %+v", ms[1])
	}
	// An ID that would break header framing is never placed.
	if ms := Mutate(ex, "42", "99\r\nX-Evil: 1"); len(ms) != 0 {
		t.Errorf("CRLF other ID in header: %+v", ms)
	}
}

func TestMutateNoOccurrence(t *testing.T) {
	ex := models.Exchange{
		Method:      "POST",
		URL:         "https://lab.test/api/users/7?tab=posts",
		RequestBody: `{"owner_id": "7"}`,
		RequestHeaders: []models.HeaderRecord{
			{Name: "x-object-id", Present: true, Value: "7"},
		},
	}
	if ms := Mutate(ex, "42", "99"); len(ms) != 0 {
		t.Errorf("no occurrence must yield no mutations: %+v", ms)
	}
	if ms := Mutate(ex, "", "99"); len(ms) != 0 {
		t.Errorf("empty owner ID: %+v", ms)
	}
	if ms := Mutate(ex, "7", ""); len(ms) != 0 {
		t.Errorf("empty other ID: %+v", ms)
	}
	if ms := Mutate(ex, "7", "7"); len(ms) != 0 {
		t.Errorf("identical IDs must yield no mutations: %+v", ms)
	}
}

func TestMutateOrderAndDedupe(t *testing.T) {
	ex := models.Exchange{
		Method:      "POST",
		URL:         "https://lab.test/api/users/42?owner=42",
		RequestBody: `{"owner_id": "42"}`,
		RequestHeaders: []models.HeaderRecord{
			{Name: "x-object-id", Present: true, Value: "42"},
			{Name: "x-object-id", Present: true, Value: "42"}, // duplicate record
		},
	}
	ms := Mutate(ex, "42", "99")
	want := []string{KindPath, KindQuery, KindJSONBody, KindHeader}
	got := kinds(ms)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("kinds = %v, want %v (deterministic order, duplicate deduped)", got, want)
	}
	// Deterministic across runs.
	again := Mutate(ex, "42", "99")
	if fmt.Sprintf("%+v", again) != fmt.Sprintf("%+v", ms) {
		t.Errorf("Mutate is not deterministic:\n%+v\n%+v", ms, again)
	}
}

func TestMutateCap(t *testing.T) {
	ids := make([]string, 40)
	for i := range ids {
		ids[i] = `"42"`
	}
	ex := models.Exchange{
		Method:      "POST",
		URL:         "https://lab.test/api/bulk",
		RequestBody: `{"ids": [` + strings.Join(ids, ",") + `]}`,
	}
	ms := Mutate(ex, "42", "99")
	if len(ms) != MaxMutations {
		t.Fatalf("got %d mutations, want cap %d", len(ms), MaxMutations)
	}
	// The cap keeps the first occurrences in document order:
	// the last kept mutation swaps occurrence 32, leaving
	// the tail untouched.
	if n := strings.Count(ms[MaxMutations-1].Body, `"99"`); n != 1 {
		t.Errorf("last kept mutation swaps %d IDs, want 1", n)
	}
	if !strings.HasSuffix(ms[MaxMutations-1].Body, strings.Repeat(`,"42"`, 8)+`]}`) {
		t.Errorf("cap did not keep document order: %s", ms[MaxMutations-1].Body)
	}
}

func TestSwapIDs(t *testing.T) {
	got, changed := SwapIDs("https://42.lab.test/api/users/42?owner=42&next=/users/42#42", "42", "99")
	want := "https://42.lab.test/api/users/99?owner=99&next=/users/99#42"
	if !changed || got != want {
		t.Errorf("SwapIDs = %q, %v; want %q, true", got, changed, want)
	}
	// Repeated path occurrences all swap.
	got, changed = SwapIDs("/api/42/notes/42", "42", "99")
	if !changed || got != "/api/99/notes/99" {
		t.Errorf("SwapIDs repeated = %q, %v", got, changed)
	}
	// No occurrence: unchanged, false.
	raw := "https://lab.test/api/users/7?tab=posts"
	if got, changed := SwapIDs(raw, "42", "99"); changed || got != raw {
		t.Errorf("SwapIDs no match = %q, %v", got, changed)
	}
	if got, changed := SwapIDs(raw, "7", "7"); changed || got != raw {
		t.Errorf("SwapIDs identical IDs = %q, %v", got, changed)
	}
	if got, changed := SwapIDs(raw, "", "99"); changed || got != raw {
		t.Errorf("SwapIDs empty from = %q, %v", got, changed)
	}
	// Boundary: 12 does not match inside 123.
	if got, changed := SwapIDs("/api/users/123", "12", "99"); changed || got != "/api/users/123" {
		t.Errorf("SwapIDs boundary = %q, %v", got, changed)
	}
}
