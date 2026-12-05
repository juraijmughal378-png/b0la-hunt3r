package sessionvalues

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Mirrors tests/test_sessionvalues.py case for case.

func exchange(body, url, method, requestBody string, status int) models.Exchange {
	return models.Exchange{
		IdentityLabel: "alice",
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   requestBody,
		ResponseBody:  body,
	}
}

func getExchange(body string) models.Exchange {
	return exchange(body, "http://127.0.0.1:3000/form", "GET", "", 200)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// --- field-name matching ---------------------------------------------

func TestSessionFieldMatchingAcceptsCSRFFamily(t *testing.T) {
	for _, name := range []string{
		"csrf_token", "_csrf", "XSRF-TOKEN", "csrfToken",
		"authenticity_token", "__RequestVerificationToken",
		"nonce", "form_token", "session_token", "antiCsrf",
	} {
		if !IsSessionField(name) {
			t.Fatalf("IsSessionField(%q) = false, want true", name)
		}
	}
}

func TestSessionFieldMatchingRejectsUnrelatedNames(t *testing.T) {
	for _, name := range []string{
		"token", "access_token", "Authorization", "author",
		"password", "username", "monkey",
	} {
		if IsSessionField(name) {
			t.Fatalf("IsSessionField(%q) = true, want false", name)
		}
	}
	// "csrfish" contains "csrf" and DOES match by design (substring
	// marker).
	if !IsSessionField("csrfish") {
		t.Fatal("IsSessionField(csrfish) = false, want true (substring marker)")
	}
}

// --- extraction ------------------------------------------------------

func TestExtractsFromJSONResponseIncludingNested(t *testing.T) {
	store := NewSessionValueStore()
	body := mustJSON(t, map[string]any{
		"data": map[string]any{"csrf_token": "abc123", "name": "x"},
		"meta": map[string]any{"nonce": 42},
	})
	learned := store.Learn([]models.Exchange{getExchange(body)})
	if got := store.ValueOf("csrf_token"); got != "abc123" {
		t.Fatalf("csrf_token = %q, want abc123", got)
	}
	if got := store.ValueOf("nonce"); got != "42" {
		t.Fatalf("nonce = %q, want 42 (ints travel as strings)", got)
	}
	names := map[string]bool{}
	for _, v := range learned {
		names[v.Name] = true
		if len(v.SourceEndpoint) < 4 || v.SourceEndpoint[:4] != "GET " {
			t.Fatalf("source_endpoint = %q, want GET ...", v.SourceEndpoint)
		}
	}
	if !names["csrf_token"] || !names["nonce"] || len(names) != 2 {
		t.Fatalf("learned names = %v, want {csrf_token nonce}", names)
	}
}

func TestExtractsFromHTMLHiddenInputAndMetaTag(t *testing.T) {
	html := `<html><head><meta name="csrf-token" content="meta-value"></head>` +
		`<body><form><input type="hidden" name="_csrf" value="form-value">` +
		`<input type="text" name="title" value="hello"></form></body></html>`
	values := ExtractSessionValues([]models.Exchange{getExchange(html)})
	byName := map[string]string{}
	for _, v := range values {
		byName[v.Name] = v.Value
	}
	want := map[string]string{"csrf-token": "meta-value", "_csrf": "form-value"}
	if len(byName) != len(want) {
		t.Fatalf("byName = %v, want %v", byName, want)
	}
	for k, v := range want {
		if byName[k] != v {
			t.Fatalf("byName[%q] = %q, want %q", k, byName[k], v)
		}
	}
}

func TestLatestValueWinsAndObserveReportsOnlyChanges(t *testing.T) {
	store := NewSessionValueStore()
	first := getExchange(mustJSON(t, map[string]any{"csrf_token": "one"}))
	rotated := getExchange(mustJSON(t, map[string]any{"csrf_token": "two"}))
	values := func(vs []models.SessionValue) []string {
		out := []string{}
		for _, v := range vs {
			out = append(out, v.Value)
		}
		return out
	}
	if got := values(store.Observe(first)); len(got) != 1 || got[0] != "one" {
		t.Fatalf("first observe = %v, want [one]", got)
	}
	if got := store.Observe(first); len(got) != 0 {
		t.Fatalf("unchanged re-observe = %v, want []", got)
	}
	if got := values(store.Observe(rotated)); len(got) != 1 || got[0] != "two" {
		t.Fatalf("rotated observe = %v, want [two]", got)
	}
	if got := store.ValueOf("csrf_token"); got != "two" {
		t.Fatalf("csrf_token = %q, want two", got)
	}
}

func TestExtractIgnoresNonScalarAndAuthFields(t *testing.T) {
	store := NewSessionValueStore()
	body := mustJSON(t, map[string]any{
		"csrf_token":   map[string]any{"nested": "object"},
		"access_token": "bearer-material",
		"nonce":        nil,
	})
	store.Learn([]models.Exchange{getExchange(body)})
	if got := store.All(); len(got) != 0 {
		t.Fatalf("all = %+v, want []", got)
	}
}

// --- substitution ----------------------------------------------------

func storeWithCSRF(t *testing.T, value string) *SessionValueStore {
	t.Helper()
	store := NewSessionValueStore()
	store.Learn([]models.Exchange{
		getExchange(mustJSON(t, map[string]any{"csrf_token": value})),
	})
	return store
}

func TestSubstituteRefreshesJSONBodyByName(t *testing.T) {
	store := storeWithCSRF(t, "fresh-token")
	original := exchange("", "http://127.0.0.1:3000/form", "POST",
		mustJSON(t, map[string]any{"csrf_token": "stale", "comment": "hi"}), 200)
	refreshed := store.Substitute(original)
	var got map[string]any
	if err := json.Unmarshal([]byte(refreshed.RequestBody), &got); err != nil {
		t.Fatal(err)
	}
	if got["csrf_token"] != "fresh-token" || got["comment"] != "hi" {
		t.Fatalf("refreshed body = %v", got)
	}
	// The recorded original is never mutated.
	var orig map[string]any
	if err := json.Unmarshal([]byte(original.RequestBody), &orig); err != nil {
		t.Fatal(err)
	}
	if orig["csrf_token"] != "stale" {
		t.Fatalf("original body mutated: %v", orig)
	}
}

func TestSubstituteRefreshesFormEncodedBodyAndQuery(t *testing.T) {
	store := storeWithCSRF(t, "fresh-token")
	original := exchange("", "http://127.0.0.1:3000/submit?csrf_token=stale&next=/home",
		"POST", "csrf_token=stale&comment=hi", 200)
	refreshed := store.Substitute(original)
	wantURL := "http://127.0.0.1:3000/submit?csrf_token=fresh-token&next=%2Fhome"
	if refreshed.URL != wantURL {
		t.Fatalf("url = %q, want %q", refreshed.URL, wantURL)
	}
	if refreshed.RequestBody != "csrf_token=fresh-token&comment=hi" {
		t.Fatalf("body = %q", refreshed.RequestBody)
	}
}

func TestSubstituteMatchesNameVariants(t *testing.T) {
	store := storeWithCSRF(t, "fresh-token")
	original := exchange("", "http://127.0.0.1:3000/form", "POST",
		mustJSON(t, map[string]any{"CSRF-Token": "stale"}), 200)
	refreshed := store.Substitute(original)
	var got map[string]any
	if err := json.Unmarshal([]byte(refreshed.RequestBody), &got); err != nil {
		t.Fatal(err)
	}
	if got["CSRF-Token"] != "fresh-token" {
		t.Fatalf("refreshed body = %v", got)
	}
}

func TestSubstituteWithEmptyStoreChangesNothing(t *testing.T) {
	store := NewSessionValueStore()
	original := exchange("", "http://127.0.0.1:3000/x?csrf_token=stale", "POST",
		mustJSON(t, map[string]any{"csrf_token": "stale"}), 200)
	refreshed := store.Substitute(original)
	if refreshed.URL != original.URL {
		t.Fatalf("url changed: %q vs %q", refreshed.URL, original.URL)
	}
	if refreshed.RequestBody != original.RequestBody {
		t.Fatalf("body changed: %q vs %q", refreshed.RequestBody, original.RequestBody)
	}
}

func TestSubstituteLeavesUnknownFieldsAndPlainBodiesAlone(t *testing.T) {
	store := storeWithCSRF(t, "fresh-token")
	original := exchange("", "http://127.0.0.1:3000/form", "POST",
		mustJSON(t, map[string]any{"other_token": "keep-me"}), 200)
	if got := store.Substitute(original).RequestBody; got != original.RequestBody {
		t.Fatalf("body = %q, want unchanged", got)
	}
	plain := exchange("", "http://127.0.0.1:3000/form", "POST", "not a form, just text", 200)
	if got := store.Substitute(plain).RequestBody; got != "not a form, just text" {
		t.Fatalf("plain body = %q, want unchanged", got)
	}
}

func TestSubstitutePreservesExchangeMetadata(t *testing.T) {
	store := storeWithCSRF(t, "fresh-token")
	original := exchange("", "http://127.0.0.1:3000/form", "PUT", "{}", 403)
	refreshed := store.Substitute(original)
	if refreshed.IdentityLabel != "alice" {
		t.Fatalf("identity_label = %q, want alice", refreshed.IdentityLabel)
	}
	if refreshed.Method != "PUT" {
		t.Fatalf("method = %q, want PUT", refreshed.Method)
	}
	if refreshed.Status != 403 {
		t.Fatalf("status = %d, want 403", refreshed.Status)
	}
}
