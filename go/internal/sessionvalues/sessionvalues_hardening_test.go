package sessionvalues

import (
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 13 (2026-12-16).

func hard13Observe(body string) []models.SessionValue {
	return ExtractSessionValues([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/form", ResponseBody: body}})
}

// Only real input/meta elements teach values: comments,
// templates, script strings and title lookalikes are inert;
// duplicate attributes keep the first; unquoted and
// entity-encoded values decode as a browser reads them.
func TestHardeningHTMLExtractionAsBrowser(t *testing.T) {
	inert := []string{
		`<!-- <input name="csrf_token" value="FAKE"> -->`,
		`<template><input name="csrf_token" value="FAKE"></template>`,
		`<script>var s='<input name="csrf_token" value="FAKE">';</script>`,
		`<input title="name='csrf_token' value='FAKE'">`,
		`<input data-name="csrf_token" data-value="FAKE">`,
	}
	for _, body := range inert {
		if got := hard13Observe(body); len(got) != 0 {
			t.Fatalf("body %s taught %+v", body, got)
		}
	}
	got := hard13Observe(`<input name="csrf_token" name="other" value="first" value="second">`)
	if len(got) != 1 || got[0].Value != "first" {
		t.Fatalf("duplicate attrs = %+v, want first value", got)
	}
	got = hard13Observe(`<input name=csrf_token value=abc123>`)
	if len(got) != 1 || got[0].Value != "abc123" {
		t.Fatalf("unquoted attrs = %+v", got)
	}
	got = hard13Observe(`<input name="csrf_token" value="a&amp;b&#43;c">`)
	if len(got) != 1 || got[0].Value != "a&b+c" {
		t.Fatalf("entity value = %+v, want decoded a&b+c", got)
	}
}

// An empty placeholder never overwrites a learned value, an
// oversized value is not learned, a BOM-prefixed JSON body
// still parses, and common framework field names count.
func TestHardeningEmptyHugeBOMAndNames(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(models.Exchange{Method: "GET", URL: "https://app.example.test/f",
		ResponseBody: `<input name="csrf_token" value="good">`})
	store.Observe(models.Exchange{Method: "GET", URL: "https://app.example.test/f",
		ResponseBody: `<input name="csrf_token" value="">`})
	if got := store.ValueOf("csrf_token"); got != "good" {
		t.Fatalf("empty placeholder overwrote value: %q", got)
	}
	if got := hard13Observe(`<input name="csrf_token" value="` +
		strings.Repeat("x", 20000) + `">`); len(got) != 0 {
		t.Fatalf("oversized value learned: %d values", len(got))
	}
	got := hard13Observe("\ufeff" + `{"csrf_token":"bomtok"}`)
	if len(got) != 1 || got[0].Value != "bomtok" {
		t.Fatalf("BOM JSON = %+v", got)
	}
	for _, name := range []string{
		"__RequestVerificationToken", "anti-forgery-token",
		"__VIEWSTATE", "form_key", "authenticity_token",
	} {
		if !IsSessionField(name) {
			t.Fatalf("IsSessionField(%q) = false", name)
		}
	}
	if IsSessionField("token") || IsSessionField("access_token") {
		t.Fatalf("bare/auth token must stay identity material")
	}
}

// A numeric session field keeps its JSON type on refresh
// when the learned value is an integer.
func TestHardeningNumericTypePreserved(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(models.Exchange{Method: "GET", URL: "https://app.example.test/f",
		ResponseBody: `{"csrf_nonce": 222}`})
	out := store.Substitute(models.Exchange{Method: "POST",
		URL: "https://app.example.test/x", RequestBody: `{"csrf_nonce": 111}`})
	if !strings.Contains(out.RequestBody, "222") ||
		strings.Contains(out.RequestBody, `"222"`) {
		t.Fatalf("numeric field rewritten as string: %s", out.RequestBody)
	}
}

// Concurrent observe/substitute is race-free.
func TestHardeningConcurrentUse(t *testing.T) {
	store := NewSessionValueStore()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				store.Observe(models.Exchange{Method: "GET",
					URL:          "https://app.example.test/f",
					ResponseBody: `{"csrf_token":"tok"}`})
				_ = store.Substitute(models.Exchange{Method: "POST",
					URL:         "https://app.example.test/x?csrf_token=old",
					RequestBody: `{"csrf_token":"old"}`})
				_ = store.All()
			}
		}()
	}
	wg.Wait()
}
