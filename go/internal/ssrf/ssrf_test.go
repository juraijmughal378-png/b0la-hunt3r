package ssrf

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func exchange(identity, method, rawURL string, status int, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           rawURL,
		Status:        status,
		RequestBody:   body,
	}
}

func onlyEntry(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestEmptyInput(t *testing.T) {
	for _, in := range [][]models.Exchange{nil, {}} {
		entries := Analyze(in)
		if entries == nil || len(entries) != 0 {
			t.Fatalf("Analyze(%v) = %v, want empty non-nil slice", in, entries)
		}
	}
}

func TestMetadataEndpointReferenced(t *testing.T) {
	cases := []struct {
		name string
		ex   models.Exchange
	}{
		{"link-local metadata IP in query", exchange("alice", "GET",
			"https://app.example.com/import?url=http://169.254.169.254/latest/meta-data/", 200, "")},
		{"google metadata host in JSON body", exchange("alice", "POST",
			"https://app.example.com/webhooks", 201,
			`{"callback":"http://metadata.google.internal/computeMetadata/v1/"}`)},
		{"alibaba metadata IP as bare host", exchange("alice", "POST",
			"https://app.example.com/fetch", 200, `{"host":"100.100.100.200"}`)},
		{"integer-encoded metadata IP", exchange("alice", "GET",
			"https://app.example.com/import?url=http://2852039166/latest/", 200, "")},
		{"metadata outranks a refused external serve", exchange("alice", "GET",
			"https://app.example.com/import?url=http://169.254.169.254/", 403, "")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry := onlyEntry(t, Analyze([]models.Exchange{tc.ex}))
			if entry.Verdict != VerdictMetadataEndpointReferenced {
				t.Fatalf("verdict = %q, want %q", entry.Verdict, VerdictMetadataEndpointReferenced)
			}
		})
	}
}

func TestInternalHostReferenced(t *testing.T) {
	values := []string{
		"http://127.0.0.1:8080/admin",
		"http://[::1]/admin",
		"http://10.0.0.5/internal",
		"http://172.16.4.9/internal",
		"http://192.168.1.1/router",
		"http://169.254.10.20/link-local",
		"http://localhost:3000/debug",
		"http://service.local/health",
		"http://db.internal:5432/",
		"http://2130706433/admin",
		"http://0x7f000001/admin",
		"http://0177.0.0.1/admin",
		"http://127.1/admin",
		"//10.1.2.3/share",
		"192.168.0.10:9000/metrics",
	}
	for _, value := range values {
		t.Run(value, func(t *testing.T) {
			entry := onlyEntry(t, Analyze([]models.Exchange{
				exchange("alice", "POST", "https://app.example.com/proxy", 200,
					`{"target":`+quoteJSON(value)+`}`),
			}))
			if entry.Verdict != VerdictInternalHostReferenced {
				t.Fatalf("verdict = %q, want %q", entry.Verdict, VerdictInternalHostReferenced)
			}
		})
	}
}

func quoteJSON(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func TestURLParamServed(t *testing.T) {
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/avatar", 200,
			`{"avatar_url":"https://cdn.example.net/pic.png"}`),
	}))
	if entry.Verdict != VerdictURLParamServed {
		t.Fatalf("verdict = %q, want %q", entry.Verdict, VerdictURLParamServed)
	}
	if entry.Method != "POST" || entry.Endpoint != "https://app.example.com/avatar" ||
		entry.Param != "avatar_url" || entry.Hits != 1 {
		t.Fatalf("entry = %+v", entry)
	}
}

func TestURLParamRefusedOnly4xx(t *testing.T) {
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange("alice", "GET", "https://app.example.com/fetch?url=https://example.net/a", 400, ""),
		exchange("bob", "GET", "https://app.example.com/fetch?url=https://example.org/b", 403, ""),
	}))
	if entry.Verdict != VerdictURLParamRefused {
		t.Fatalf("verdict = %q, want %q", entry.Verdict, VerdictURLParamRefused)
	}
	if entry.Hits != 2 || !reflect.DeepEqual(entry.Statuses, []int{400, 403}) {
		t.Fatalf("entry = %+v", entry)
	}
}

func TestURLParamInconclusive(t *testing.T) {
	for _, status := range []int{301, 500, 0} {
		entry := onlyEntry(t, Analyze([]models.Exchange{
			exchange("alice", "GET", "https://app.example.com/fetch?url=https://example.net/a", status, ""),
		}))
		if entry.Verdict != VerdictURLParamInconclusive {
			t.Fatalf("status %d: verdict = %q, want %q", status, entry.Verdict, VerdictURLParamInconclusive)
		}
	}
}

func TestServedOutranksRefused(t *testing.T) {
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange("alice", "GET", "https://app.example.com/fetch?url=https://example.net/a", 403, ""),
		exchange("alice", "GET", "https://app.example.com/fetch?url=https://example.net/b", 204, ""),
	}))
	if entry.Verdict != VerdictURLParamServed {
		t.Fatalf("verdict = %q, want %q", entry.Verdict, VerdictURLParamServed)
	}
}

func TestDetailNeverContainsValue(t *testing.T) {
	secret := "SECRETTOKENVALUE"
	exchanges := []models.Exchange{
		exchange("alice", "GET",
			"https://app.example.com/import?url=http://169.254.169.254/latest/meta-data/"+secret, 200, ""),
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			`{"target":"http://db.internal/`+secret+`"}`),
		exchange("alice", "POST", "https://app.example.com/avatar", 200,
			`{"avatar_url":"https://cdn.example.net/`+secret+`.png"}`),
		exchange("alice", "GET",
			"https://app.example.com/fetch?url=https://example.net/"+secret, 403, ""),
	}
	entries := Analyze(exchanges)
	if len(entries) != 4 {
		t.Fatalf("got %d entries, want 4: %+v", len(entries), entries)
	}
	for _, entry := range entries {
		detail := entry.Detail()
		for _, forbidden := range []string{
			secret, "169.254.169.254", "db.internal",
			"cdn.example.net", "example.net", "meta-data",
		} {
			if strings.Contains(detail, forbidden) {
				t.Fatalf("Detail() leaks %q: %s", forbidden, detail)
			}
			if strings.Contains(entry.Endpoint, forbidden) && forbidden != "example.net" {
				t.Fatalf("Endpoint leaks %q: %s", forbidden, entry.Endpoint)
			}
		}
		if !strings.Contains(detail, "category") {
			t.Fatalf("Detail() should name the host category: %s", detail)
		}
	}
}

func TestGrouping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("bob", "get", "https://app.example.com/items/42/fetch?url=https://example.net/a", 200, ""),
		exchange("alice", "GET", "https://app.example.com/items/7/fetch?url=https://example.org/b", 403, ""),
		exchange("alice", "GET", "https://app.example.com/items/7/fetch?url=https://example.org/b", 403, ""),
		// Different parameter: separate entry.
		exchange("alice", "GET", "https://app.example.com/items/7/fetch?feed=https://example.org/rss", 200, ""),
		// Different method: separate entry.
		exchange("alice", "POST", "https://app.example.com/items/7/fetch", 200,
			`{"url":"https://example.org/c"}`),
	})
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(entries), entries)
	}
	var grouped Entry
	for _, entry := range entries {
		if entry.Method == "GET" && entry.Param == "url" {
			grouped = entry
		}
	}
	if grouped.Endpoint != "https://app.example.com/items/{id}/fetch" {
		t.Fatalf("endpoint = %q, want templated", grouped.Endpoint)
	}
	if grouped.Hits != 3 ||
		!reflect.DeepEqual(grouped.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(grouped.Statuses, []int{200, 403}) ||
		grouped.Verdict != VerdictURLParamServed {
		t.Fatalf("grouped entry = %+v", grouped)
	}
}

func TestNonURLParamsIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("alice", "GET",
			"https://app.example.com/search?q=hello&page=2&feed=news&import=csv&target=_blank&redirect_uri=/dashboard&url=not-a-url", 200, ""),
		exchange("alice", "POST", "https://app.example.com/profile", 200,
			`{"name":"Alice","website":"example.com","feed":"1.2","count":3}`),
		exchange("alice", "GET", "https://app.example.com/plain", 200, ""),
	})
	if len(entries) != 0 {
		t.Fatalf("got %d entries, want 0: %+v", len(entries), entries)
	}
}

func TestAnyParamWithAbsoluteURL(t *testing.T) {
	// "website" is not destination-shaped, but an absolute
	// URL value qualifies under any parameter name.
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/profile", 200,
			`{"website":"http://10.0.0.9/admin"}`),
	}))
	if entry.Param != "website" || entry.Verdict != VerdictInternalHostReferenced {
		t.Fatalf("entry = %+v", entry)
	}
}

func TestBodyForms(t *testing.T) {
	t.Run("nested JSON and arrays", func(t *testing.T) {
		entries := Analyze([]models.Exchange{
			exchange("alice", "POST", "https://app.example.com/hooks", 201,
				`{"config":{"webhook":"https://hooks.example.net/x"},"image_url":["https://cdn.example.net/a.png","https://cdn.example.net/b.png"]}`),
		})
		if len(entries) != 2 {
			t.Fatalf("got %d entries, want 2: %+v", len(entries), entries)
		}
		for _, entry := range entries {
			if entry.Param == "image_url" && entry.Hits != 2 {
				t.Fatalf("image_url hits = %d, want 2", entry.Hits)
			}
		}
	})
	t.Run("form encoded", func(t *testing.T) {
		entry := onlyEntry(t, Analyze([]models.Exchange{
			exchange("alice", "POST", "https://app.example.com/import", 200,
				"url=http%3A%2F%2F127.0.0.1%3A8080%2Fadmin&name=x"),
		}))
		if entry.Param != "url" || entry.Verdict != VerdictInternalHostReferenced {
			t.Fatalf("entry = %+v", entry)
		}
	})
	t.Run("percent-encoded JSON value", func(t *testing.T) {
		entry := onlyEntry(t, Analyze([]models.Exchange{
			exchange("alice", "POST", "https://app.example.com/import", 200,
				`{"url":"http%3A%2F%2F169.254.169.254%2Flatest%2F"}`),
		}))
		if entry.Verdict != VerdictMetadataEndpointReferenced {
			t.Fatalf("entry = %+v", entry)
		}
	})
}

func TestBareHostDestinationParams(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
	}{
		{`{"host":"redis"}`, VerdictInternalHostReferenced},
		{`{"target":"redis:6379"}`, VerdictInternalHostReferenced},
		{`{"callback":"hooks.example.net/notify"}`, VerdictURLParamServed},
		{`{"profile_image_url":"cdn.example.net/a.png"}`, VerdictURLParamServed},
	}
	for _, tc := range cases {
		entry := onlyEntry(t, Analyze([]models.Exchange{
			exchange("alice", "POST", "https://app.example.com/x", 200, tc.body),
		}))
		if entry.Verdict != tc.verdict {
			t.Fatalf("%s: verdict = %q, want %q", tc.body, entry.Verdict, tc.verdict)
		}
	}
}

func TestDeterministicOrder(t *testing.T) {
	exchanges := []models.Exchange{
		exchange("alice", "GET", "https://app.example.com/b?url=https://example.net/", 403, ""),
		exchange("alice", "GET", "https://app.example.com/a?url=https://example.net/", 200, ""),
		exchange("alice", "GET", "https://app.example.com/c?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET", "https://app.example.com/d?url=http://169.254.169.254/", 200, ""),
	}
	first := Analyze(exchanges)
	// Reversed input must produce identical output.
	reversed := make([]models.Exchange, len(exchanges))
	for i, ex := range exchanges {
		reversed[len(exchanges)-1-i] = ex
	}
	if second := Analyze(reversed); !reflect.DeepEqual(first, second) {
		t.Fatalf("order not deterministic:\n%+v\n%+v", first, second)
	}
	want := []string{
		VerdictMetadataEndpointReferenced,
		VerdictInternalHostReferenced,
		VerdictURLParamServed,
		VerdictURLParamRefused,
	}
	got := make([]string, len(first))
	for i, entry := range first {
		got[i] = entry.Verdict
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("verdict order = %v, want %v", got, want)
	}
}

func TestEndpointStripsQueryAndUserinfo(t *testing.T) {
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange("alice", "GET",
			"https://user:pass@app.example.com/fetch?url=https://example.net/&token=SECRET", 200, ""),
	}))
	if entry.Endpoint != "https://app.example.com/fetch" {
		t.Fatalf("endpoint = %q", entry.Endpoint)
	}
	if strings.Contains(entry.Detail(), "SECRET") || strings.Contains(entry.Detail(), "pass") {
		t.Fatalf("Detail() leaks query/userinfo: %s", entry.Detail())
	}
}
