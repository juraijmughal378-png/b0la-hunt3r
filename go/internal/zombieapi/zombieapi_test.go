package zombieapi

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, ResponseBody: resp}
}

func exHeaders(identity, method, url string, status int, headers []models.HeaderRecord) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, ResponseHeaders: headers}
}

func TestDeprecatedHeaderServed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exHeaders("alice", "GET", "https://api.example.test/v1/users/42", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDeprecatedServed {
		t.Fatalf("entries=%+v", entries)
	}
	if entries[0].Template != "/users/{id}" {
		t.Fatalf("template wrong: %+v", entries[0])
	}
	// Oldest/Newest stay empty: a single version has no
	// old/new pair to report.
}

func TestDeprecatedBodyMarker(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/legacy/report", 200,
			`{"data": {"deprecated": true, "note": "use v2"}}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDeprecatedServed {
		t.Fatalf("entries=%+v", entries)
	}
	// A false marker is not evidence.
	none := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/legacy/report", 200,
			`{"deprecated": false}`),
	})
	if len(none) != 0 {
		t.Fatalf("false marker flagged: %+v", none)
	}
}

func TestSunsetHeaderServed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exHeaders("alice", "GET", "https://api.example.test/v2/orders/7", 200,
			[]models.HeaderRecord{{Name: "Sunset", Present: true, Value: "Sat, 31 Dec 2027 23:59:59 GMT"}}),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDeprecatedServed {
		t.Fatalf("entries=%+v", entries)
	}
	// The Sunset date value must never reach the detail.
	if strings.Contains(entries[0].Detail(), "31 Dec 2027") {
		t.Fatalf("header value leaked: %s", entries[0].Detail())
	}
}

func TestOldVersionStillServed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/invoices/1", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v3/invoices/1", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed {
		t.Fatalf("entries=%+v", entries)
	}
	if entries[0].Oldest != "v1" || entries[0].Newest != "v3" {
		t.Fatalf("oldest/newest wrong: %+v", entries[0])
	}
}

func TestOldVersionNotServedIsNotZombie(t *testing.T) {
	// Old version only ever refused: not still-served.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/invoices/1", 404, "{}"),
		ex("alice", "GET", "https://api.example.test/v3/invoices/1", 200, "{}"),
	})
	if len(entries) != 0 {
		t.Fatalf("refused old version flagged: %+v", entries)
	}
	// Single version is not drift and not a zombie.
	single := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/invoices/1", 200, "{}"),
	})
	if len(single) != 0 {
		t.Fatalf("single version flagged: %+v", single)
	}
}

func TestLegacyBelowV1(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/legacy/invoices/1", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/invoices/1", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Oldest != "legacy" {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestNonProdHostSprawl(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v2/widgets", 200, "{}"),
		ex("alice", "GET", "https://staging.api.example.test/v2/widgets", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictNonProdHost {
		t.Fatalf("entries=%+v", entries)
	}
	if entries[0].NonProdHost != "staging.api.example.test" || entries[0].ProdHost != "api.example.test" {
		t.Fatalf("hosts wrong: %+v", entries[0])
	}
	// The .test TLD is not a non-production marker.
	onlyProd := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v2/widgets", 200, "{}"),
		ex("alice", "GET", "https://api.example.com/v2/widgets", 200, "{}"),
	})
	if len(onlyProd) != 0 {
		t.Fatalf(".test TLD flagged as non-prod: %+v", onlyProd)
	}
	// Hyphen-affixed staging counts.
	hyphen := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v2/widgets", 200, "{}"),
		ex("alice", "GET", "https://api-staging.example.test/v2/widgets", 200, "{}"),
	})
	if len(hyphen) != 1 || hyphen[0].Verdict != VerdictNonProdHost {
		t.Fatalf("entries=%+v", hyphen)
	}
}

func TestVerdictPrecedence(t *testing.T) {
	// Deprecation evidence outranks old-version and host sprawl.
	entries := Analyze([]models.Exchange{
		exHeaders("alice", "GET", "https://api.example.test/v1/widgets", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		ex("alice", "GET", "https://api.example.test/v2/widgets", 200, "{}"),
		ex("alice", "GET", "https://staging.api.example.test/v2/widgets", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDeprecatedServed {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestSortingAndUnversionedExcluded(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/zebra", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/zebra", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v1/alpha", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/alpha", 200, "{}"),
		// Unversioned alongside v2: no versioned pair, no flag.
		ex("alice", "GET", "https://api.example.test/items", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/items", 200, "{}"),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	if entries[0].Template != "/alpha" || entries[1].Template != "/zebra" {
		t.Fatalf("order wrong: %+v", entries)
	}
}

func TestDetailNeverLeaksBody(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/secret/9", 200,
			`{"deprecated": true, "token": "canary-secret-value"}`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	d := entries[0].Detail()
	if strings.Contains(d, "canary-secret-value") {
		t.Fatalf("body value leaked: %s", d)
	}
}

func TestLowTrafficCanaryNote(t *testing.T) {
	// 60 exchanges, one deprecated hit: low-traffic.
	many := make([]models.Exchange, 0, 60)
	for i := 0; i < 59; i++ {
		many = append(many, ex("alice", "GET", "https://api.example.test/v2/users/1", 200, `{}`))
	}
	many = append(many, exHeaders("alice", "GET", "https://api.example.test/v1/legacy/report", 200,
		[]models.HeaderRecord{{Name: "Deprecation", Present: true}}))
	entries := Analyze(many)
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	if !entries[0].LowTraffic {
		t.Fatalf("single hit in 60 exchanges not low-traffic: %+v", entries[0])
	}
	if !strings.Contains(entries[0].Detail(), "canary") {
		t.Fatalf("detail lacks canary note: %s", entries[0].Detail())
	}
	// Same single hit in a 10-exchange recording: too
	// small to judge, no note.
	few := []models.Exchange{
		exHeaders("alice", "GET", "https://api.example.test/v1/legacy/report", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
	}
	for i := 0; i < 9; i++ {
		few = append(few, ex("alice", "GET", "https://api.example.test/v2/users/1", 200, `{}`))
	}
	entries = Analyze(few)
	if len(entries) != 1 || entries[0].LowTraffic {
		t.Fatalf("small-recording entries=%+v", entries)
	}
	// Two hits in a large recording: not low-traffic.
	two := make([]models.Exchange, 0, 60)
	for i := 0; i < 58; i++ {
		two = append(two, ex("alice", "GET", "https://api.example.test/v2/users/1", 200, `{}`))
	}
	two = append(two,
		exHeaders("alice", "GET", "https://api.example.test/v1/legacy/report", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
		exHeaders("bob", "GET", "https://api.example.test/v1/legacy/report", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
	)
	entries = Analyze(two)
	if len(entries) != 1 || entries[0].LowTraffic {
		t.Fatalf("two-hit entries=%+v", entries)
	}
}
