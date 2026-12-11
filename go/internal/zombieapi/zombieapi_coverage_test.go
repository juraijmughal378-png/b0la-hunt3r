package zombieapi

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the branches the main suite does
// not reach: nested deprecation markers, unparseable
// URLs, minor versions, host ports, and the sort order
// across all three verdicts.

func TestDeprecatedNestedArrayAndObject(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/nested", 200,
			`{"items": [{"meta": {"deprecated": true}}]}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictDeprecatedServed {
		t.Fatalf("nested array marker missed: %+v", entries)
	}
	// "deprecated" as a string value is not evidence.
	none := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/nested", 200,
			`{"deprecated": "yes"}`),
	})
	if len(none) != 0 {
		t.Fatalf("string marker flagged: %+v", none)
	}
	// Non-JSON bodies carry no evidence.
	plain := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/nested", 200,
			`deprecated: true`),
	})
	if len(plain) != 0 {
		t.Fatalf("plain-text marker flagged: %+v", plain)
	}
}

func TestMinorVersionsOrder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v2.7/things/1", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/things/1", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Oldest != "v2" || entries[0].Newest != "v2.7" {
		t.Fatalf("minor version order wrong: %+v", entries)
	}
}

func TestNonProdHostWithPort(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test:8080/v2/widgets", 200, "{}"),
		ex("alice", "GET", "https://staging.api.example.test:8080/v2/widgets", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictNonProdHost {
		t.Fatalf("entries=%+v", entries)
	}
	if entries[0].NonProdHost != "staging.api.example.test:8080" {
		t.Fatalf("port host wrong: %+v", entries[0])
	}
}

func TestUnparseableURLIsIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "://bad-url", Status: 200},
	})
	if len(entries) != 0 {
		t.Fatalf("unparseable URL flagged: %+v", entries)
	}
}

func TestSortOrderAcrossVerdicts(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v2/hosted", 200, "{}"),
		ex("alice", "GET", "https://staging.api.example.test/v2/hosted", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v1/old", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v3/old", 200, "{}"),
		exHeaders("alice", "GET", "https://api.example.test/v1/dead", 200,
			[]models.HeaderRecord{{Name: "Deprecation", Present: true}}),
	})
	if len(entries) != 3 {
		t.Fatalf("entries=%+v", entries)
	}
	want := []string{VerdictDeprecatedServed, VerdictOldVersionServed, VerdictNonProdHost}
	for i, w := range want {
		if entries[i].Verdict != w {
			t.Fatalf("order[%d]=%s want %s: %+v", i, entries[i].Verdict, w, entries)
		}
	}
}

func TestOldVersionDetailText(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/invoices/1", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v3/invoices/1", 200, "{}"),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	d := entries[0].Detail()
	if !strings.Contains(d, "v1") || !strings.Contains(d, "v3") ||
		!strings.Contains(d, "retire the old version") {
		t.Fatalf("detail wrong: %s", d)
	}
}
