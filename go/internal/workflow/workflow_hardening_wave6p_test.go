package workflow

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 6P: deterministic method-override
// precedence, lookalike methods, id=value objects, host
// spelling, and hand-built Detail comma forging.

func TestWave6POverridePrecedenceDeterministic(t *testing.T) {
	// Competing spellings resolve the same way every run:
	// _method outranks method_override, and case-variant
	// keys are tried in sorted order ("_METHOD" < "_method").
	for i := 0; i < 50; i++ {
		got := effectiveMethod(ex("alice", "GET",
			"http://lab/orders/1001/cancel?_method=DELETE&method_override=GET", 200))
		if got != "DELETE" {
			t.Fatalf("run %d: effective=%q, want DELETE", i, got)
		}
		got = effectiveMethod(ex("alice", "GET",
			"http://lab/orders/1001/cancel?_method=DELETE&_METHOD=POST", 200))
		if got != "POST" {
			t.Fatalf("run %d: case-variant effective=%q, want POST (sorted keys)", i, got)
		}
	}
	// A junk/safe query override does not block a real
	// header override, nor a junk first header the next.
	junkQuery := ex("alice", "GET", "http://lab/orders/1001/cancel?_method=GET", 200)
	junkQuery.RequestHeaders = []models.HeaderRecord{
		{Name: "X-HTTP-Method-Override", Present: true, Value: "FAKE"},
		{Name: "X-Method-Override", Present: true, Value: "DELETE"},
	}
	if got := effectiveMethod(junkQuery); got != "DELETE" {
		t.Fatalf("header behind junk: effective=%q, want DELETE", got)
	}
	entries := Analyze([]models.Exchange{junkQuery})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Fatalf("junk-query entries=%+v", entries)
	}
}

func TestWave6PLookalikeMethods(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "ＰＯＳＴ", "http://lab/orders/1001/cancel", 200),
		ex("bob", "GET", "http://lab/orders/1001/cancel?_method=ＤＥＬＥＴＥ", 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossServed ||
		entries[0].CrossObjects != 1 {
		t.Fatalf("lookalike-method entries=%+v", entries)
	}
}

func TestWave6PIDValueObjects(t *testing.T) {
	for _, seg := range []string{"id=1001", "order_id=1001", "userId=1001", "order-uuid=1001"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/orders/"+seg+"/cancel", 200),
			ex("bob", "POST", "http://lab/orders/"+seg+"/cancel", 200),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossServed ||
			entries[0].DistinctObjects != 1 ||
			strings.Contains(entries[0].Template+entries[0].Detail(), "1001") {
			t.Errorf("%s: entries=%+v", seg, entries)
		}
	}
	// A word merely ending in "id" names no object.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/valid=1001/cancel", 200),
		ex("bob", "POST", "http://lab/orders/valid=1001/cancel", 200),
	})
	if len(entries) != 1 || entries[0].DistinctObjects != 0 ||
		entries[0].Verdict != VerdictServed {
		t.Fatalf("valid= entries=%+v", entries)
	}
}

func TestWave6PHostSpellingGroups(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://example.test../orders/1001/cancel", 200),
		ex("bob", "POST", "http://example..test/orders/1001/cancel", 200),
	})
	if len(entries) != 1 || entries[0].Host != "example.test" ||
		entries[0].Verdict != VerdictCrossServed {
		t.Fatalf("host-spelling entries=%+v", entries)
	}
}

func TestWave6PDetailCommaForging(t *testing.T) {
	d := Entry{
		Template: "/x/cancel", Transitions: []string{"cancel,refund"},
		ServedBy: []string{"alice,bob"},
	}.Detail()
	if strings.Contains(d, "cancel,refund") || strings.Contains(d, "alice,bob") ||
		!strings.Contains(d, "cancel refund") || !strings.Contains(d, "alice bob") {
		t.Fatalf("comma-forged detail=%q", d)
	}
}
