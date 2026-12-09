package workflow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status}
}

func TestCrossIdentityServed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/orders/1001/cancel", 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossServed || entries[0].CrossObjects != 1 {
		t.Fatalf("want cross-identity served, got %+v", entries)
	}
	if entries[0].Template != "/orders/{id}/cancel" {
		t.Fatalf("wrong template: %+v", entries[0])
	}
}

func TestServedSingleIdentity(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/cancel", 200),
		ex("bob", "POST", "http://lab/orders/1002/cancel", 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed || entries[0].DistinctObjects != 2 || entries[0].CrossObjects != 0 {
		t.Fatalf("want served, got %+v", entries)
	}
}

func TestRefusedOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/invoices/55/refund", 403),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictRefusedOnly || entries[0].Refused != 1 {
		t.Fatalf("want refused only, got %+v", entries)
	}
}

func TestGetTransitionIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders/1001/cancel", 200),
	})
	if len(entries) != 0 {
		t.Fatalf("GET is not state-changing, got %+v", entries)
	}
}

func TestNonTransitionPostIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders", 201),
		ex("alice", "POST", "http://lab/orders/1001/items", 201),
	})
	if len(entries) != 0 {
		t.Fatalf("plain creates must be ignored, got %+v", entries)
	}
}

func TestHyphenatedTransition(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/users/7/force-verify", 200),
	})
	if len(entries) != 1 || entries[0].Transitions[0] != "verify" {
		t.Fatalf("want hyphenated verify, got %+v", entries)
	}
}

func TestRefusedCrossDoesNotCountAsCrossed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/orders/1001/approve", 200),
		ex("bob", "POST", "http://lab/orders/1001/approve", 403),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed || entries[0].CrossObjects != 0 {
		t.Fatalf("refused cross must not cross, got %+v", entries)
	}
}

func TestUUIDObjectAndSorting(t *testing.T) {
	uuid := "209f5b8b-b06b-4434-8a64-2b7060612186"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/vehicles/"+uuid+"/activate", 200),
		ex("alice", "POST", "http://lab/orders/1/cancel", 200),
		ex("bob", "POST", "http://lab/orders/1/cancel", 200),
	})
	if len(entries) != 2 || entries[0].Verdict != VerdictCrossServed {
		t.Fatalf("cross verdict must sort first, got %+v", entries)
	}
}

func TestEmpty(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("empty input: %+v", got)
	}
}
