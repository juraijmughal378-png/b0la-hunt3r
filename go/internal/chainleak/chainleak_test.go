package chainleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const aliceVehicle = "209f5b8b-b06b-4434-8a64-2b7060612186"

func ex(identity, method, url string, status int, req, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status, RequestBody: req, ResponseBody: resp}
}

func TestServedChain(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle+"/location", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Fatalf("want one served chain, got %+v", entries)
	}
	e := entries[0]
	if e.SourceIdentity != "alice" || e.UsingIdentity != "bob" || e.Field != "uuid" || e.Template != "/vehicle/{id}/location" {
		t.Fatalf("wrong entry: %+v", e)
	}
	if strings.Contains(e.Detail(), aliceVehicle) {
		t.Fatal("detail must never print the identifier value")
	}
}

func TestRefusedChain(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders", 200, "", `[{"order_id":123456}]`),
		ex("bob", "GET", "http://lab/orders/123456", 403, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictRefused || entries[0].Refused != 1 {
		t.Fatalf("want refused chain, got %+v", entries)
	}
}

func TestOwnDisclosureIsNotAChain(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 200, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("alice", "GET", "http://lab/vehicle/"+aliceVehicle+"/location", 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("own use must not chain, got %+v", entries)
	}
}

func TestSharedDisclosureIsNotAChain(t *testing.T) {
	// Both identities were disclosed the value in their own
	// responses (public object) before bob uses it.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/posts", 200, "", `[{"id":987654}]`),
		ex("bob", "GET", "http://lab/posts", 200, "", `[{"id":987654}]`),
		ex("bob", "GET", "http://lab/posts/987654", 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("shared disclosure must not chain, got %+v", entries)
	}
}

func TestSmallValuesIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/items", 200, "", `[{"id":42}]`),
		ex("bob", "GET", "http://lab/items/42", 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("small catalogue IDs must be ignored, got %+v", entries)
	}
}

func TestRequestBodyUse(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/wallets", 200, "", `{"walletId":"wallet-abcdef-123"}`),
		ex("bob", "POST", "http://lab/transfer", 200, `{"walletId":"wallet-abcdef-123","amount":5}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed || entries[0].Field != "walletId" {
		t.Fatalf("want body chain, got %+v", entries)
	}
}

func TestQueryUseAndInconclusive(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/docs", 200, "", `[{"doc_id":"document-xyz-99"}]`),
		ex("bob", "GET", "http://lab/export?doc=document-xyz-99", 500, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInconclusive {
		t.Fatalf("want inconclusive query chain, got %+v", entries)
	}
}

func TestNon2xxDisclosureDoesNotCount(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/vehicles", 403, "", `[{"uuid":"`+aliceVehicle+`"}]`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("refused response must not disclose, got %+v", entries)
	}
}

func TestNestedDisclosureAndAggregation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/me", 200, "", `{"vehicle":{"uuid":"`+aliceVehicle+`"}}`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 200, "", `{}`),
		ex("bob", "GET", "http://lab/vehicle/"+aliceVehicle, 404, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Uses != 2 || entries[0].Served != 1 || entries[0].Refused != 1 || entries[0].Verdict != VerdictServed {
		t.Fatalf("want aggregated served chain, got %+v", entries)
	}
}

func TestEmptyAndMalformed(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("empty input: %+v", got)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/x", 200, "not json", "also not json"),
		ex("bob", "GET", "http://lab/x/123456", 200, "", ""),
	})
	if len(entries) != 0 {
		t.Fatalf("malformed bodies must not chain, got %+v", entries)
	}
}

func TestOpaqueIDSegmentCollapsedInTemplate(t *testing.T) {
	// crAPI community post IDs are opaque alphanumeric strings;
	// the template must collapse them or the report would print
	// the identifier value it promises never to list.
	postID := "8TtiAwEjEjmHezjhtcVrSX"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/posts", 200, "", `[{"id":"`+postID+`"}]`),
		ex("bob", "GET", "http://lab/posts/"+postID, 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Template != "/posts/{id}" {
		t.Fatalf("opaque ID must collapse, got %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), postID) {
		t.Fatal("detail must never print the identifier value")
	}
}
