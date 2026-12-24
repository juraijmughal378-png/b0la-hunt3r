package main

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func boundDecision() oracle.Decision {
	return oracle.Decision{
		Verdict: oracle.Confirmed, Reportable: true,
		OwnerLabel: "alice", AccessedAs: "bob",
		Class: oracle.ClassObjectRead, Rule: oracle.RulePrivateValue,
		Field:      "email",
		MarkerHash: oracle.ProofValueHash("alice-private-value-123"),
	}
}

func TestConfirmTwiceBoundReadPath(t *testing.T) {
	d := boundDecision()
	same := confirmTwiceBound(d, d,
		models.Exchange{Method: "GET", URL: "https://api.example.test/items/42?utm_source=x"},
		models.Exchange{Method: "GET", URL: "https://API.example.test:443/items/42"})
	if !same.Reportable || same.Verdict != oracle.Confirmed {
		t.Fatalf("same object must reproduce: %+v", same)
	}
	other := confirmTwiceBound(d, d,
		models.Exchange{Method: "GET", URL: "https://api.example.test/items/42"},
		models.Exchange{Method: "GET", URL: "https://api.example.test/items/43"})
	if other.Reportable || other.Verdict != oracle.Inconclusive {
		t.Fatalf("different object must not reproduce: %+v", other)
	}
	if strings.Contains(other.Reason, "items/42") || strings.Contains(other.Reason, "items/43") {
		t.Fatalf("reason leaks object ID: %q", other.Reason)
	}
}
