package gqlpaths

// Lane H 2026-12-31: digit-suffix write verbs in their
// lowercase spelling (delete2fa, update2fa) were planned
// as direct reads and rendered into the aliased read
// query, although delete2FA was already a delete. The
// verb boundary required an uppercase letter after the
// digit. Failing-first; read controls pin the noun/past-
// tense shapes that must stay reads.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

func TestLaneH20261231DigitLowercaseWriteVerbs(t *testing.T) {
	for _, field := range []string{
		"delete2fa", "update2fa", "cancel2fa", "revoke2fa",
		"purge2fa", "wipe2fa", "archive2fa", "truncate2fa",
		"logout2fa", "flush2fa", "userDelete2fa",
		"userUpdate2fa", "softDelete2fa",
	} {
		probes := Plan([]graphql.Entry{{
			Operation: "query", RootField: field,
			Endpoint: "/graphql", Verdict: graphql.VerdictServed,
			Served: 1, IDVariables: []string{"id"},
		}})
		if len(probes) != 1 || !probes[0].StateChanging {
			t.Errorf("%s planned as a read: %+v", field, probes)
			continue
		}
		// And it must never render into the aliased
		// read query.
		q, _, err := AliasedReadQuery(probes)
		if err == nil && strings.Contains(q, field) {
			t.Errorf("%s rendered into aliased read query: %q", field, q)
		}
	}
	// Read controls: past-tense/noun shapes and plain
	// reads stay direct reads, digit suffix or not.
	for _, field := range []string{
		"deleted2fa", "updatedAt", "settings", "address",
		"user", "invoice", "createdAt", "cancelledInvoices",
	} {
		probes := Plan([]graphql.Entry{{
			Operation: "query", RootField: field,
			Endpoint: "/graphql", Verdict: graphql.VerdictServed,
			Served: 1, IDVariables: []string{"id"},
		}})
		if len(probes) != 1 || probes[0].StateChanging ||
			probes[0].Kind != KindDirect {
			t.Errorf("%s no longer a direct read: %+v", field, probes)
		}
	}
}

// A refused-only path stays on the plan at the lowest
// priority with its refused signal intact, and merging a
// refused row with a cross row keeps the louder signal —
// refused evidence never upgrades or downgrades a plan
// row silently.
func TestLaneH20261231RefusedRowPlanHonesty(t *testing.T) {
	probes := Plan([]graphql.Entry{{
		Operation: "query", RootField: "user",
		Endpoint: "/graphql", Verdict: graphql.VerdictRefusedOnly,
		Refused: 2, IDVariables: []string{"id"},
	}})
	if len(probes) != 1 || probes[0].Signal != graphql.VerdictRefusedOnly ||
		probes[0].Priority < 80 || probes[0].StateChanging {
		t.Fatalf("refused-only plan row dishonest: %+v", probes)
	}
	merged := Plan([]graphql.Entry{
		{Operation: "query", RootField: "user", Endpoint: "/graphql",
			Verdict: graphql.VerdictRefusedOnly, Refused: 2,
			IDVariables: []string{"id"}},
		{Operation: "query", RootField: "user", Endpoint: "/graphql",
			Verdict: graphql.VerdictCrossIDServed, Served: 2,
			CrossIDValues: 1, IDVariables: []string{"id"}},
	})
	if len(merged) != 1 || merged[0].Signal != graphql.VerdictCrossIDServed {
		t.Fatalf("refused+cross merge lost the louder signal: %+v", merged)
	}
	// Reverse order merges identically.
	merged = Plan([]graphql.Entry{
		{Operation: "query", RootField: "user", Endpoint: "/graphql",
			Verdict: graphql.VerdictCrossIDServed, Served: 2,
			CrossIDValues: 1, IDVariables: []string{"id"}},
		{Operation: "query", RootField: "user", Endpoint: "/graphql",
			Verdict: graphql.VerdictRefusedOnly, Refused: 2,
			IDVariables: []string{"id"}},
	})
	if len(merged) != 1 || merged[0].Signal != graphql.VerdictCrossIDServed {
		t.Fatalf("cross+refused merge order-dependent: %+v", merged)
	}
}

// Duplicate selection fields render once; the aliased
// query stays valid GraphQL.
func TestLaneH20261231AliasedFieldsDeduplicated(t *testing.T) {
	probes := Plan([]graphql.Entry{{
		Operation: "query", RootField: "user", Endpoint: "/graphql",
		Verdict: graphql.VerdictServed, Served: 1,
		IDVariables: []string{"id"},
	}})
	q, _, err := AliasedReadQueryFields(probes, []string{"id", "id", "__typename"})
	if err != nil {
		t.Fatalf("duplicate fields errored: %v", err)
	}
	if strings.Count(q, " id ") != 1 && !strings.Contains(q, "{ id __typename }") {
		t.Errorf("duplicate field rendered twice: %q", q)
	}
}

// Persisted/unknown/subscription operations are never
// rendered as reads: an unresolved operation may be a
// mutation, and a subscription is not a query.
func TestLaneH20261231UnknownOperationsNeverRender(t *testing.T) {
	for _, op := range []string{"persisted", "unknown", "", "subscription"} {
		probes := Plan([]graphql.Entry{{
			Operation: op, RootField: "user", Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, Served: 1,
			IDVariables: []string{"id"},
		}})
		if len(probes) != 1 {
			t.Fatalf("op %q: %+v", op, probes)
		}
		if q, _, err := AliasedReadQuery(probes); err == nil &&
			strings.Contains(q, "user") {
			t.Errorf("op %q rendered as a read: %q", op, q)
		}
	}
	// Positive control: a plain query still renders.
	probes := Plan([]graphql.Entry{{
		Operation: "query", RootField: "user", Endpoint: "/graphql",
		Verdict: graphql.VerdictServed, Served: 1,
		IDVariables: []string{"id"},
	}})
	if q, _, err := AliasedReadQuery(probes); err != nil ||
		!strings.Contains(q, "user") {
		t.Errorf("plain query no longer renders: %q %v", q, err)
	}
}

// Digit-bearing read nouns stay reads after the digit-
// boundary change: the verb must be a whole segment.
func TestLaneH20261231DigitReadNounsStayReads(t *testing.T) {
	for _, field := range []string{
		"oauth2Token", "http2Settings", "sha256Hash",
		"base64Data", "utf8Text", "user2faStatus",
		"settings2fa", "address2fa",
	} {
		probes := Plan([]graphql.Entry{{
			Operation: "query", RootField: field,
			Endpoint: "/graphql", Verdict: graphql.VerdictServed,
			Served: 1, IDVariables: []string{"id"},
		}})
		if len(probes) != 1 || probes[0].StateChanging {
			t.Errorf("%s no longer a read: %+v", field, probes)
		}
	}
}
