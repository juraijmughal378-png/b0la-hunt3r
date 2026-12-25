package mutation

// Lane F 2026-12-25: gid://service/Type/local swaps.
// Before: the base64-alphabet gate rejected gid values
// before Decode ever saw them, so a Shopify/GitLab-shaped
// body produced no global-ID swap at all. Now the swap
// preserves the observed service; a victim observed in
// another dialect or service is confusion-gated opt-in,
// never a default candidate.

import (
	"strings"
	"testing"
)

func TestMutateGIDLocalOwnerReencoded20261225(t *testing.T) {
	body := `{"query":"query($cursor: ID!) { node(id: $cursor) { id } }",` +
		`"variables":{"cursor":"gid://shopify/Product/42"}}`
	ms := Mutate(gqlExchange(body), "42", "99")
	if len(ms) != 1 || ms[0].Kind != KindGlobalID ||
		!strings.Contains(ms[0].Body, `"gid://shopify/Product/99"`) {
		t.Fatalf("gid local-owner swap = %+v", ms)
	}
}

func TestMutateGIDOwnerAndOtherEncoded20261225(t *testing.T) {
	body := `{"variables":{"id":"gid://shopify/Product/42"}}`
	ms := Mutate(gqlExchange(body),
		"gid://shopify/Product/42", "gid://shopify/Product/99")
	if len(ms) != 1 || ms[0].Kind != KindGlobalID ||
		!strings.Contains(ms[0].Body, `"gid://shopify/Product/99"`) {
		t.Fatalf("gid encoded swap = %+v", ms)
	}
	// Owner in the other dialect does not match the gid
	// value: dialects are never equated.
	b64Owner := "UHJvZHVjdDo0Mg==" // Product:42
	if ms := Mutate(gqlExchange(body), b64Owner, "99"); len(ms) != 0 {
		t.Errorf("base64 owner matched gid value: %+v", ms)
	}
	if ms := Mutate(gqlExchange(body), "gid://other/Product/42", "99"); len(ms) != 0 {
		t.Errorf("other-service owner matched gid value: %+v", ms)
	}
}

// The plain substring swap must never mangle the
// plaintext local ID inside a gid value when the global
// candidate is gated off — in Mutate (above) or in the
// round-2 swap-all hit list.
func TestBodySwapHitsGIDNotMangled20261225(t *testing.T) {
	body := `{"variables":{"id":"gid://shopify/Product/42"}}`
	hits := bodySwapHits(gqlExchange(body), "42", "gid://other/Product/99")
	if len(hits) != 0 {
		t.Fatalf("bodySwapHits mangled gid span: %+v", hits)
	}
	hits = bodySwapHits(gqlExchange(body), "42", "99")
	if len(hits) != 1 || hits[0].replacement != "gid://shopify/Product/99" {
		t.Fatalf("bodySwapHits gid swap = %+v", hits)
	}
}

func TestMutateGIDCrossDialectConfusionOptIn20261225(t *testing.T) {
	body := `{"variables":{"id":"gid://shopify/Product/42"}}`
	// Victim observed as base64 Product:99, or under
	// another service: default emits nothing.
	b64Victim := "UHJvZHVjdDo5OQ==" // Product:99
	for _, victim := range []string{b64Victim, "gid://other/Product/99",
		"gid://shopify/Order/99"} {
		if ms := Mutate(gqlExchange(body), "42", victim); len(ms) != 0 {
			t.Errorf("cross-dialect/type victim %q emitted by default: %+v",
				victim, ms)
		}
		ms := MutateWithOptions(gqlExchange(body), "42", victim,
			Options{IncludeTypeConfusion: true})
		if len(ms) != 1 || ms[0].Kind != KindGlobalIDTypeConfusion ||
			!strings.Contains(ms[0].Body, `"gid://shopify/`) ||
			!strings.Contains(ms[0].Description, "never auto-confirm") {
			t.Errorf("opt-in victim %q = %+v, want flagged gid candidate",
				victim, ms)
		}
	}
}
