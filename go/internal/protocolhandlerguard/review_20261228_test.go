package protocolhandlerguard

import (
	"strings"
	"testing"
)

// A hand-built entry must not print secret-shaped
// identities/shapes/templates, negative hits or duplicate
// statuses through Detail.
func TestReview28HandBuiltDetail(t *testing.T) {
	d := Entry{Template: "https://whsec_abc123def456.example/x", Method: "GET",
		Verdict: VerdictBuiltinScheme, Loud: true,
		Identities: []string{"whsec_abc123def456", "alice", "alice"},
		Hits:       -3, Statuses: []int{200, 200},
		Shapes: []string{"registerProtocolHandler:builtin-scheme", "whsec_abc123def456"}}.Detail()
	for _, leak := range []string{"abc123def456", "-3", "200 200", "alice alice"} {
		if strings.Contains(d, leak) {
			t.Fatalf("hand-built detail leaked %q: %s", leak, d)
		}
	}
	// Positive control: a consistent entry keeps its shape.
	d = Entry{Template: "/mail", Method: "GET", Verdict: VerdictRegister,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
		Shapes: []string{"registerProtocolHandler"}}.Detail()
	if !strings.Contains(d, "/mail") || !strings.Contains(d, "alice") ||
		!strings.Contains(d, "registerProtocolHandler") {
		t.Fatalf("control detail changed: %s", d)
	}
}
