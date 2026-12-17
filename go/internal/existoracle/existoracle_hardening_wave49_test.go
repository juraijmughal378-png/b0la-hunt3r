package existoracle

// Hardening wave 49 (2026-12-17): cross-host grouping,
// authority spelling aggregation, control segments,
// masked-body distinctness and evidence dedupe.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave49CrossHostNoFabricatedSplit(t *testing.T) {
	// A 403 on one host and a 404 on another is not an
	// existence oracle on either: grouping is scoped to
	// the authority, like pathnorm's evidence.
	analyses := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.example.test/orders/1", 403, "forbidden"),
		ex("alice", "GET", "https://b.example.test/orders/2", 404, "missing"),
	})
	if len(analyses) != 2 {
		t.Fatalf("analyses = %+v, want one per host", analyses)
	}
	for _, a := range analyses {
		if a.StatusSplit || a.Verdict == VerdictStatusSplit {
			t.Fatalf("cross-host split fabricated: %+v", a)
		}
	}
	if analyses[0].Host == analyses[1].Host || analyses[0].Host == "" {
		t.Fatalf("hosts = %q/%q, want distinct recorded hosts",
			analyses[0].Host, analyses[1].Host)
	}
}

func TestWave49AuthoritySpellingsAggregate(t *testing.T) {
	// One authority spelled with its default port, a
	// percent-encoded host or a loopback alias is one
	// scope, so its 403/404 pair still splits.
	for _, pair := range [][2]string{
		{"https://example.test:443/orders/1", "https://example.test/orders/2"},
		{"https://%65xample.test/orders/1", "https://example.test/orders/2"},
		{"https://127.0.0.1/orders/1", "https://localhost/orders/2"},
		{"https://EXAMPLE.test./orders/1", "https://example.test/orders/2"},
	} {
		a := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], 403, "forbidden"),
			ex("alice", "GET", pair[1], 404, "missing"),
		}))
		if a.Verdict != VerdictStatusSplit {
			t.Fatalf("%q vs %q: %+v, want status_split", pair[0], pair[1], a)
		}
	}
	// A non-default port is a different origin.
	analyses := Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test:8443/orders/1", 403, "forbidden"),
		ex("alice", "GET", "https://example.test/orders/2", 404, "missing"),
	})
	if len(analyses) != 2 {
		t.Fatalf("analyses = %+v, want port-scoped pair", analyses)
	}
}

func TestWave49ControlSegmentTemplate(t *testing.T) {
	for _, raw := range []string{
		"/orders/users%00",
		"/orders/%1b%5b31mred",
		"/orders/a%0ab",
	} {
		got := EndpointTemplate("GET", raw)
		for _, c := range []string{"\x00", "\x1b", "\n"} {
			if strings.Contains(got, c) {
				t.Fatalf("EndpointTemplate(%q) = %q leaks control %q", raw, got, c)
			}
		}
	}
}

func TestWave49MaskedBodyDistinctness(t *testing.T) {
	// Error bodies differing only in a masked secret value
	// are one error variant, not a body split; the
	// evidence list must not repeat identical masked rows.
	a := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/orders/1", 403, `{"detail":"forbidden token abcdef0123456789"}`),
		ex("alice", "GET", "/orders/2", 403, `{"detail":"forbidden token 0123456789abcdef"}`),
	}))
	if a.BodySplit || a.Verdict != VerdictNoSplit {
		t.Fatalf("analysis = %+v, want no split for secret-only difference", a)
	}
	if len(a.Bodies403) != 1 {
		t.Fatalf("evidence = %q, want one deduped row", a.Bodies403)
	}
	// A real variant word still splits.
	a = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/orders/1", 403, `{"detail":"forbidden for owner"}`),
		ex("alice", "GET", "/orders/2", 403, `{"detail":"forbidden for stranger"}`),
	}))
	if !a.BodySplit {
		t.Fatalf("analysis = %+v, want body split for variant words", a)
	}
}

func TestWave49DeterminismAndVolume(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < 2000; i++ {
		status := 403
		if i%2 == 1 {
			status = 404
		}
		exchanges = append(exchanges,
			ex("alice", "GET", "https://example.test/orders/1", status, "error"))
	}
	a := Analyze(exchanges)
	b := Analyze(exchanges)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("repeat analysis differs:\n%+v\n%+v", a, b)
	}
	if len(a) != 1 || a[0].ErrorCount != 2000 || a[0].Verdict != VerdictStatusSplit {
		t.Fatalf("analyses = %+v, want one 2000-error split", a)
	}
}
