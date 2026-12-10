package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

func sample() []signals.Signal {
	return []signals.Signal{
		{Module: "adminpath", Verdict: "privileged_route_open", Subject: "/admin/users",
			Detail: "served both identities, no refusal observed", Loud: true},
		{Module: "safetypolicy", Verdict: "unsafe_write_no_idempotency", Subject: "POST /items",
			Detail: "succeeded with no idempotency key observed", Loud: false},
	}
}

func TestMarkdownReportShape(t *testing.T) {
	out := Markdown(sample(), Meta{ExchangesScanned: 50, SpecIncluded: true})
	for _, want := range []string{
		"# B0LA-HUNT3R access-control triage report",
		"Signals are not findings",
		"Exchanges scanned: 50",
		"Signals: 2 (1 loud)",
		"| adminpath | 1 |",
		"### `/admin/users` — privileged_route_open **[loud]**",
		"Fix if confirmed:",
		"## Guardrails",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("report missing %q:\n%s", want, out)
		}
	}
}

func TestMarkdownEmptyReportIsHonest(t *testing.T) {
	out := Markdown(nil, Meta{ExchangesScanned: 10})
	if !strings.Contains(out, "not proof the target is safe") {
		t.Fatalf("empty report must not claim safety:\n%s", out)
	}
	if strings.Contains(out, "## Signals") {
		t.Fatalf("empty report must have no signals section:\n%s", out)
	}
}

func TestMarkdownDeterministic(t *testing.T) {
	first := Markdown(sample(), Meta{ExchangesScanned: 50})
	for i := 0; i < 10; i++ {
		if got := Markdown(sample(), Meta{ExchangesScanned: 50}); got != first {
			t.Fatal("report not deterministic")
		}
	}
}
