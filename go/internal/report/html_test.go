package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

func htmlSample() []signals.Signal {
	return []signals.Signal{
		{Module: "adminpath", Verdict: "privileged_route_open", Subject: "/admin/users",
			Detail: "served both identities, no refusal observed", Loud: true},
		{Module: "safetypolicy", Verdict: "unsafe_write_no_idempotency", Subject: "POST /items",
			Detail: "succeeded with no idempotency key observed", Loud: false},
		{Module: "adminpath", Verdict: "privileged_route_open", Subject: "/admin/settings",
			Detail: "served both identities, no refusal observed", Loud: false},
	}
}

func TestHTMLEscapesXSSPayloads(t *testing.T) {
	payload := `<script>alert(1)</script>`
	attr := `" onmouseover="alert(1)`
	found := []signals.Signal{
		{Module: payload, Verdict: attr, Subject: payload + attr,
			Detail: payload + " " + attr, Loud: true},
	}
	out := HTML(found, Meta{ExchangesScanned: 1})
	for _, raw := range []string{payload, "<script>", attr} {
		if strings.Contains(out, raw) {
			t.Fatalf("raw payload %q present in HTML:\n%s", raw, out)
		}
	}
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"&#34; onmouseover=&#34;alert(1)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("escaped payload %q missing:\n%s", want, out)
		}
	}
}

func TestHTMLSummaryCounts(t *testing.T) {
	out := HTML(htmlSample(), Meta{ExchangesScanned: 50, SpecIncluded: true})
	for _, want := range []string{
		"Signals are not findings",
		"Exchanges scanned: <strong>50</strong>",
		"Signals: <strong>3</strong>",
		"Loud signals: <strong>1</strong>",
		"Spec-side inventories included: shadow, bulk",
		"<tr><td>adminpath</td><td>2</td></tr>",
		"<tr><td>safetypolicy</td><td>1</td></tr>",
		"<h2>Guardrails</h2>",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("HTML report missing %q:\n%s", want, out)
		}
	}
}

func TestHTMLLoudMarkerAndOrder(t *testing.T) {
	out := HTML(htmlSample(), Meta{ExchangesScanned: 50})
	if got := strings.Count(out, "[loud]"); got != 1 {
		t.Fatalf("loud marker count = %d, want 1:\n%s", got, out)
	}
	if !strings.Contains(out, `class="signal loud"`) {
		t.Fatalf("loud signal missing loud class:\n%s", out)
	}
	// Signals render in the order given (loud-first from caller).
	first := strings.Index(out, "/admin/users")
	second := strings.Index(out, "POST /items")
	third := strings.Index(out, "/admin/settings")
	if first < 0 || second < 0 || third < 0 || !(first < second && second < third) {
		t.Fatalf("signal order not preserved: %d, %d, %d", first, second, third)
	}
}

func TestHTMLRemediationPresent(t *testing.T) {
	out := HTML(htmlSample(), Meta{ExchangesScanned: 50})
	want := signals.Remediation("adminpath", "privileged_route_open")
	if !strings.Contains(out, "Fix if confirmed") || !strings.Contains(out, want) {
		t.Fatalf("remediation %q missing:\n%s", want, out)
	}
}

func TestHTMLEmptyState(t *testing.T) {
	out := HTML(nil, Meta{ExchangesScanned: 10})
	for _, want := range []string{
		"Exchanges scanned: <strong>10</strong>",
		"Signals: <strong>0</strong>",
		"Loud signals: <strong>0</strong>",
		"No signals",
		"not proof the target is safe",
		"<h2>Guardrails</h2>",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("empty HTML report missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<article") {
		t.Fatalf("empty HTML report must have no signal articles:\n%s", out)
	}
}

func TestHTMLCalibrationSection(t *testing.T) {
	cal := []Calibration{
		{Label: "crAPI <lab>", Precision: "0.714", Recall: "1.000", F1: "0.833",
			TP: 5, FP: 2, FN: 0, TN: 3},
	}
	with := HTMLWithCalibration(htmlSample(), Meta{ExchangesScanned: 50}, cal)
	for _, want := range []string{
		"<h2>Calibration</h2>",
		"crAPI &lt;lab&gt;",
		"<td>0.714</td><td>1.000</td><td>0.833</td><td>5</td><td>2</td><td>0</td><td>3</td>",
	} {
		if !strings.Contains(with, want) {
			t.Fatalf("calibration report missing %q:\n%s", want, with)
		}
	}
	without := HTML(htmlSample(), Meta{ExchangesScanned: 50})
	if strings.Contains(without, "<h2>Calibration</h2>") {
		t.Fatalf("calibration section must be absent without data:\n%s", without)
	}
	empty := HTMLWithCalibration(htmlSample(), Meta{ExchangesScanned: 50}, []Calibration{})
	if strings.Contains(empty, "<h2>Calibration</h2>") {
		t.Fatalf("calibration section must be absent for empty slice:\n%s", empty)
	}
}

func TestHTMLNoExternalReferences(t *testing.T) {
	out := HTMLWithCalibration(htmlSample(), Meta{ExchangesScanned: 50},
		[]Calibration{{Label: "lab", Precision: "1.000", Recall: "1.000", F1: "1.000"}})
	for _, banned := range []string{
		"http://", "https://", "<script", "<link", "src=", "@import", "url(",
	} {
		if strings.Contains(out, banned) {
			t.Fatalf("external reference %q present:\n%s", banned, out)
		}
	}
	if !strings.Contains(out, "<style>") {
		t.Fatalf("inline CSS missing:\n%s", out)
	}
}

func TestHTMLDeterministic(t *testing.T) {
	cal := []Calibration{{Label: "lab", Precision: "0.714", Recall: "1.000", F1: "0.833", TP: 5}}
	first := HTMLWithCalibration(htmlSample(), Meta{ExchangesScanned: 50}, cal)
	for i := 0; i < 10; i++ {
		if got := HTMLWithCalibration(htmlSample(), Meta{ExchangesScanned: 50}, cal); got != first {
			t.Fatal("HTML report not deterministic")
		}
	}
	if HTML(htmlSample(), Meta{ExchangesScanned: 50}) !=
		HTMLWithCalibration(htmlSample(), Meta{ExchangesScanned: 50}, nil) {
		t.Fatal("HTML must equal HTMLWithCalibration with nil calibration")
	}
}
