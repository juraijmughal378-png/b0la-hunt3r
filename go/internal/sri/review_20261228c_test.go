package sri

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c: --> ends the script-data escape
// even from the double-escaped state (the tokenizer's
// double-escaped dash-dash state switches to plain
// script data on >). So in
// <script><!--<script> --></script> the close really
// closes the outer script and the cross-origin script
// after it is a real element. Ignoring --> while
// double-escaped swallowed it as script text.
func TestReview20261228cDoubleEscapeDashDashExits(t *testing.T) {
	body := `<script><!--<script> --></script>` +
		`<script src="https://cdn.example.net/x.js"></script>`
	entries := Analyze([]models.Exchange{page(body)})
	got, ok := verdicts(entries)[VerdictScriptNoIntegrity]
	if !ok || !got.Loud || got.Hits != 1 ||
		len(got.Hosts) != 1 || got.Hosts[0] != "cdn.example.net" {
		t.Fatalf("script after double-escape --> = %+v, want one loud hit", entries)
	}

	// <!--> never enters the escape at all: the nested
	// <script> is plain script text, the first close
	// closes the outer script, and the script after it
	// is real.
	body = `<script><!--><script></script>` +
		`<script src="https://cdn.example.net/y.js"></script>`
	entries = Analyze([]models.Exchange{page(body)})
	got, ok = verdicts(entries)[VerdictScriptNoIntegrity]
	if !ok || got.Hits != 1 {
		t.Fatalf("script after <!--> = %+v, want one loud hit", entries)
	}
}

// Positive controls: double-escaped markup with no -->
// before the inner close stays script text, and an
// ordinary cross-origin script still judges loud.
func TestReview20261228cDoubleEscapeControls(t *testing.T) {
	body := `<script><!--<script></script>` +
		`<script src="https://cdn.example.net/x.js"></script>--></script>`
	if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
		t.Fatalf("double-escaped entries = %+v, want none", entries)
	}

	entries := Analyze([]models.Exchange{page(
		`<script src="https://cdn.example.net/z.js"></script>`)})
	if got, ok := verdicts(entries)[VerdictScriptNoIntegrity]; !ok ||
		!got.Loud || got.Hits != 1 {
		t.Fatalf("ordinary script = %+v, want one loud hit", entries)
	}
}
