package webgpuguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b: an array-destructured gpu alias —
// const [g] = [navigator.gpu]; g.requestAdapter() — is
// the same ceremony. A fake source or a rebound alias
// stays quiet. Attribute text carrying a stray ">" must
// not spin parseAttrs forever.
func TestReview20261229bArrayDestructureAlias(t *testing.T) {
	for _, body := range []string{
		`<script>const [g]=[navigator.gpu];g.requestAdapter()</script>`,
		`<script>const [g]=[navigator.gpu];const g2=g;g2.requestAdapter()</script>`,
		`<script>navigator.gpu.requestAdapter()</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictRequestAdapter || got[0].Hits != 1 {
			t.Errorf("array alias %q: got %+v want one request_adapter hit", body, got)
		}
	}
	for _, body := range []string{
		`<script>const [g]=[fake.gpu];g.requestAdapter()</script>`,
		`<script>let [g]=[navigator.gpu];g=fake;g.requestAdapter()</script>`,
		`<script>const [g]=[navigator.gpu];</script>`,
	} {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("fake/rebound/unused array alias flagged %q: %+v", body, got)
		}
	}
}

func TestReview20261229bStrayAttrAngleTerminates(t *testing.T) {
	body := `<iframe srcdoc="<script>f(\"https://partner.example.net/x\")</script>"></iframe>` +
		`<script>navigator.gpu.requestAdapter()</script>`
	got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
	if len(got) != 1 || got[0].Verdict != VerdictRequestAdapter {
		t.Fatalf("stray > in attribute text: got %+v want the live script inventoried", got)
	}
}
