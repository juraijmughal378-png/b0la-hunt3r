package webnnguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b: an array-destructured ml alias is
// the same ceremony; an abruptly-closed comment
// (<!--> / <!--->) is a complete comment, so the script
// after it runs; and attribute text carrying a stray
// ">" must not spin parseAttrs forever. A real comment
// still hides its script, and a fake/rebound alias stays
// quiet.
func TestReview20261229bArrayAliasAndAbruptComment(t *testing.T) {
	for _, body := range []string{
		`<script>const [ml]=[navigator.ml];ml.createContext()</script>`,
		`<script>const [ml]=[navigator.ml];const m2=ml;m2.createContext()</script>`,
		`<!--><script>navigator.ml.createContext()</script>`,
		`<!---><script>navigator.ml.createContext()</script>`,
		`<script>navigator.ml.createContext()</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictCreateContext || got[0].Hits != 1 {
			t.Errorf("live shape %q: got %+v want one create_context hit", body, got)
		}
	}
	for _, body := range []string{
		`<script>const [ml]=[fake.ml];ml.createContext()</script>`,
		`<script>let [ml]=[navigator.ml];ml=fake;ml.createContext()</script>`,
		`<!-- <script>navigator.ml.createContext()</script> -->`,
	} {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("inert shape flagged %q: %+v", body, got)
		}
	}
}

func TestReview20261229bStrayAttrAngleTerminates(t *testing.T) {
	body := `<div a=b"c>d" onclick="navigator.ml.createContext()">x</div>`
	got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
	if len(got) != 1 || got[0].Verdict != VerdictCreateContext {
		t.Fatalf("stray > in attribute text: got %+v want the handler inventoried", got)
	}
}
