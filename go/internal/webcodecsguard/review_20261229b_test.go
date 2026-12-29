package webcodecsguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b: an array-destructured constructor
// alias — const [VE] = [VideoEncoder]; new VE() — is the
// same construction (historyguard/windowopenguard fold
// this spelling). A fake source or a rebound alias stays
// quiet. Also, attribute text carrying a stray ">" (a
// srcdoc value whose inner quotes end the attribute
// early) must not spin parseAttrs forever.
func TestReview20261229bArrayDestructureAlias(t *testing.T) {
	for _, body := range []string{
		`<script>const [VE]=[VideoEncoder];new VE({})</script>`,
		`<script>const [VE]=[window.VideoEncoder];const V2=VE;new V2({})</script>`,
		// Positive control: direct spelling still fires.
		`<script>new VideoEncoder({})</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictVideoEncoder || got[0].Hits != 1 {
			t.Errorf("array alias %q: got %+v want one video_encoder hit", body, got)
		}
	}
	for _, body := range []string{
		`<script>const [VE]=[fake];new VE({})</script>`,
		`<script>let [VE]=[VideoEncoder];VE=fake;new VE({})</script>`,
		`<script>const [VE]=[VideoEncoder];</script>`,
	} {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("fake/rebound/unused array alias flagged %q: %+v", body, got)
		}
	}
}

func TestReview20261229bStrayAttrAngleTerminates(t *testing.T) {
	body := `<iframe srcdoc="<script>f(\"https://partner.example.net/x\")</script>"></iframe>` +
		`<script>new VideoEncoder({})</script>`
	got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
	if len(got) != 1 || got[0].Verdict != VerdictVideoEncoder {
		t.Fatalf("stray > in attribute text: got %+v want the live script inventoried", got)
	}
}
