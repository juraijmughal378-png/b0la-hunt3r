package webcodecsguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28d: a constructor alias taken from the
// WebCodecs global — const VE = VideoEncoder; new VE() —
// is the same construction and must inventory, as sibling
// guards already do. A fake source, a shadowed source, a
// rebound alias, or a held-but-unused alias stays quiet.
func TestReview20261228dConstructorAlias(t *testing.T) {
	live := []struct{ body, verdict string }{
		{`<script>const VE=VideoEncoder; new VE({})</script>`, VerdictVideoEncoder},
		{`<script>const VE=window.VideoEncoder; new VE({})</script>`, VerdictVideoEncoder},
		{`<script>const {VideoEncoder:VE}=window; new VE({})</script>`, VerdictVideoEncoder},
		{`<script>let VE; VE=AudioDecoder; new VE({})</script>`, VerdictAudioDecoder},
		{`<script>const VE=VideoEncoder; const V2=VE; new V2({})</script>`, VerdictVideoEncoder},
		{`<script>const VE=VideoEncoder; Reflect.construct(VE,[{}])</script>`, VerdictVideoEncoder},
		{`<script>const VideoEncoder=class{}; const VE=window.VideoEncoder; new VE({})</script>`, VerdictVideoEncoder},
		// Positive control: direct spelling still fires.
		{`<script>new VideoEncoder({})</script>`, VerdictVideoEncoder},
	}
	for _, c := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", c.body)})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("ctor alias %q: got %+v want one %s hit", c.body, got, c.verdict)
		}
	}
	quiet := []string{
		`<script>const VE=Fake; new VE({})</script>`,
		`<script>const VideoEncoder=class{}; const VE=VideoEncoder; new VE({})</script>`,
		`<script>let VE=VideoEncoder; VE=Fake; new VE({})</script>`,
		`<script>new VE({}); const VE=VideoEncoder;</script>`,
		`<script>const VE=VideoEncoder;</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("fake/rebound alias flagged %q: %+v", body, got)
		}
	}
}
