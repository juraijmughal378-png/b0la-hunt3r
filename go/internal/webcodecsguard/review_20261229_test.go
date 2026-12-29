package webcodecsguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: computed member access built from
// concatenated string literals —
// new window['Video'+'Encoder']() — is the same
// construction (webnnguard already folds this spelling).
// A concatenated lookalike, a fake receiver, or the
// spelling quoted in a string stays quiet.
func TestReview20261229ComputedConcatConstructor(t *testing.T) {
	live := []struct{ body, verdict string }{
		{`<script>new window['Video'+'Encoder']({})</script>`, VerdictVideoEncoder},
		{`<script>new globalThis["Audio"+"Decoder"]({})</script>`, VerdictAudioDecoder},
		{`<script>Reflect.construct(window['Video'+'Decoder'],[{}])</script>`, VerdictVideoDecoder},
		{`<script>new window?.['Audio'+'Encoder']({})</script>`, VerdictAudioEncoder},
		{`<script>const VideoEncoder=class{}; new window['Video'+'Encoder']({})</script>`, VerdictVideoEncoder},
		// Positive control: direct spelling still fires.
		{`<script>new VideoEncoder({})</script>`, VerdictVideoEncoder},
	}
	for _, c := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", c.body)})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("computed concat %q: got %+v want one %s hit", c.body, got, c.verdict)
		}
	}
	quiet := []string{
		`<script>new window['Video'+'EncoderX']({})</script>`,
		`<script>new fake['Video'+'Encoder']({})</script>`,
		`<script>const s="new window['Video'+'Encoder']()";</script>`,
		`<script>const VE=window['Video'+'Encoder'];</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("lookalike/inert computed concat flagged %q: %+v", body, got)
		}
	}
}
