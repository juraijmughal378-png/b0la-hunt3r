package webcodecsguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a locally shadowed constructor name is
// not the WebCodecs global — const VideoEncoder = class {}
// then new VideoEncoder() must stay quiet, while the
// global-qualified spelling and a binding taken from the
// global object itself still inventory.
func TestReview20261228ShadowedConstructor(t *testing.T) {
	quiet := []string{
		`<script>const VideoEncoder=class{}; new VideoEncoder({})</script>`,
		`<script>let AudioDecoder=Fake; new AudioDecoder({})</script>`,
		`<script>class VideoDecoder{}; new VideoDecoder({})</script>`,
		`<script>function f(VideoEncoder){ return new VideoEncoder({}); }</script>`,
		`<script>const f=(AudioEncoder)=>new AudioEncoder({});</script>`,
		`<script>import VideoEncoder from 'm'; new VideoEncoder({})</script>`,
		`<script>const {VideoEncoder}=fake; new VideoEncoder({})</script>`,
		`<script>const VideoEncoder=class{}; Reflect.construct(VideoEncoder,[{}])</script>`,
		// Safe-shape control: shadowed name, no construction.
		`<script>const VideoEncoder=class{};</script>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("shadowed constructor flagged %q: %+v", body, got)
		}
	}
	live := []struct{ body, verdict string }{
		// Positive controls: plain global still fires.
		{`<script>new VideoEncoder({})</script>`, VerdictVideoEncoder},
		{`<script>Reflect.construct(AudioDecoder,[{}])</script>`, VerdictAudioDecoder},
		// Qualified global under a shadowed bare name.
		{`<script>const VideoEncoder=class{}; new window.VideoEncoder({})</script>`, VerdictVideoEncoder},
		{`<script>const VideoEncoder=class{}; Reflect.construct(window.VideoEncoder,[{}])</script>`, VerdictVideoEncoder},
		// Binding taken from the global object is the global.
		{`<script>const VideoEncoder=window.VideoEncoder; new VideoEncoder({})</script>`, VerdictVideoEncoder},
		{`<script>const {VideoEncoder}=window; new VideoEncoder({})</script>`, VerdictVideoEncoder},
		// Shadowing one constructor does not mute another.
		{`<script>const AudioDecoder=class{}; new VideoEncoder({})</script>`, VerdictVideoEncoder},
	}
	for _, c := range live {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", c.body)})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("live %q: got %+v want one %s hit", c.body, got, c.verdict)
		}
	}
}
