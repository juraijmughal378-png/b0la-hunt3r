package audioguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: frame-qualified constructors count
// since 2026-12-28/28c, but Reflect itself only accepted a
// window/globalThis/self qualifier, so
// top.Reflect.construct(AudioContext, []) — the same
// platform Reflect through a frame window — was missed,
// for both the direct constructor and a tracked alias.
func TestReview20261229FrameQualifiedReflect(t *testing.T) {
	cases := []struct {
		body    string
		verdict string
	}{
		{`<script>top.Reflect.construct(AudioContext,[])</script>`, VerdictContext},
		{`<script>parent.Reflect.construct(OfflineAudioContext,[1,44100,44100])</script>`, VerdictOfflineContext},
		{`<script>frames[0].Reflect.construct(AudioContext,[])</script>`, VerdictContext},
		{`<script>opener.Reflect.construct(AudioContext,[])</script>`, VerdictContext},
		{`<script>const AC=AudioContext;top.Reflect.construct(AC,[])</script>`, VerdictContext},
	}
	for _, c := range cases {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: c.body}})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("frame-qualified Reflect missed: %s -> %+v", c.body, got)
		}
	}
	// Lookalikes and a locally bound frame stay inert.
	for _, body := range []string{
		`<script>foo.top.Reflect.construct(AudioContext,[])</script>`,
		`<script>const top={Reflect:{construct(){}}};top.Reflect.construct(AudioContext,[])</script>`,
		`<script>const AC=AudioContext;const opener={Reflect:{construct(){}}};opener.Reflect.construct(AC,[])</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike counted: %s -> %+v", body, got)
		}
	}
	// Positive controls: plain and window Reflect still count.
	for _, body := range []string{
		`<script>Reflect.construct(AudioContext,[])</script>`,
		`<script>window.Reflect.construct(AudioContext,[])</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 1 || got[0].Verdict != VerdictContext || got[0].Hits != 1 {
			t.Errorf("positive control broken: %s -> %+v", body, got)
		}
	}
}
