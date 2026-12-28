package clipboardguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: the global qualifier only accepted
// window/globalThis/self, so frame-qualified spellings
// that reach the same clipboard API on a same-origin
// frame — top.navigator.clipboard, parent.document,
// frames[0].navigator, opener.document — were missed
// (the sibling guards already accept these qualifiers).
// The candidate then started at navigator/document,
// where the preceding dot rejected it as a lookalike.
func TestReview20261228FrameQualifiers(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>top.navigator.clipboard.readText()</script>`, VerdictRead},
		{`<script>parent.navigator.clipboard.writeText('x')</script>`, VerdictWrite},
		{`<script>frames[0].navigator.clipboard.read()</script>`, VerdictRead},
		{`<script>opener.navigator.clipboard.writeText('x')</script>`, VerdictWrite},
		{`<script>top.document.execCommand('copy')</script>`, VerdictExecCommandCopy},
		// A frame-qualified cookie source is still the
		// loud sensitive-source write.
		{`<script>navigator.clipboard.writeText(top.document.cookie)</script>`, VerdictWriteSensitiveSource},
		{`<script>const cb = parent.navigator.clipboard; cb.readText()</script>`, VerdictRead},
	}
	for _, c := range cases {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: c.body}})
		if len(got) != 1 || got[0].Verdict != c.verdict || got[0].Hits != 1 {
			t.Errorf("frame-qualified spelling missed: %s -> %+v", c.body, got)
		}
	}
	// Lookalikes stay inert.
	for _, body := range []string{
		`<script>foo.top.navigator.clipboard.readText()</script>`,
		`<script>mytop.navigator.clipboard.readText()</script>`,
		`<script>foo.frames[0].navigator.clipboard.readText()</script>`,
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
		if len(got) != 0 {
			t.Errorf("lookalike counted: %s -> %+v", body, got)
		}
	}
	// Positive control: the plain spelling still counts once.
	got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		Status: 200, URL: "https://app.example.test/x",
		ResponseBody: `<script>navigator.clipboard.readText()</script>`}})
	if len(got) != 1 || got[0].Verdict != VerdictRead || got[0].Hits != 1 {
		t.Fatalf("positive control: %+v", got)
	}
}
