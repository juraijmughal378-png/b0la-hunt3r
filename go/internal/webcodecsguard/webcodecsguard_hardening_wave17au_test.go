package webcodecsguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 17 AU: parity hardening with webgpuguard and
// the newer JS guards — abrupt/incorrect HTML comment
// closes, handlers on closing tags, and Annex B HTML-like
// JS comments must neither hide live code nor flag inert
// code.

func wave17AUHits(body, rawURL string) int {
	total := 0
	for _, e := range Analyze([]models.Exchange{ex(rawURL, body)}) {
		total += e.Hits
	}
	return total
}

func TestWave17AUHTMLCommentCloses(t *testing.T) {
	live := []string{
		`<!--><script>new VideoEncoder({})</script>`,
		`<!---><script>new VideoEncoder({})</script>`,
		`<!-- note --!><script>new VideoEncoder({})</script>`,
		`<!-- note --><script>new VideoEncoder({})</script>`,
	}
	for _, body := range live {
		if got := wave17AUHits(body, "https://app.example.test/x"); got != 1 {
			t.Errorf("live after comment close %q: hits=%d want 1", body, got)
		}
	}
	inert := []string{
		`<!-- <script>new VideoEncoder({})</script> -->`,
		`<!-- unterminated <script>new VideoEncoder({})</script>`,
	}
	for _, body := range inert {
		if got := wave17AUHits(body, "https://app.example.test/x"); got != 0 {
			t.Errorf("inert in comment %q: hits=%d want 0", body, got)
		}
	}
}

func TestWave17AUClosingTagHandlerInert(t *testing.T) {
	if got := wave17AUHits(`<div>x</div onclick="new VideoEncoder({})">`,
		"https://app.example.test/x"); got != 0 {
		t.Errorf("closing-tag handler flagged: hits=%d want 0", got)
	}
	if got := wave17AUHits(`<div onclick="new VideoEncoder({})">x</div>`,
		"https://app.example.test/x"); got != 1 {
		t.Errorf("opening-tag handler missed: hits=%d want 1", got)
	}
}

func TestWave17AUHTMLLikeJSComments(t *testing.T) {
	inert := []string{
		"<script><!-- new VideoEncoder({})\n</script>",
		"<script>let a=1;\n--> new VideoEncoder({})\n</script>",
		"<script>let a=1;\n  \t--> new VideoEncoder({})\n</script>",
		"<script><!-- new VideoEncoder({})\rlet a=1;</script>",
	}
	for _, body := range inert {
		if got := wave17AUHits(body, "https://app.example.test/x"); got != 0 {
			t.Errorf("HTML-like JS comment flagged %q: hits=%d want 0", body, got)
		}
	}
	live := []struct {
		body string
		hits int
	}{
		// Comment ends at the line terminator; next line runs.
		{"<script><!-- note\nnew VideoEncoder({})</script>", 1},
		{"<script><!-- note\rnew VideoEncoder({})</script>", 1},
		{"<script>let a=1;\n--> note\nnew VideoEncoder({})</script>", 1},
		// Mid-line --> is decrement-compare, not a comment.
		{"<script>let a=2; a-->0; new VideoEncoder({})</script>", 1},
		// <!-- inside a string is not a comment.
		{`<script>const s="<!--"; new VideoEncoder({})</script>`, 1},
	}
	for _, c := range live {
		if got := wave17AUHits(c.body, "https://app.example.test/x"); got != c.hits {
			t.Errorf("live %q: hits=%d want %d", c.body, got, c.hits)
		}
	}
}

func TestWave17AULowerLengthDriftNoPanic(t *testing.T) {
	// Fuzz-found: strings.ToLower changed byte length on
	// these bodies, drifting lower-derived indices into
	// body until a slice panic.
	if got := wave17AUHits("<sCript>\xa7\x86\xf0\xc8\xd5</sCript",
		"https://app.example.test/x"); got != 0 {
		t.Errorf("fuzz corpus body: hits=%d want 0", got)
	}
	if got := wave17AUHits("\u0130<script>new VideoEncoder({})</script>",
		"https://app.example.test/x"); got != 1 {
		t.Errorf("expanding-rune prefix: hits=%d want 1", got)
	}
}
