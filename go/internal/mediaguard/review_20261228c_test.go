package mediaguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 third pass: resource-selection precedence
// and foreign content. A media element with a src
// attribute ignores its <source> children, and media
// inside SVG/MathML foreign content loads nothing.

func reviewCVerdicts(url, body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body,
	}}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const reviewCPage = "https://app.example.test/watch"

func TestReview20261228cSourcePrecedence(t *testing.T) {
	// Positive controls: source child used when the
	// media element itself carries no src.
	for _, body := range []string{
		`<video><source src="http://media.example.test/v.webm"></video>`,
		`<audio><source src="http://media.example.test/a.mp3"></audio>`,
		`<video src="http://media.example.test/v.mp4"></video>`,
	} {
		if got := reviewCVerdicts(reviewCPage, body); got[VerdictHTTPMediaSource] != 1 {
			t.Errorf("positive control %q: %v", body, got)
		}
	}
	// A src attribute (even empty) selects attribute
	// mode: source children are never consulted.
	for _, body := range []string{
		`<video src="/v.mp4"><source src="http://media.example.test/v.webm"></video>`,
		`<video src=""><source src="http://media.example.test/v.webm"></video>`,
		`<audio src="/a.mp3"><source src="http://media.example.test/a.ogg"></audio>`,
	} {
		if got := reviewCVerdicts(reviewCPage, body); len(got) != 0 {
			t.Errorf("ignored source child flagged %q: %v", body, got)
		}
	}
}

func TestReview20261228cForeignContent(t *testing.T) {
	for _, body := range []string{
		`<svg><video autoplay src="http://media.example.test/v.mp4"></video></svg>`,
		`<math><video autoplay src="http://media.example.test/v.mp4"></video></math>`,
		`<svg><g><audio autoplay src="http://media.example.test/a.mp3"></audio></g></svg>`,
	} {
		if got := reviewCVerdicts(reviewCPage, body); len(got) != 0 {
			t.Errorf("foreign-content media flagged %q: %v", body, got)
		}
	}
	// Controls: media inside a foreignObject integration
	// point, and after the foreign element, is live.
	for _, body := range []string{
		`<svg><foreignObject><video src="http://media.example.test/v.mp4"></video></foreignObject></svg>`,
		`<svg><circle r="1"/></svg><video src="http://media.example.test/v.mp4"></video>`,
	} {
		if got := reviewCVerdicts(reviewCPage, body); got[VerdictHTTPMediaSource] != 1 {
			t.Errorf("live media %q: %v", body, got)
		}
	}
}
