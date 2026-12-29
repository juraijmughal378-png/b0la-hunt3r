package mediaguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 adversarial pass: an SVG <desc> is an HTML
// integration point (like foreignObject), and a <font>
// start tag carrying color/face/size breaks out of foreign
// content -- media inside either is live HTML media. A
// plain <font> without those attributes, and media in
// ordinary SVG/MathML foreign content, stay inert.
func review20261229Verdicts(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{page("https://app.example.test/watch", body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261229IntegrationPoints(t *testing.T) {
	if got := review20261229Verdicts(`<video src="http://media.example.test/v.mp4"></video>`); got[VerdictHTTPMediaSource] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for name, body := range map[string]string{
		"svg desc":       `<svg><desc><video src="http://media.example.test/v.mp4"></video></desc></svg>`,
		"svg desc audio": `<svg><desc><audio src="http://media.example.test/a.mp3"></audio></desc></svg>`,
		"font color":     `<svg><font color="red"><video src="http://media.example.test/v.mp4"></video></font></svg>`,
		"font face":      `<math><font face="serif"><video src="http://media.example.test/v.mp4"></video></font></math>`,
		"foreignObject":  `<svg><foreignObject><video src="http://media.example.test/v.mp4"></video></foreignObject></svg>`,
	} {
		if got := review20261229Verdicts(body); got[VerdictHTTPMediaSource] != 1 {
			t.Errorf("%s live media missed: %v", name, got)
		}
	}
}

func TestReview20261229ForeignInert(t *testing.T) {
	for name, body := range map[string]string{
		"svg media":  `<svg><video src="http://media.example.test/v.mp4"></video></svg>`,
		"plain font": `<svg><font><video src="http://media.example.test/v.mp4"></video></font></svg>`,
		"math media": `<math><video src="http://media.example.test/v.mp4"></video></math>`,
	} {
		if got := review20261229Verdicts(body); len(got) != 0 {
			t.Errorf("%s control flagged: %v", name, got)
		}
	}
}
