package methodmix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReviewMathMethodAsymmetry(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/admin/users/4", 401),
		ex("𝐇𝐄𝐀𝐃", "http://lab/admin/users/4", 200),
	}))
	if e.Verdict != VerdictAsymmetry || !strings.Contains(e.Detail(), "HEAD") {
		t.Fatalf("entry = %+v detail %q, want asymmetry naming HEAD", e, e.Detail())
	}
}

func TestReviewIDNAOriginPooling(t *testing.T) {
	// Punycode and unicode spellings are one origin; the
	// refused GET and open HEAD must meet.
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://xn--bcher-kva.example.test/admin/users/4", 403),
		ex("HEAD", "http://bücher.example.test/admin/users/4", 200),
	}))
	if e.Verdict != VerdictAsymmetry {
		t.Fatalf("verdict = %s, want asymmetry across IDNA spellings", e.Verdict)
	}
	// Fullwidth host spelling likewise.
	e = only(t, Analyze([]models.Exchange{
		ex("GET", "http://ｌab/admin/users/4", 403),
		ex("HEAD", "http://lab/admin/users/4", 200),
	}))
	if e.Verdict != VerdictAsymmetry {
		t.Fatalf("verdict = %s, want asymmetry across fullwidth host", e.Verdict)
	}
	// Homograph host stays a distinct origin: no asymmetry.
	entries := Analyze([]models.Exchange{
		ex("GET", "http://app.example.test/admin/users/4", 403),
		ex("HEAD", "http://аpp.example.test/admin/users/4", 200),
	})
	for _, en := range entries {
		if en.Verdict == VerdictAsymmetry {
			t.Fatalf("homograph pooled into asymmetry: %+v", entries)
		}
	}
}

func TestReviewMathSegmentAndHandBuiltDetail(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/𝐚dmin/users/4", 401),
		ex("HEAD", "http://lab/admin/users/4", 200),
	}))
	if e.Verdict != VerdictAsymmetry || e.Template != "/admin/users/{id}" {
		t.Fatalf("entry = %+v, want asymmetry on folded template", e)
	}
	d := Entry{
		Template: "/admin/users/4",
		Verdict:  VerdictAsymmetry,
		Methods: []MethodStat{
			{Method: "GET", Hits: 1, Refusals: 1},
			{Method: "𝐇𝐄𝐀𝐃", Hits: 1, Successes: 1, Unusual: true},
			{Method: "HEAD", Hits: 1, Successes: 1, Unusual: true},
		},
	}.Detail()
	if strings.Count(d, "HEAD") != 1 || strings.Contains(d, "𝐇") {
		t.Fatalf("hand-built Detail = %q, want HEAD once folded", d)
	}
}
