package pingguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane BX wave10 second pass (2026-12-30): WHATWG IPv4
// parsing drops a single trailing empty part, so
// 127.0.0.1. is the same host as 127.0.0.1 (and as the
// inet_aton spelling 2130706433). It must classify
// same-origin and count as one origin, not cross-origin
// / multi-target. A double trailing dot stays invalid
// as an IPv4 spelling and is not folded.
func TestLaneBX20261230TrailingDotIPv4(t *testing.T) {
	// Same-origin spellings with a single trailing dot.
	for _, c := range []struct{ pageURL, body string }{
		{"https://127.0.0.1/home", `<a ping="https://127.0.0.1./track">x</a>`},
		{"https://127.0.0.1./home", `<a ping="https://127.0.0.1/track">x</a>`},
		{"https://127.0.0.1/home", `<a ping="https://2130706433./track">x</a>`},
		{"https://127.0.0.1/home", `<a ping="https://127.1./track">x</a>`},
	} {
		got := Analyze([]models.Exchange{page(c.pageURL, c.body)})
		if by := verdicts(got); by[VerdictSameOriginPing].Hits != 1 || len(got) != 1 {
			t.Errorf("trailing-dot IPv4 same-origin %s %q: %+v", c.pageURL, c.body, got)
		}
	}
	// One origin spelled with and without the dot is not
	// multi-target.
	got := Analyze([]models.Exchange{page("https://127.0.0.1/home",
		`<a ping="https://127.0.0.1./a https://2130706433/b">x</a>`)})
	if by := verdicts(got); by[VerdictMultiTargetPing].Hits != 0 ||
		by[VerdictSameOriginPing].Hits != 2 {
		t.Errorf("trailing-dot IPv4 multi-target FP: %+v", got)
	}
	// Positive control: a genuinely cross-origin ping is
	// still flagged, and a double trailing dot is not
	// folded into the loopback origin.
	got = Analyze([]models.Exchange{page("https://127.0.0.1/home",
		`<a ping="https://127.0.0.2./track">x</a>`)})
	if by := verdicts(got); by[VerdictCrossOriginPing].Hits != 1 ||
		by[VerdictSameOriginPing].Hits != 0 {
		t.Errorf("cross-origin control missed: %+v", got)
	}
	got = Analyze([]models.Exchange{page("https://127.0.0.1/home",
		`<a ping="https://127.0.0.1../track">x</a>`)})
	if by := verdicts(got); by[VerdictSameOriginPing].Hits != 0 {
		t.Errorf("double trailing dot folded: %+v", got)
	}
}
