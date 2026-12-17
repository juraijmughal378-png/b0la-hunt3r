package sri

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave29Page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200, URL: url, ResponseBody: body}
}

// Wave 29: a leading-zero default port and expanded /
// 4-in-6 IPv6 spellings of the page host false-positived
// as cross-origin. A non-default port still is.
func TestWave29SameOriginSpellingsNotCross(t *testing.T) {
	same := []struct{ page, src string }{
		{"https://example.com/page", "https://example.com:0443/x.js"},
		{"http://example.com/page", "http://example.com:080/x.js"},
		{"https://[::1]/page", "https://[0:0:0:0:0:0:0:1]/x.js"},
		{"https://127.0.0.1/page", "https://[::ffff:127.0.0.1]/x.js"},
		{"https://example.com/page", "https://EXAMPLE.com./x.js"},
	}
	for _, tc := range same {
		body := `<script src="` + tc.src + `"></script>`
		if got := Analyze([]models.Exchange{wave29Page(tc.page, body)}); len(got) != 0 {
			t.Errorf("page %q src %q = %+v, want same-origin silence", tc.page, tc.src, got)
		}
	}
	body := `<script src="https://example.com:8443/x.js"></script>`
	got := Analyze([]models.Exchange{wave29Page("https://example.com/page", body)})
	if len(got) != 1 || got[0].Verdict != VerdictScriptNoIntegrity {
		t.Errorf("non-default port = %+v, want cross-origin loud", got)
	}
	// Scheme alone is the mixed axis, not cross-origin:
	// http same-host on https is mixed-active only.
	body = `<script src="http://example.com/x.js"></script>`
	got = Analyze([]models.Exchange{wave29Page("https://example.com/page", body)})
	if len(got) != 1 || got[0].Verdict != VerdictMixedActive {
		t.Errorf("same-host mixed = %+v, want mixed-active only", got)
	}
}

// Browsers percent-decode the host; a %-spelled CDN
// host must be judged (decoded), not skipped, and
// userinfo must never reach the recorded host.
func TestWave29PercentEncodedHostJudged(t *testing.T) {
	body := `<script src="https://user:SECRET29@%63dn.example.net/x.js"></script>`
	got := Analyze([]models.Exchange{wave29Page("https://example.com/page", body)})
	if len(got) != 1 || got[0].Verdict != VerdictScriptNoIntegrity {
		t.Fatalf("pct host = %+v, want loud", got)
	}
	if len(got[0].Hosts) != 1 || got[0].Hosts[0] != "cdn.example.net" ||
		strings.Contains(got[0].Detail(), "SECRET29") {
		t.Errorf("host recording wrong/leaky: %+v", got[0])
	}
	body = `<script src="https://%65xample.com/x.js"></script>`
	if got := Analyze([]models.Exchange{wave29Page("https://example.com/page", body)}); len(got) != 0 {
		t.Errorf("pct same-origin = %+v, want silence", got)
	}
}

func TestWave29LabelAndMethodInjectionNormalised(t *testing.T) {
	ex := wave29Page("https://example.com/page",
		`<script src="https://cdn.example.net/x.js"></script>`)
	ex.IdentityLabel = " alice\nFAKE-LOG-LINE "
	ex.Method = "get"
	got := Analyze([]models.Exchange{ex})
	if len(got) != 1 || strings.Contains(got[0].Detail(), "\n") ||
		got[0].Method != "GET" {
		t.Errorf("injection survived: %+v", got)
	}
}

func TestWave29IntegrityDigestBoundaries(t *testing.T) {
	good := "sha256-" + strings.Repeat("A", 43) + "="
	body := `<script src="https://cdn.example.net/x.js" integrity="` + good + `"></script>`
	got := Analyze([]models.Exchange{wave29Page("https://example.com/page", body)})
	if len(got) != 1 || got[0].Verdict != VerdictIntegrityObserved {
		t.Errorf("valid sha256 = %+v, want observed", got)
	}
	for _, bad := range []string{
		"sha256-" + strings.Repeat("A", 44),       // 33 bytes
		"sha256-" + strings.Repeat("A", 42) + "=", // 31 bytes
		"md5-" + strings.Repeat("A", 22) + "==",   // unknown algo
		"sha256-" + strings.Repeat("-", 43) + "=", // urlsafe alphabet
	} {
		body := `<script src="https://cdn.example.net/x.js" integrity="` + bad + `"></script>`
		got := Analyze([]models.Exchange{wave29Page("https://example.com/page", body)})
		if len(got) != 1 || got[0].Verdict != VerdictScriptNoIntegrity {
			t.Errorf("integrity %q = %+v, want loud no-integrity", bad, got)
		}
	}
}

func TestWave29StatusBoundariesAndDeterminism(t *testing.T) {
	body := `<script src="https://cdn.example.net/x.js"></script>`
	for status, want := range map[int]int{199: 0, 200: 1, 299: 1, 300: 0, 404: 0} {
		ex := wave29Page("https://example.com/page", body)
		ex.Status = status
		if got := Analyze([]models.Exchange{ex}); len(got) != want {
			t.Errorf("status %d: %d entries, want %d", status, len(got), want)
		}
	}
	ex := wave29Page("https://example.com/page", body)
	if first, second := Analyze([]models.Exchange{ex}), Analyze([]models.Exchange{ex}); !reflect.DeepEqual(first, second) {
		t.Fatal("Analyze is not deterministic")
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil exchanges = %+v", got)
	}
}
