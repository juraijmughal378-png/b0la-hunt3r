package evidence

import (
	"strings"
	"testing"
)

// Fuzzed reason/endpoint text must never break out of
// the HTML report or leak into artefacts unescaped.
func FuzzHTMLReportEscaping(f *testing.F) {
	f.Add("normal reason", "http://127.0.0.1/notes/1")
	f.Add("<script>alert(1)</script>", "http://127.0.0.1/<script>")
	f.Add(`"><img src=x onerror=alert(1)>`, "http://127.0.0.1/notes/1?a=\"><svg>")
	f.Fuzz(func(t *testing.T, reason, endpoint string) {
		in, _ := confirmedInput(t)
		in.Decision.Reason = reason
		in.Baseline.URL = endpoint
		in.First.Exchange.URL = endpoint
		in.Second.Exchange.URL = endpoint
		pack, err := Build(in)
		if err != nil {
			// Invalid URLs etc. are refused by the
			// proof contract — correct behaviour.
			return
		}
		if strings.Contains(pack.HTML, "<script") || strings.Contains(pack.HTML, "<img") ||
			strings.Contains(pack.HTML, "<svg") {
			t.Fatalf("unescaped payload in HTML for reason=%q endpoint=%q", reason, endpoint)
		}
		if _, err := pack.SARIF(); err != nil {
			t.Fatalf("sarif: %v", err)
		}
	})
}
