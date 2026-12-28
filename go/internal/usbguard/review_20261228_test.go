package usbguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: aggregation must scope to the origin
// parsePage actually accepted. Percent-encoded hosts and
// tab-in-scheme URLs parse for scanning, so their origin
// key must not collapse to "" and pool distinct origins;
// a default port is the same origin and must not split.
func TestReview20261228OriginKeyCanonical(t *testing.T) {
	mk := func(url string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			Status: 200, URL: url, ResponseBody: reviewBody}
	}
	distinct := [][2]string{
		{"https://%61.example.test/x", "https://%62.example.test/x"},
		{"ht\ttp://a.example.test/x", "ht\ttp://b.example.test/x"},
		{"https://app.example.test:8443/x", "https://app.example.test/x"},
	}
	for _, pair := range distinct {
		got := Analyze([]models.Exchange{mk(pair[0]), mk(pair[1])})
		if len(got) != 2 {
			t.Fatalf("distinct origins pooled %q + %q: %+v", pair[0], pair[1], got)
		}
	}
	same := [][2]string{
		{"https://app.example.test:443/x", "https://app.example.test/x"},
		{"http://app.example.test:80/x", "http://app.example.test/x"},
		{"https://%61pp.example.test/x", "https://app.example.test/x"},
	}
	for _, pair := range same {
		got := Analyze([]models.Exchange{mk(pair[0]), mk(pair[1])})
		if len(got) != 1 || got[0].Hits != 2 {
			t.Fatalf("same origin split %q + %q: %+v", pair[0], pair[1], got)
		}
	}
	// Positive controls: known quiet stays quiet, known
	// loud stays loud.
	quiet := Analyze([]models.Exchange{mk("https://app.example.test/x")})
	if len(quiet) != 1 || quiet[0].Verdict != VerdictRequestDevice || quiet[0].Loud {
		t.Fatalf("quiet control: %+v", quiet)
	}
	loud := Analyze([]models.Exchange{mk("http://app.example.test/x")})
	if len(loud) != 1 || loud[0].Verdict != VerdictInsecureContext || !loud[0].Loud {
		t.Fatalf("loud control: %+v", loud)
	}
}
