package cachedeception

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AF second pass: encoding layers. A
// double-encoded static suffix (/account%252ecss) and a
// double-encoded private segment (/%2561ccount.css)
// reach the private handler behind a decoding layer
// while a cache keys the encoded spelling as static.
func TestLaneAFDoubleEncodedSuffix20261229b(t *testing.T) {
	body := `{"email":"alice@example.test","balance":42}`
	for _, path := range []string{"/account%252ecss", "/%2561ccount.css"} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test" + path, Status: 200,
			ResponseBody: body,
		}})
		if len(es) != 1 || es[0].Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Errorf("path %s: got %v, want one %s entry", path, es, VerdictPrivateWithStaticSuffixServed)
		}
	}
	// Positive controls: a public segment double-encoded
	// stays ignored, and the plain spelling still counts.
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/public%252ecss", Status: 200,
		ResponseBody: body,
	}})
	if len(es) != 0 {
		t.Errorf("public double-encoded: got %v, want none", es)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/account.css", Status: 200,
		ResponseBody: body,
	}})
	if len(es) != 1 || es[0].Verdict != VerdictPrivateWithStaticSuffixServed {
		t.Errorf("plain: got %v, want %s", es, VerdictPrivateWithStaticSuffixServed)
	}
}
