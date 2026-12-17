package cachedeception

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 43: identity/method padding must not split
// aggregation or inject Detail lines.
func TestWave43IdentityMethodNormalisation(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex(" alice ", " get ", "https://app.example.test/account.css", 200, privateBody),
		ex("alice\nFAKE", "G ET", "https://app.example.test/account.css", 200, privateBody),
	}))
	if e.Method != "GET" || e.Hits != 2 ||
		len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("entry = %+v", e)
	}
	if strings.Contains(e.Detail(), "\n") {
		t.Fatalf("detail injection: %q", e.Detail())
	}
}

// The private-body scan is bounded: an oversized body is
// not decoded unbounded in the roll-up; the shape is
// still inventoried as served, never loud on a body that
// was not judged.
func TestWave43HugeBodyBounded(t *testing.T) {
	huge := `{"blob":"` + strings.Repeat("A", 9<<20) +
		`","email":"alice@example.test"}`
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account.css", 200, huge),
	}))
	if e.Verdict != VerdictStaticSuffixServed {
		t.Fatalf("oversized body judged private: %+v", e)
	}
}

// Host spellings of one authority (percent-encoded,
// loopback forms) group into one entry.
func TestWave43HostFolding(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://%61pp.example.test/account.css", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/account.css", 200, privateBody),
	}))
	if e.Endpoint != "https://app.example.test/account" || e.Hits != 2 {
		t.Fatalf("entry = %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://127.0.0.1:8080/account.css", 200, privateBody),
		ex("alice", "GET", "http://localhost:8080/account.css", 200, privateBody),
	}))
	if e.Hits != 2 {
		t.Fatalf("loopback spellings split: %+v", e)
	}
}

// Suffix/segment spelling boundaries: encoded private
// segment and double suffix count; lookalike suffixes
// and dotted stems do not.
func TestWave43SuffixSpellings(t *testing.T) {
	for _, url := range []string{
		"https://app.example.test/acc%6funt.css",
		"https://app.example.test/account.css.css",
		"https://app.example.test/account.CSS",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", url, 200, privateBody),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Fatalf("%s: %+v", url, e)
		}
	}
	for _, url := range []string{
		"https://app.example.test/account.cssx",
		"https://app.example.test/account.min.css",
		"https://app.example.test/account.css/extra",
		"https://app.example.test/accounting.css",
	} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", url, 200, privateBody),
		}); len(got) != 0 {
			t.Fatalf("%s inventoried: %+v", url, got)
		}
	}
}

// Private-field judgement: nested/array fields and
// capitalised names count; lookalike names, trailing
// garbage and JSONP wrappers do not. Reordering the
// recordings does not change the output.
func TestWave43PrivateFieldShapesAndDeterminism(t *testing.T) {
	loud := []string{
		`{"data":[{"Email":"alice@example.test"}]}`,
		`{"user":{"authToken":"x"}}`,
	}
	for _, body := range loud {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/account.css", 200, body),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Fatalf("body %s: %+v", body, e)
		}
	}
	quiet := []string{
		`{"tokenized":true,"mailing":1}`,
		`{"email":"alice@example.test"} trailing`,
		`cb({"email":"alice@example.test"})`,
		`{"note":"email balance token"}`,
	}
	for _, body := range quiet {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/account.css", 200, body),
		}))
		if e.Verdict != VerdictStaticSuffixServed {
			t.Fatalf("body %s judged private: %+v", body, e)
		}
	}
	exchanges := []models.Exchange{
		ex("bob", "GET", "https://app.example.test/orders/42.css", 404, ""),
		ex("alice", "GET", "https://app.example.test/account.css", 200, privateBody),
		ex("alice", "HEAD", "https://app.example.test/account.css", 200, ""),
	}
	first := Analyze(exchanges)
	second := Analyze([]models.Exchange{exchanges[2], exchanges[0], exchanges[1]})
	if len(first) != len(second) {
		t.Fatalf("reorder changed count: %+v vs %+v", first, second)
	}
	for i := range first {
		if first[i].Verdict != second[i].Verdict ||
			first[i].Endpoint != second[i].Endpoint ||
			first[i].Method != second[i].Method ||
			first[i].Hits != second[i].Hits {
			t.Fatalf("reorder changed output: %+v vs %+v", first, second)
		}
	}
}
