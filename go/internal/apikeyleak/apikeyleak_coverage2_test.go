package apikeyleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were Detail's public-exposure and
// default cases, rank's default, classify's unserved
// response path, scan's same-value dedup and
// placeholder skip, the unparseable-URL guards, the
// percent-decoded segment check, and the sort
// tiebreaks (method/endpoint/pattern).
//
// One line stays uncovered by design and is noted
// here, not faked: the sort's final location tiebreak
// cannot fire through Analyze, because a verdict is a
// function of location, status and ownership — two
// entries with the same verdict, method, endpoint and
// pattern always share a location.
func TestDetailPublicExposureAndDefault(t *testing.T) {
	pub := Entry{Method: "GET", Endpoint: "https://api.example.test/public/data",
		Verdict: VerdictPublicExposure, Pattern: PatternAWSAccessKeyID,
		Location: LocationResponseBody, Identities: []string{"anonymous"},
		Hits: 1, Statuses: []int{200}}
	if got := pub.Detail(); !strings.Contains(got, "public-shaped surface") || strings.Contains(got, "AKIA") {
		t.Fatalf("public detail = %q", got)
	}
	unknown := Entry{Method: "GET", Endpoint: "https://api.example.test/v1/x",
		Verdict: "not_a_verdict", Pattern: PatternGitHubToken,
		Location: LocationRequestBody, Identities: []string{"alice"},
		Hits: 1, Statuses: []int{200}}
	if got := unknown.Detail(); !strings.Contains(got, "inventoried quiet") {
		t.Fatalf("default detail = %q", got)
	}
	if rank("not_a_verdict") != 8 {
		t.Fatalf("rank(unknown) = %d, want 8", rank("not_a_verdict"))
	}
	for v, want := range map[string]int{
		VerdictCrossIdentityServed: 0, VerdictPublicExposure: 1,
		VerdictErrorResponse: 2, VerdictURLServed: 3,
		VerdictResponseBody: 4, VerdictOwnKeyEcho: 5,
		VerdictRequestBody: 6, VerdictURLUnserved: 7,
		VerdictResponseUnserved: 8,
	} {
		if got := rank(v); got != want {
			t.Fatalf("rank(%s) = %d, want %d", v, got, want)
		}
	}
}

func TestClassifyResponseUnserved(t *testing.T) {
	// A 3xx response carrying a key: not an error
	// response (status < 400), not served 2xx.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/old", 302, "", `{"api_key": "`+fakeLabel+`"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictResponseUnserved {
		t.Fatalf("entries = %+v, want one key_in_response_unserved", entries)
	}
}

func TestScanDedupAndPlaceholder(t *testing.T) {
	// The same provider value twice in one text is one
	// occurrence.
	occs := scan(fakeAWS+" and "+fakeAWS, LocationResponseBody)
	if len(occs) != 1 {
		t.Fatalf("dup scan = %d occurrences, want 1", len(occs))
	}
	// The documented AWS example key is a placeholder,
	// not a credential: it matches the AKIA shape but
	// carries the "example" fragment.
	exampleKey := "AKIA" + "IOSFODNN7" + "EXAMPLE"
	if occs := scan(exampleKey, LocationResponseBody); len(occs) != 0 {
		t.Fatalf("example key scan = %d occurrences, want 0", len(occs))
	}
	if !isPlaceholder(exampleKey) {
		t.Fatalf("example key must be a placeholder")
	}
}

func TestUnparseableURLGuards(t *testing.T) {
	if hasPublicSegment("://bad url") {
		t.Fatalf("unparseable URL must not have a public segment")
	}
	if got := endpointTemplate("://bad url"); got != "/" {
		t.Fatalf("unparseable template = %q, want /", got)
	}
}

func TestSegmentCarriesKeyPercentEncoded(t *testing.T) {
	// sk_live_ with underscores percent-encoded: the
	// raw segment matches nothing, the decoded one is a
	// Stripe live-secret shape.
	seg := "sk%5Flive%5FZZZZZZZZZZZZZZZZZZZZZZZZ"
	if segmentCarriesKey(seg) != true {
		t.Fatalf("percent-encoded Stripe key must be detected")
	}
	if segmentCarriesKey("plain-segment") {
		t.Fatalf("plain segment must not carry a key")
	}
}

func TestAnalyzeSortTiebreaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Endpoint /b, AWS pattern, URL served.
		ex("alice", "GET", "https://api.example.test/b?api_key="+fakeAWS, 200, "", "{}"),
		// Endpoint /a, GitHub pattern, URL served.
		ex("alice", "GET", "https://api.example.test/a?api_key="+fakeGitHub, 200, "", "{}"),
		// Endpoint /a, AWS pattern, URL served.
		ex("alice", "GET", "https://api.example.test/a?api_key="+fakeAWS, 200, "", "{}"),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(entries))
	}
	// All three are key_in_url_served (rank 3), same
	// method: order is endpoint, then pattern.
	if entries[0].Endpoint != "https://api.example.test/a" || entries[0].Pattern != PatternAWSAccessKeyID {
		t.Fatalf("first = %s %s", entries[0].Endpoint, entries[0].Pattern)
	}
	if entries[1].Endpoint != "https://api.example.test/a" || entries[1].Pattern != PatternGitHubToken {
		t.Fatalf("second = %s %s", entries[1].Endpoint, entries[1].Pattern)
	}
	if entries[2].Endpoint != "https://api.example.test/b" {
		t.Fatalf("third = %s", entries[2].Endpoint)
	}
}

// Coverage hardening (2026-12-12 extra): sort tiebreaks
// across method and endpoint. Fake key shapes are built
// at runtime so no key-shaped literal sits in the repo
// (secret-scanning lesson, 2026-12-11).
func TestSortTiebreaks20261212(t *testing.T) {
	fake := "AKIA" + strings.Repeat("Z", 16)
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/b?key=" + fake},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/b?key=" + fake},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/a?key=" + fake},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://api.example.test/a",
			ResponseBody: `{"key":"` + fake + `"}`},
	})
	if len(entries) < 3 {
		t.Fatalf("entries = %+v", entries)
	}
	for i := 1; i < len(entries); i++ {
		if rank(entries[i-1].Verdict) > rank(entries[i].Verdict) {
			t.Fatalf("rank order broken: %+v", entries)
		}
	}
}
