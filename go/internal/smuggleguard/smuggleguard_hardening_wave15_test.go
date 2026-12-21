package smuggleguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave15 AM hardening: a hand-built identity cannot
// smuggle a value past Detail by wearing the
// {redacted}~ prefix Analyze generates; the genuine
// generated shape (8 hex digits) still renders.
func TestWave15DetailRedactedPrefixCannotSmuggle(t *testing.T) {
	e := Entry{Template: "/submit", Method: "POST",
		Verdict: VerdictCLTEBothServed, Loud: true,
		Identities: []string{"{redacted}~FAKELEAKVALUE15"},
		Hits:       1, Statuses: []int{200}}
	if strings.Contains(e.Detail(), "FAKELEAKVALUE15") {
		t.Fatalf("hand-built Detail leaks: %q", e.Detail())
	}
	e.Identities = []string{"{redacted}~0123abcd"}
	if !strings.Contains(e.Detail(), "{redacted}~0123abcd") {
		t.Fatalf("generated redacted label mangled: %q", e.Detail())
	}
}

// Browser URL spellings of one origin/route aggregate:
// backslash path separator, tab-stripped host, and a
// percent-encoded host are the same evidence, and the
// template is the real route, not "/".
func TestWave15BrowserURLSpellingsAggregate(t *testing.T) {
	both := hdr("content-length", "transfer-encoding")
	mk := func(rawURL string) models.Exchange {
		ex := exchange(200, both, hdr())
		ex.URL = rawURL
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk("https://app.example.test/submit"),
		mk(`https://app.example.test\submit`),
		mk("https://app.exam\tple.test/submit"),
		mk("https://%61pp.example.test/submit"),
	})
	if len(entries) != 1 || entries[0].Hits != 4 ||
		entries[0].Template != "/submit" {
		t.Fatalf("browser spellings split: %+v", entries)
	}
	// A different host in a browser spelling still splits.
	entries = Analyze([]models.Exchange{
		mk("https://app.example.test/submit"),
		mk(`https://other.example.test\submit`),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-host browser spelling merged: %+v", entries)
	}
}

// Stacked colon/padding/underscore variants stay loud
// with a fixed label Detail can render.
func TestWave15StackedColonVariantsLoud(t *testing.T) {
	for _, name := range []string{
		" x_transfer_encoding : chunked",
		"transfer - encoding : chunked",
		"\tx-content_length\t: 5",
	} {
		entries := Analyze([]models.Exchange{
			exchange(200, hdr(name), hdr())})
		found := false
		for _, e := range entries {
			if e.Loud && len(e.Headers) == 1 &&
				!strings.Contains(e.Detail(), "{redacted}") {
				found = true
			}
		}
		if !found {
			t.Errorf("stacked variant %q: %+v", name, entries)
		}
	}
}
