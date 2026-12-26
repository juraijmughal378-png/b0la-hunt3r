package shareguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(label, method, url string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200,
		URL: url, ResponseBody: `<script>navigator.share({})</script>`}
}

// Math-bold / small-cap / circled identity twins must not
// split one identity; newer secret prefixes and
// credential-pair labels must not print.
func TestReviewIdentityFoldingAndRedaction(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/x"),
		reviewEx("𝐚lice", "GET", "https://app.example.test/x"),
		reviewEx("ᴀlice", "GET", "https://app.example.test/x"),
		reviewEx("ⓐlice", "GET", "https://app.example.test/x"),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 {
		t.Fatalf("identity twin split: %+v", entries)
	}
	for _, label := range []string{
		"whsec_abc123xyz", "npm_abc123xyz", "hf_abc123xyz",
		"glpat-abc123xyz", "pypi-abc123xyz", "xoxe-abc123xyz",
		"password=hunter2x", "alice:hunter2x", "alice@localhost",
	} {
		entries := Analyze([]models.Exchange{
			reviewEx(label, "GET", "https://app.example.test/x"),
		})
		if len(entries) != 1 {
			t.Fatalf("label %q: entries %+v", label, entries)
		}
		if strings.Contains(entries[0].Detail(), label) ||
			strings.Contains(strings.Join(entries[0].Identities, ","), label) {
			t.Errorf("label %q leaked: %+v detail %s", label, entries[0], entries[0].Detail())
		}
	}
	// Positive control: ordinary label stays readable.
	entries = Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/x"),
	})
	if len(entries) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("positive control: %+v", entries)
	}
}

// Secret-shaped template segments with newer prefixes
// must not print.
func TestReviewTemplateSecretSegment(t *testing.T) {
	for _, seg := range []string{"whsec_abc123xyz", "npm_abc123xyz", "alice@localhost"} {
		entries := Analyze([]models.Exchange{
			reviewEx("alice", "GET", "https://app.example.test/"+seg),
		})
		if len(entries) != 1 || strings.Contains(entries[0].Template, seg) {
			t.Errorf("segment %q leaked: %+v", seg, entries)
		}
	}
}

// Hand-built Detail must not print secrets, negative or
// duplicated counts, or claim a verdict it does not hold.
func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/x/whsec_abc123xyz", Method: "whsec_abc123xyz",
		Verdict: VerdictShare, Hits: -3,
		Identities: []string{"alice", "alice", "whsec_abc123xyz"},
		Statuses:   []int{200, 200, 999},
		Shapes:     []string{"whsec_abc123xyz"}}
	d := e.Detail()
	if strings.Contains(d, "whsec_abc123xyz") || strings.Contains(d, "-3") ||
		strings.Count(d, "alice") != 1 || strings.Contains(d, "999") {
		t.Errorf("hand-built detail leaks/inflates: %s", d)
	}
	unknown := Entry{Template: "/x", Method: "GET", Verdict: "bogus", Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if strings.Contains(unknown.Detail(), "uses Web Share") {
		t.Errorf("unknown verdict claimed share: %s", unknown.Detail())
	}
}
