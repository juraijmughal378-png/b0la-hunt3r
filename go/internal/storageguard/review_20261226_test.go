package storageguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const reviewBody = `localStorage.setItem("theme", value);`

func reviewEx(identity, method, url string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, Status: 200, URL: url, ResponseBody: reviewBody}
}

func TestReviewLabelsAndMethodFold(t *testing.T) {
	for _, label := range []string{"whsec_abc123secret", "alice,bob", "alice@localhost", "password=hunter2secret"} {
		got := Analyze([]models.Exchange{reviewEx(label, "GET", "https://app.example.test/x")})
		if len(got) != 1 {
			t.Fatalf("%q: entries=%d", label, len(got))
		}
		if strings.Contains(got[0].Detail(), label) || strings.Contains(strings.Join(got[0].Identities, ","), label) {
			t.Errorf("label %q printed verbatim: %+v", label, got[0])
		}
	}
	got := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/x"),
		reviewEx("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "https://app.example.test/x"),
	})
	if len(got) != 1 || len(got[0].Identities) != 1 || got[0].Hits != 2 {
		t.Errorf("math twin split: %+v", got)
	}
	got = Analyze([]models.Exchange{reviewEx("alice", "GET", "https://app.example.test/x")})
	if len(got) != 1 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Errorf("control broken: %+v", got)
	}
}

func TestReviewOriginPoolingAndSegments(t *testing.T) {
	// Origin pooling with loud-wins merge is pinned
	// behaviour for storageguard (wave61); not changed.
	got := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://one.example.test/x"),
		reviewEx("bob", "GET", "https://two.example.test/x"),
	})
	if len(got) != 1 || got[0].Hits != 2 {
		t.Errorf("pinned origin merge broken: %+v", got)
	}
	for _, seg := range []string{"usr_41", "42.json", "doc-9", "alice@localhost"} {
		got := Analyze([]models.Exchange{reviewEx("alice", "GET", "https://app.example.test/"+seg)})
		if len(got) == 1 && strings.Contains(got[0].Template, seg) {
			t.Errorf("segment %q printed: %s", seg, got[0].Template)
		}
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/x/whsec_abc123secret", Method: "whsec_abc123secret", Verdict: "bogus",
		Identities: []string{"alice", "alice", "whsec_abc123secret"}, Hits: -3, Statuses: []int{200, 200, 99999},
		Shapes: []string{"whsec_abc123secret"}}
	d := e.Detail()
	if strings.Contains(d, "whsec_abc123secret") || strings.Contains(d, "-3") || strings.Contains(d, "99999") {
		t.Errorf("hand-built Detail leaked/inflated: %s", d)
	}
	if strings.Count(d, "alice") != 1 {
		t.Errorf("duplicate identities in Detail: %s", d)
	}
}
