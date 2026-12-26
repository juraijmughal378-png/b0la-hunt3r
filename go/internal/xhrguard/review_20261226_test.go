package xhrguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const reviewBody = `<script>x.open("GET","/api/me")</script>`

func reviewEx(label, method, url string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, Status: 200, URL: url, ResponseBody: reviewBody}
}

func TestReviewMathTwinAndSecretLabels(t *testing.T) {
	got := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/x"),
		reviewEx("𝐚𝐥𝐢𝐜𝐞", "𝐆𝐄𝐓", "https://app.example.test/x"),
	})
	if len(got) != 1 || len(got[0].Identities) != 1 || got[0].Hits != 2 {
		t.Fatalf("math twin split: %+v", got)
	}
	for _, label := range []string{"whsec_abc123secret", "alice,bob", "alice@localhost", "password=hunter2x"} {
		got := Analyze([]models.Exchange{reviewEx(label, "GET", "https://app.example.test/x")})
		if len(got) != 1 {
			t.Fatalf("label %q: %+v", label, got)
		}
		joined := strings.Join(got[0].Identities, ",") + got[0].Detail()
		for _, leak := range []string{"whsec_", "alice,bob", "alice@localhost", "hunter2x"} {
			if strings.Contains(joined, leak) {
				t.Errorf("label %q leaked %q: %s", label, leak, joined)
			}
		}
	}
}

func TestReviewOriginPoolingAndSegments(t *testing.T) {
	got := Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://a.example.test/usr_41/page"),
		reviewEx("bob", "GET", "https://b.example.test/usr_41/page"),
	})
	if len(got) != 2 {
		t.Fatalf("origins pooled: %+v", got)
	}
	for _, e := range got {
		if strings.Contains(e.Template, "usr_41") || len(e.Identities) != 1 {
			t.Errorf("segment/identity leak: %+v", e)
		}
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Template: "/usr_41/whsec_abc123secret", Method: "whsec_abc123secret",
		Verdict: "bogus", Hits: -3,
		Identities: []string{"alice", "alice", "alice@localhost"},
		Statuses:   []int{200, 200, 99999}, Shapes: []string{"whsec_abc123secret"}}
	d := e.Detail()
	for _, leak := range []string{"whsec_", "usr_41", "alice@localhost", "-3", "99999", "opens an XMLHttpRequest"} {
		if strings.Contains(d, leak) {
			t.Errorf("hand-built Detail leaked/claimed %q: %s", leak, d)
		}
	}
	if strings.Count(d, "alice") != 1 {
		t.Errorf("duplicate identities in Detail: %s", d)
	}
	// Positive control: genuine entry still renders its claim.
	good := Analyze([]models.Exchange{reviewEx("alice", "GET", "https://app.example.test/x")})
	if len(good) != 1 || !strings.Contains(good[0].Detail(), "opens an XMLHttpRequest") ||
		!strings.Contains(good[0].Detail(), "alice") {
		t.Fatalf("positive control broken: %+v", good)
	}
}
