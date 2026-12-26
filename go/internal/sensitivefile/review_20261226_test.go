package sensitivefile

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReview20261226DisguisedFileAndMethod(t *testing.T) {
	for _, u := range []string{
		"https://lab.test/.𝐞nv",
		"https://lab.test/.ᴇnv",
		"https://lab.test/.ⓔnv",
		"https://lab.test/.env\u0301",
		"https://lab.test/𝐜onfig.php",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictServed {
			t.Errorf("%q: entries=%+v, want one served", u, entries)
		}
	}
	entries := Analyze([]models.Exchange{ex("alice", "𝐆𝐄𝐓", "https://lab.test/.env", 200)})
	if len(entries) != 1 || entries[0].Method != "GET" {
		t.Errorf("math method: %+v, want one GET entry", entries)
	}
	if got := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/.env.example", 200)}); len(got) != 0 {
		t.Errorf("shareable template: %+v, want none", got)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/.env", 200),
		ex("𝐚lice", "GET", "https://lab.test/.env", 200),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 {
		t.Errorf("identity twin: %+v, want one identity", entries)
	}
}

func TestReview20261226SecretLabelsAndSegments(t *testing.T) {
	for _, label := range []string{"whsec_abc123secret", "npm_abc123secret", "hf_abc123secret", "sk_live_abc123", "rk_live_abc123", "alice,bob", "alice@localhost"} {
		entries := Analyze([]models.Exchange{ex(label, "GET", "https://lab.test/.env", 200)})
		if len(entries) != 1 {
			t.Fatalf("%q: %+v", label, entries)
		}
		joined := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
		if strings.Contains(joined, label) || strings.Contains(joined, "abc123") {
			t.Errorf("label %q leaked: %s", label, joined)
		}
	}
	for _, seg := range []string{"whsec_abc123secret", "alice@localhost"} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/"+seg+"/.env", 200)})
		if len(entries) != 1 {
			t.Fatalf("%q: %+v", seg, entries)
		}
		if strings.Contains(entries[0].Endpoint, seg) {
			t.Errorf("segment %q leaked in endpoint %q", seg, entries[0].Endpoint)
		}
	}
	entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/api/.env", 200)})
	if len(entries) != 1 || !strings.Contains(entries[0].Endpoint, "/api/.env") {
		t.Errorf("control: %+v", entries)
	}
}

func TestReview20261226HostPooling(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/.env", 403),
		ex("bob", "GET", "https://еxample.test/.env", 200),
	})
	if len(entries) != 2 {
		t.Errorf("homograph host pooled: %+v, want 2 entries", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://xn--mnchen-3ya.test/.env", 403),
		ex("bob", "GET", "https://münchen.test/.env", 200),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Errorf("punycode/unicode split: %+v, want 1 entry 2 hits", entries)
	}
}

func TestReview20261226HandBuiltDetail(t *testing.T) {
	e := Entry{Method: "GET", Endpoint: "https://lab.test/.env", Verdict: VerdictServed, Kind: KindDotEnv,
		Identities: []string{"alice", "alice"}, Hits: -3, Statuses: []int{403, 403}}
	d := e.Detail()
	if strings.Contains(d, "served a 2xx") || strings.Contains(d, "-3") || strings.Contains(d, "403, 403") || strings.Contains(d, "alice, alice") {
		t.Errorf("hand-built served detail overclaims: %s", d)
	}
	e = Entry{Method: "GET", Endpoint: "https://lab.test/.env", Verdict: VerdictRefused, Kind: KindDotEnv,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if d := e.Detail(); strings.Contains(d, "refused every") {
		t.Errorf("hand-built refused detail overclaims: %s", d)
	}
	e = Entry{Method: "GET", Endpoint: "https://lab.test/.env", Verdict: VerdictServed, Kind: KindDotEnv,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if d := e.Detail(); !strings.Contains(d, "served a 2xx") {
		t.Errorf("control detail: %s", d)
	}
}
