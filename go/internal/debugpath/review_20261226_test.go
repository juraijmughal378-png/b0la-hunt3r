package debugpath

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReview20261226DisguisedSegmentAndMethod(t *testing.T) {
	// Math-bold / small-cap / circled / combining-mark spellings of a
	// debug segment, and a math-bold method, must judge as the text
	// they spell. Positive control: plain actuator still fires,
	// ordinary segment stays quiet.
	for _, u := range []string{
		"https://lab.test/𝐚ctuator",
		"https://lab.test/ᴀctuator",
		"https://lab.test/ⓐctuator",
		"https://lab.test/actuator\u0301",
		"https://lab.test/🄰ctuator",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictServed {
			t.Errorf("%q: entries=%+v, want one served", u, entries)
		}
	}
	entries := Analyze([]models.Exchange{ex("alice", "𝐆𝐄𝐓", "https://lab.test/actuator/env", 200)})
	if len(entries) != 1 || entries[0].Method != "GET" {
		t.Errorf("math method: %+v, want one GET entry", entries)
	}
	if got := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/environmental", 200)}); len(got) != 0 {
		t.Errorf("ordinary segment: %+v, want none", got)
	}
	// Identity twin in math-bold aggregates with the plain label.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/actuator/env", 200),
		ex("𝐚lice", "GET", "https://lab.test/actuator/env", 200),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 1 {
		t.Errorf("identity twin: %+v, want one identity", entries)
	}
}

func TestReview20261226SecretLabelsAndSegments(t *testing.T) {
	for _, label := range []string{"whsec_abc123secret", "npm_abc123secret", "hf_abc123secret", "sk_live_abc123", "rk_live_abc123", "alice,bob", "alice@localhost"} {
		entries := Analyze([]models.Exchange{ex(label, "GET", "https://lab.test/actuator/env", 200)})
		if len(entries) != 1 {
			t.Fatalf("%q: %+v", label, entries)
		}
		joined := strings.Join(entries[0].Identities, ",") + entries[0].Detail()
		if strings.Contains(joined, label) || strings.Contains(joined, "abc123") {
			t.Errorf("label %q leaked: %s", label, joined)
		}
	}
	for _, seg := range []string{"whsec_abc123secret", "usr_41", "42.json", "doc-9", "alice@localhost"} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/"+seg+"/actuator", 200)})
		if len(entries) != 1 {
			t.Fatalf("%q: %+v", seg, entries)
		}
		if strings.Contains(entries[0].Endpoint, seg) {
			t.Errorf("segment %q leaked in endpoint %q", seg, entries[0].Endpoint)
		}
	}
	// Positive control: ordinary route words survive.
	entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/api/actuator", 200)})
	if len(entries) != 1 || !strings.Contains(entries[0].Endpoint, "/api/actuator") {
		t.Errorf("control: %+v", entries)
	}
}

func TestReview20261226HostPooling(t *testing.T) {
	// Cyrillic homograph host is a different origin: must not pool.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://example.test/actuator", 403),
		ex("bob", "GET", "https://еxample.test/actuator", 200),
	})
	if len(entries) != 2 {
		t.Errorf("homograph host pooled: %+v, want 2 entries", entries)
	}
	// Punycode and unicode spellings of one host pool.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://xn--mnchen-3ya.test/actuator", 403),
		ex("bob", "GET", "https://münchen.test/actuator", 200),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Errorf("punycode/unicode split: %+v, want 1 entry 2 hits", entries)
	}
}

func TestReview20261226HandBuiltDetail(t *testing.T) {
	// Served claim refuted by its own statuses; negative hits and
	// duplicate identities/statuses must not inflate.
	e := Entry{Method: "GET", Endpoint: "https://lab.test/actuator", Verdict: VerdictServed, Kind: KindActuator,
		Identities: []string{"alice", "alice"}, Hits: -3, Statuses: []int{403, 403}}
	d := e.Detail()
	if strings.Contains(d, "served a 2xx") || strings.Contains(d, "-3") || strings.Contains(d, "403, 403") || strings.Contains(d, "alice, alice") {
		t.Errorf("hand-built served detail overclaims: %s", d)
	}
	e = Entry{Method: "GET", Endpoint: "https://lab.test/actuator", Verdict: VerdictRefused, Kind: KindActuator,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if d := e.Detail(); strings.Contains(d, "refused every") {
		t.Errorf("hand-built refused detail overclaims: %s", d)
	}
	// Positive control: consistent served entry still asserts.
	e = Entry{Method: "GET", Endpoint: "https://lab.test/actuator", Verdict: VerdictServed, Kind: KindActuator,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if d := e.Detail(); !strings.Contains(d, "served a 2xx") {
		t.Errorf("control detail: %s", d)
	}
}
