package oracle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func probeResult(status int, url, reqBody, body string) replay.Result {
	return replay.Result{Exchange: models.Exchange{
		IdentityLabel: "bob", Method: "GET", URL: url,
		RequestBody: reqBody, Status: status, ResponseBody: body,
	}}
}

func TestWave2JudgeSelfAccessNeverConfirms(t *testing.T) {
	reg := canary.NewRegistry()
	c, err := reg.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, accessed := range []string{"alice", "ALICE", " alice "} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: accessed, Registry: reg,
			Replay: probeResult(200, "http://x.test/n/1", "", `{"body":"`+c.Marker+`"}`)})
		if d.Verdict == Confirmed {
			t.Errorf("canary self-access as %q confirmed: %+v", accessed, d)
		}
		d = Judge(Input{OwnerLabel: "alice", AccessedAs: accessed,
			PrivateValues: []PrivateValue{{Field: "email", Value: "alice@lab.local"}},
			Replay:        probeResult(200, "http://x.test/n/1", "", `{"email":"alice@lab.local"}`)})
		if d.Verdict == Confirmed {
			t.Errorf("private-value self-access as %q confirmed: %+v", accessed, d)
		}
	}
}

func TestWave2JudgeCleanProofNotMaskedByDowngradedOne(t *testing.T) {
	reg := canary.NewRegistry()
	shared := "b0la-canary-" + strings.Repeat("0", 32)
	clean := "b0la-canary-" + strings.Repeat("f", 32)
	for _, m := range []string{shared, clean} {
		if err := reg.Register(canary.Canary{Marker: m, OwnerLabel: "alice"}); err != nil {
			t.Fatal(err)
		}
	}
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		BaselineBodies: []string{`{"body":"` + shared + `"}`},
		Replay:         probeResult(200, "http://x.test/n/1", "", `{"a":"`+shared+`","b":"`+clean+`"}`)})
	if d.Verdict != Confirmed || d.MarkerHash != canary.Hash(clean) {
		t.Errorf("clean marker masked by shared one: %+v", d)
	}

	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: []PrivateValue{
			{Field: "email", Value: "alice@lab.local"},
			{Field: "phone", Value: "+92-300-1234567"},
		},
		BaselineBodies: []string{`{"email":"alice@lab.local"}`},
		Replay:         probeResult(200, "http://x.test/n/1", "", `{"email":"alice@lab.local","phone":"+92-300-1234567"}`)})
	if d.Verdict != Confirmed || d.Field != "phone" {
		t.Errorf("clean private value masked by shared one: %+v", d)
	}
}

func TestWave2JudgeEmailSubstringOfOtherMailbox(t *testing.T) {
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: []PrivateValue{{Field: "email", Value: "alice@lab.local"}},
		Replay:        probeResult(200, "http://x.test/n/1", "", `{"email":"malice@lab.local"}`)})
	if d.Verdict == Confirmed {
		t.Errorf("different mailbox containing owner email as substring confirmed: %+v", d)
	}
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: []PrivateValue{{Field: "email", Value: "alice@lab.local"}},
		Replay:        probeResult(200, "http://x.test/n/1", "", `{"email":"alice@lab.local.evil.test"}`)})
	if d.Verdict == Confirmed {
		t.Errorf("different domain containing owner email as prefix confirmed: %+v", d)
	}
	// Free-text leak still confirms.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: []PrivateValue{{Field: "email", Value: "alice@lab.local"}},
		Replay:        probeResult(200, "http://x.test/n/1", "", `{"note":"contact alice@lab.local please"}`)})
	if d.Verdict != Confirmed {
		t.Errorf("free-text email leak must confirm: %+v", d)
	}
}

func TestWave2JudgeEncodedReflectionAndLeak(t *testing.T) {
	// Percent-encoded private value in request, decoded echo in body.
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: []PrivateValue{{Field: "email", Value: "alice@lab.local"}},
		Replay:        probeResult(200, "http://x.test/search?q=alice%40lab.local", "", `{"q":"alice@lab.local"}`)})
	if d.Verdict == Confirmed {
		t.Errorf("percent-encoded reflected private value confirmed: %+v", d)
	}
	// JSON-escaped private value in body is still the value.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: []PrivateValue{{Field: "email", Value: "alice@lab.local"}},
		Replay:        probeResult(200, "http://x.test/n/1", "", `{"email":"alice\u0040lab.local"}`)})
	if d.Verdict != Confirmed {
		t.Errorf("JSON-escaped private value leak missed: %+v", d)
	}
	// JSON-escaped canary in body is still the marker.
	reg := canary.NewRegistry()
	c, _ := reg.MintFor("alice")
	escaped := `\u0062` + c.Marker[1:]
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: probeResult(200, "http://x.test/n/1", "", `{"body":"`+escaped+`"}`)})
	if d.Verdict != Confirmed {
		t.Errorf("JSON-escaped canary leak missed: %+v", d)
	}
	// Escaped marker in baseline downgrades a raw leak.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		BaselineBodies: []string{`{"body":"` + escaped + `"}`},
		Replay:         probeResult(200, "http://x.test/n/1", "", `{"body":"`+c.Marker+`"}`)})
	if d.Verdict == Confirmed {
		t.Errorf("marker shared via escaped baseline confirmed: %+v", d)
	}
}

func TestWave2FindingGateAndCacheBinding(t *testing.T) {
	once := Decision{Verdict: Confirmed, Class: ClassObjectRead, Rule: RuleCanaryMarker,
		OwnerLabel: "alice", AccessedAs: "bob", Reportable: true, Reproductions: 1,
		MarkerHash: strings.Repeat("a", 64)}
	if _, ok := once.Finding("/n/1"); ok {
		t.Error("Finding minted with Reproductions=1")
	}
	self := once
	self.AccessedAs, self.Reproductions = "ALICE", 2
	if _, ok := self.Finding("/n/1"); ok {
		t.Error("Finding minted for self-access")
	}
	if _, ok := self.WriteFinding("/n/1"); ok {
		t.Error("WriteFinding minted for self-access")
	}
	// ConfirmTwice of two self-access confirmations.
	d := ConfirmTwice(self, self)
	if d.Reportable {
		t.Errorf("ConfirmTwice made self-access reportable: %+v", d)
	}
	// ClassifyCache: fresh confirming a DIFFERENT marker does
	// not exclude cache for the plain marker.
	plain := once
	plain.Reproductions = 2
	fresh := plain
	fresh.MarkerHash = strings.Repeat("b", 64)
	out := ClassifyCache(plain, fresh)
	if out.Verdict == Confirmed && out.Reportable {
		t.Errorf("ClassifyCache kept reportable on different-marker fresh run: %+v", out)
	}
}

func TestWave2ExtractTrailingGarbage(t *testing.T) {
	if got := ExtractPrivateValues(`{"email":"alice@lab.local"} {"email":"bob@lab.local"}`); len(got) != 0 {
		t.Errorf("trailing second document extracted: %+v", got)
	}
	if p := MarkerFieldPath(`{"a":"b0la-canary-x"} garbage`, "b0la-canary-x"); p != "" {
		t.Errorf("MarkerFieldPath on trailing-garbage body = %q", p)
	}
}

func TestWave2OwnerLabelCaseAndEmailBoundaries(t *testing.T) {
	reg := canary.NewRegistry()
	c, _ := reg.MintFor("alice")
	d := Judge(Input{OwnerLabel: " Alice ", AccessedAs: "bob", Registry: reg,
		Replay: probeResult(200, "http://x.test/n/1", "", `{"body":"`+c.Marker+`"}`)})
	if d.Verdict != Confirmed || d.OwnerLabel != "Alice" {
		t.Errorf("owner label case/whitespace variant must still match registry: %+v", d)
	}
	for _, body := range []string{
		`{"note":"mail alice@lab.local."}`,
		`{"note":"mailto:alice@lab.local"}`,
		`{"note":"(alice@lab.local)"}`,
	} {
		d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
			PrivateValues: []PrivateValue{{Field: "email", Value: "alice@lab.local"}},
			Replay:        probeResult(200, "http://x.test/n/1", "", body)})
		if d.Verdict != Confirmed {
			t.Errorf("whole-mailbox occurrence in %s missed: %+v", body, d)
		}
	}
	// Percent-encoded marker in body is a leak; the same
	// spelling in the negative control downgrades it.
	enc := strings.Replace(c.Marker, "-", "%2d", 1)
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: probeResult(200, "http://x.test/n/1", "", `{"next":"/n/`+enc+`"}`)})
	if d.Verdict != Confirmed {
		t.Errorf("percent-encoded canary leak missed: %+v", d)
	}
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		NegativeControlBody: `{"echo":"` + enc + `"}`,
		Replay:              probeResult(200, "http://x.test/n/1", "", `{"body":"`+c.Marker+`"}`)})
	if d.Verdict == Confirmed {
		t.Errorf("marker echoed encoded by negative control confirmed: %+v", d)
	}
}
