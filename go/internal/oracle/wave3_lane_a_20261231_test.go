package oracle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Wave3 lane A adversarial hardening, 2026-12-31.
// Every refusal is paired with a positive control.

// The exchange tag and the recorded owner bind the
// replay to the Input labels, like AccessedAs already
// did: an exchange recorded under the owner with
// Result.AccessedAs empty confirmed as bob's read.
func TestWave3JudgeIdentityBindingFields(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	base := func() Input {
		return Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, `{"body":"`+marker+`"}`)}
	}
	in := base()
	in.Replay.AccessedAs = ""
	in.Replay.Exchange.IdentityLabel = "alice"
	if d := Judge(in); d.Verdict != Inconclusive || d.Rule != RuleSameIdentity {
		t.Fatalf("exchange-tagged-owner verdict %+v", d)
	}
	in = base()
	in.Replay.OwnerLabel = "mallory"
	if d := Judge(in); d.Verdict != Inconclusive || d.Rule != RuleSameIdentity {
		t.Fatalf("recorded-owner-mismatch verdict %+v", d)
	}
	// Positive controls: empty tag (legacy record) and
	// the consistent record still confirm.
	in = base()
	in.Replay.Exchange.IdentityLabel = ""
	if d := Judge(in); d.Verdict != Confirmed {
		t.Fatalf("empty-tag control verdict %+v", d)
	}
	if d := Judge(base()); d.Verdict != Confirmed {
		t.Fatalf("consistent control verdict %+v", d)
	}
}

// A HEAD response carries no body; a recorded one is
// an inconsistent evidence record.
func TestWave3JudgeHeadBodyInconclusive(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	for _, method := range []string{"HEAD", "head", " Head "} {
		in := Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, `{"body":"`+marker+`"}`)}
		in.Replay.Exchange.Method = method
		if d := Judge(in); d.Verdict != Inconclusive {
			t.Errorf("HEAD %q with body verdict %+v", method, d)
		}
	}
	// Positive controls: GET with the same body, and
	// HEAD with no body, judge normally.
	in := Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `{"body":"`+marker+`"}`)}
	if d := Judge(in); d.Verdict != Confirmed {
		t.Fatalf("GET control verdict %+v", d)
	}
	in.Replay = result(200, "")
	in.Replay.Exchange.Method = "HEAD"
	if d := Judge(in); d.Verdict != Inconclusive || d.Rule != RuleEmptyResponse {
		t.Fatalf("HEAD empty control verdict %+v", d)
	}
}

// Control-carrying identity labels are inconclusive,
// never a false NOT_CONFIRMED, and never reach a
// reportable finding.
func TestWave3ControlLabelsNeverJudge(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	in := Input{OwnerLabel: "alice\x1b[31m\nFAKE", AccessedAs: "bob",
		Registry: reg, Replay: result(200, marker)}
	if d := Judge(in); d.Verdict != Inconclusive || d.Rule != RuleSameIdentity {
		t.Fatalf("ansi owner label verdict %+v", d)
	} else if strings.ContainsAny(d.OwnerLabel+d.AccessedAs+d.Reason, "\x1b\n") {
		t.Fatalf("control bytes stored on decision: %+v", d)
	}
	mk := func() Decision {
		return Decision{Verdict: Confirmed, Rule: RuleCanaryMarker,
			Class: ClassObjectRead, OwnerLabel: "alice\nFAKE",
			AccessedAs: "bob", MarkerHash: strings.Repeat("a", 64),
			Reason: "r"}
	}
	if out := ConfirmTwice(mk(), mk()); out.Reportable {
		t.Fatalf("control-label decisions reportable: %+v", out)
	}
	// Positive control: clean labels reproduce.
	clean := mk()
	clean.OwnerLabel = "alice"
	if out := ConfirmTwice(clean, clean); !out.Reportable {
		t.Fatalf("clean control not reportable: %+v", out)
	}
}

// A non-hex MarkerHash binds nothing across runs.
func TestWave3ConfirmTwiceHashShape(t *testing.T) {
	mk := func(hash string) Decision {
		return Decision{Verdict: Confirmed, Rule: RuleCanaryMarker,
			Class: ClassObjectRead, OwnerLabel: "alice",
			AccessedAs: "bob", MarkerHash: hash, Reason: "r"}
	}
	for _, hash := range []string{"x", strings.Repeat("g", 64),
		" abc123 ", "abc-123"} {
		if out := ConfirmTwice(mk(hash), mk(hash)); out.Reportable {
			t.Errorf("hash %q bound into reportable: %+v", hash, out)
		}
		if _, ok := ConfirmTwice(mk(hash), mk(hash)).Finding("https://x.test/1"); ok {
			t.Errorf("hash %q minted a finding", hash)
		}
	}
	// Positive controls: full SHA-256 hex and short
	// legacy hex (bfla validProofHash parity) bind.
	for _, hash := range []string{strings.Repeat("a", 64), "abc123"} {
		if out := ConfirmTwice(mk(hash), mk(hash)); !out.Reportable {
			t.Errorf("hex hash %q refused: %+v", hash, out)
		}
	}
}

// ClassifyCache cannot keep a reportable plain run
// whose labels carry controls.
func TestWave3ClassifyCacheControlLabels(t *testing.T) {
	mk := func(owner string) Decision {
		return Decision{Verdict: Confirmed, Rule: RuleCanaryMarker,
			Class: ClassObjectRead, OwnerLabel: owner,
			AccessedAs: "bob", MarkerHash: strings.Repeat("a", 64),
			Reportable: true, Reproductions: 2, Reason: "r"}
	}
	if out := ClassifyCache(mk("alice\nFAKE"), mk("alice\nFAKE")); out.Reportable {
		t.Fatalf("control-label cache pair reportable: %+v", out)
	}
	if out := ClassifyCache(mk("alice"), mk("alice")); !out.Reportable {
		t.Fatalf("clean cache control refused: %+v", out)
	}
}

// A private-value field name carrying controls is
// sanitised on the Decision; the proof stands.
func TestWave3PrivateFieldSanitised(t *testing.T) {
	in := Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: []PrivateValue{
			{Field: "email\x1b[31m\nFAKE", Value: "alice-private@example.com"}},
		Replay: result(200, `{"email":"alice-private@example.com"}`)}
	d := Judge(in)
	if d.Verdict != Confirmed {
		t.Fatalf("private value verdict %+v", d)
	}
	if strings.ContainsAny(d.Field+d.Reason, "\x1b\n") {
		t.Fatalf("control bytes stored on decision: %+v", d)
	}
}

// CombineMarkerless binds only empty or hex hashes,
// and never control-carrying labels.
func TestWave3CombineMarkerlessBinding(t *testing.T) {
	mk := func(hash, owner string) Decision {
		return Decision{Verdict: Confirmed, Rule: RuleStateDeleted,
			Class: ClassObjectDelete, OwnerLabel: owner,
			AccessedAs: "bob", MarkerHash: hash, Reason: "gone"}
	}
	if out := CombineMarkerless(mk("x", "alice"), mk("x", "alice")); out.Reportable {
		t.Fatalf("non-hex markerless pair reportable: %+v", out)
	}
	if out := CombineMarkerless(mk("", "alice\nFAKE"), mk("", "alice\nFAKE")); out.Reportable {
		t.Fatalf("control-label markerless pair reportable: %+v", out)
	}
	// Positive controls: truly markerless and hex-bound.
	if out := CombineMarkerless(mk("", "alice"), mk("", "alice")); !out.Reportable {
		t.Fatalf("markerless control refused: %+v", out)
	}
	if out := CombineMarkerless(mk("abc123", "alice"), mk("ABC123", "alice")); !out.Reportable {
		t.Fatalf("hex markerless control refused: %+v", out)
	}
}

// JudgeWrite binds the exchange tag / recorded owner
// the same way.
func TestWave3JudgeWriteIdentityBinding(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	_ = reg
	pre := SnapshotFrom(replay.Result{
		OwnerLabel: "alice", AccessedAs: "alice",
		Exchange: models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: "http://x.test/notes/1", Status: 200,
			ResponseBody: `{"body":"` + marker + `"}`}}, marker)
	post := SnapshotFrom(replay.Result{
		OwnerLabel: "alice", AccessedAs: "alice",
		Exchange: models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: "http://x.test/notes/1", Status: 404,
			ResponseBody: `{"error":"not found"}`}}, marker)
	write := func(tag, owner string) replay.Result {
		return replay.Result{OwnerLabel: owner, AccessedAs: "bob",
			Exchange: models.Exchange{IdentityLabel: tag, Method: "DELETE",
				URL: "http://x.test/notes/1", Status: 204}}
	}
	in := WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
		Method: "DELETE", Pre: pre, Post: post, Write: write("alice", "alice")}
	if d := JudgeWrite(in); d.Verdict != Inconclusive {
		t.Fatalf("write exchange tagged owner verdict %+v", d)
	}
	in.Write = write("bob", "mallory")
	if d := JudgeWrite(in); d.Verdict != Inconclusive {
		t.Fatalf("write recorded-owner mismatch verdict %+v", d)
	}
	// Positive control: consistent write record confirms.
	in.Write = write("bob", "alice")
	if d := JudgeWrite(in); d.Verdict != Confirmed {
		t.Fatalf("consistent write control verdict %+v", d)
	}
}

// Deterministic property sweep (wave3 lane A).
func TestWave3ConfirmTwiceProperty(t *testing.T) {
	seed := uint64(0xC0FFEE)
	next := func(n int) int {
		seed = seed*6364136223846793005 + 1442695040888963407
		return int((seed >> 33) % uint64(n))
	}
	verdicts := []Verdict{Confirmed, NotConfirmed, Inconclusive, Verdict("bogus"), ""}
	rules := []string{RuleCanaryMarker, RulePrivateValue, RuleStateDeleted,
		RuleStateAltered, RuleRefused, "", "function_privileged_proof"}
	classes := []Class{ClassObjectRead, ClassObjectDelete, ClassObjectWrite,
		ClassFunctionLevel, ClassCacheLeak, ClassFieldStripped, ""}
	labels := []string{"alice", "bob", "Alice", "alice\nFAKE", "", " alice "}
	hashes := []string{"", "x", "abc123", strings.Repeat("a", 64),
		strings.Repeat("A", 64), " abc123 "}
	fields := []string{"", "email", "email\x1b[31m"}
	mk := func() Decision {
		return Decision{
			Verdict: verdicts[next(len(verdicts))], Rule: rules[next(len(rules))],
			Class: classes[next(len(classes))], OwnerLabel: labels[next(len(labels))],
			AccessedAs: labels[next(len(labels))], MarkerHash: hashes[next(len(hashes))],
			Field: fields[next(len(fields))], Reason: "r",
			Reportable: next(2) == 0, Reproductions: next(4),
		}
	}
	reportable := 0
	for i := 0; i < 20000; i++ {
		a, b := mk(), mk()
		if next(3) == 0 {
			b = a // identical pair sometimes
		}
		out := ConfirmTwice(a, b)
		if !out.Reportable {
			continue
		}
		reportable++
		if a.Verdict != Confirmed || b.Verdict != Confirmed ||
			out.Verdict != Confirmed || out.Reproductions != 2 {
			t.Fatalf("reportable from unconfirmed: %+v + %+v -> %+v", a, b, out)
		}
		if !distinctIdentities(a.OwnerLabel, a.AccessedAs) ||
			labelHasControls(a.OwnerLabel) || labelHasControls(a.AccessedAs) {
			t.Fatalf("reportable with bad labels: %+v", a)
		}
		if a.MarkerHash != "" && !validProofHashShape(a.MarkerHash) {
			t.Fatalf("reportable with non-hex hash: %+v", a)
		}
		if !validConfirmedRuleClass(a) || !validConfirmedRuleClass(b) {
			t.Fatalf("reportable with invalid rule/class: %+v %+v", a, b)
		}
	}
	t.Logf("reportable pairs: %d/20000", reportable)
}
