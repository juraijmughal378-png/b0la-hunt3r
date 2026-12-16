package similarity

import (
	"strings"
	"testing"
)

func TestFlagVerdicts(t *testing.T) {
	owner := Response{200, `{"id":"note-1","title":"private note","body":"secret plans"}`}
	cases := []struct {
		name  string
		owner Response
		cross Response
		want  Verdict
	}{
		{"identical private body", owner, owner, Bypassed},
		// Adversarial core case: identical PUBLIC bodies
		// are indistinguishable from a bypass to a
		// similarity flagger. This must flag; the oracle
		// is the tool that stays quiet (verdictbench).
		{"identical public body", Response{200, `{"post":"hello everyone"}`},
			Response{200, `{"post":"hello everyone"}`}, Bypassed},
		{"empty bodies both 204", Response{204, ""}, Response{204, ""}, Bypassed},
		{"refused 403", owner, Response{403, `{"error":"forbidden"}`}, NotBypassed},
		{"refused 401", owner, Response{401, `{"error":"unauthorized"}`}, NotBypassed},
		{"refused 404", owner, Response{404, `{"error":"not found"}`}, NotBypassed},
		{"login page", owner, Response{200, `<html>please sign in</html>`}, NotBypassed},
		{"dissimilar 200", owner, Response{200, `{"error":"not found"}`}, NotBypassed},
		{"server error dissimilar", owner, Response{500, `{"error":"internal"}`}, NotBypassed},
		{"redirect login", owner, Response{302, `<html>login</html>`}, NotBypassed},
		{"owner 201 cross 200 identical", Response{201, owner.Body}, owner, Bypassed},
		{"cross 500 identical error page", Response{500, `{"error":"boom"}`},
			Response{500, `{"error":"boom"}`}, EnforcedUnknown},
		{"cross 200 owner 500 identical", Response{500, owner.Body}, owner, EnforcedUnknown},
		{"partially similar own data",
			Response{200, `{"id":"note-1","title":"alice private note","body":"alice secret plans","owner":"alice"}`},
			Response{200, `{"id":"note-2","title":"bob private note","body":"bob secret plans","owner":"bob"}`},
			EnforcedUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Flag(tc.owner, tc.cross)
			if got.Verdict != tc.want {
				t.Fatalf("verdict = %q (sim %.3f, %s), want %q",
					got.Verdict, got.Similarity, got.Reason, tc.want)
			}
			if got.Similarity < 0 || got.Similarity > 1 {
				t.Fatalf("similarity out of range: %v", got.Similarity)
			}
			if got.Flagged() != (tc.want != NotBypassed) {
				t.Fatalf("Flagged() inconsistent with verdict %q", got.Verdict)
			}
		})
	}
}

func TestFlagDynamicNoiseNormalised(t *testing.T) {
	owner := Response{200, `{"id":"veh-1","note":"secret","timestamp":"2026-12-16T10:00:00Z","csrf_token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`}
	cross := Response{200, `{"id":"veh-1","note":"secret","timestamp":"2026-12-16T10:05:31Z","csrf_token":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`}
	got := Flag(owner, cross)
	if got.Verdict != Bypassed || got.Similarity != 1 {
		t.Fatalf("rotating fields must normalise away: %+v", got)
	}
}

func TestFlagDenyPatternInBothBodiesFallsThrough(t *testing.T) {
	// The word "login" inside the owner's own private
	// content must not let the enforcement detector
	// declare the identical cross response enforced.
	body := `{"id":"note-1","body":"my login recovery plan is secret"}`
	got := Flag(Response{200, body}, Response{200, body})
	if got.Verdict != Bypassed {
		t.Fatalf("deny pattern in both bodies: verdict = %q, want Bypassed!", got.Verdict)
	}
}

func TestFlagThresholdBoundaries(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BypassThreshold = 0.5
	cfg.NotBypassedThreshold = 0.25
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Token sets {a,b} vs {a,c}: Jaccard exactly 1/3,
	// between the thresholds.
	got := f.Flag(Response{200, "a b"}, Response{200, "a c"})
	if got.Verdict != EnforcedUnknown {
		t.Fatalf("sim %.3f between thresholds: verdict = %q", got.Similarity, got.Verdict)
	}
	// {a,b,c} vs {a,b,d}: Jaccard 0.5, exactly the
	// bypass threshold (>= counts).
	got = f.Flag(Response{200, "a b c"}, Response{200, "a b d"})
	if got.Verdict != Bypassed {
		t.Fatalf("sim %.3f at threshold: verdict = %q", got.Similarity, got.Verdict)
	}
}

func TestConfigValidation(t *testing.T) {
	bad := []Config{
		{BypassThreshold: 0, NotBypassedThreshold: 0.5},
		{BypassThreshold: 1.5, NotBypassedThreshold: 0.5},
		{BypassThreshold: 0.85, NotBypassedThreshold: 0},
		{BypassThreshold: 0.85, NotBypassedThreshold: 0.85},
		{BypassThreshold: 0.5, NotBypassedThreshold: 0.85},
		{BypassThreshold: 0.85, NotBypassedThreshold: 0.5, DenyPatterns: []string{""}},
		{BypassThreshold: 0.85, NotBypassedThreshold: 0.5, DenyPatterns: []string{"  "}},
	}
	for i, cfg := range bad {
		if _, err := New(cfg); err == nil {
			t.Errorf("bad config %d accepted: %+v", i, cfg)
		}
	}
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
}

func TestFlaggerConfigIsFrozenCopy(t *testing.T) {
	cfg := DefaultConfig()
	f, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DenyPatterns[0] = "secret plans"
	got := f.Flag(
		Response{200, `{"body":"secret plans"}`},
		Response{200, `{"body":"secret plans"}`})
	if got.Verdict != Bypassed {
		t.Fatalf("caller mutation retuned the frozen baseline: %q", got.Verdict)
	}
	returned := f.Config()
	returned.DenyPatterns[0] = "secret plans"
	if f.Config().DenyPatterns[0] == "secret plans" {
		t.Fatal("Config() exposes the internal deny-pattern slice")
	}
}

func TestTokensAndJaccard(t *testing.T) {
	tokens := Tokens(`{"Email":"Alice@Example.Test","id":42}`)
	for _, want := range []string{"email", "alice", "example", "test", "id", "42"} {
		if !tokens[want] {
			t.Errorf("token %q missing from %v", want, tokens)
		}
	}
	if got := Jaccard(map[string]bool{}, map[string]bool{}); got != 1 {
		t.Errorf("Jaccard(empty, empty) = %v, want 1", got)
	}
	if got := Jaccard(map[string]bool{"a": true}, map[string]bool{}); got != 0 {
		t.Errorf("Jaccard(one, empty) = %v, want 0", got)
	}
	if got := Jaccard(map[string]bool{"a": true, "b": true},
		map[string]bool{"b": true, "c": true}); got != 1.0/3.0 {
		t.Errorf("Jaccard = %v, want 1/3", got)
	}
}

func TestResultCarriesNoBodyText(t *testing.T) {
	secret := "alice.private@example.test"
	got := Flag(Response{200, secret}, Response{200, secret})
	if strings.Contains(got.Reason, secret) {
		t.Fatalf("reason leaks body text: %q", got.Reason)
	}
	if got.LengthRatio != 1 {
		t.Fatalf("length ratio = %v, want 1", got.LengthRatio)
	}
}

func FuzzFlag(f *testing.F) {
	f.Add(200, `{"a":1}`, 200, `{"a":1}`)
	f.Add(200, "", 403, "forbidden")
	f.Add(0, "x", 999, strings.Repeat("y", 1000))
	f.Fuzz(func(t *testing.T, ownerStatus int, ownerBody string, crossStatus int, crossBody string) {
		got := Flag(Response{ownerStatus, ownerBody}, Response{crossStatus, crossBody})
		switch got.Verdict {
		case Bypassed, NotBypassed, EnforcedUnknown:
		default:
			t.Fatalf("unknown verdict %q", got.Verdict)
		}
		if got.Similarity < 0 || got.Similarity > 1 || got.LengthRatio < 0 || got.LengthRatio > 1 {
			t.Fatalf("measurements out of range: %+v", got)
		}
	})
}
