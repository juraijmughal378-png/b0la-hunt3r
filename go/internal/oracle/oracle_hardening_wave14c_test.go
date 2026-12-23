package oracle

// Wave 14C (2026-12-22): reflection / public-access /
// shared-baseline control parity. A control body that
// carries the proof value in an encoded spelling the
// leak check would accept — or a spelling only the
// control endpoint produces (base64/hex field, quoted-
// printable error page, fullwidth/zero-width echo,
// case-normalised generic value) — must downgrade a
// raw-spelling leak, never confirm past it. Downgrade
// matching is deliberately broader than proof matching:
// a case-variant generic value in a control kills the
// proof, while the same case variant alone in the
// replay body still does not confirm.

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave14cFullwidth(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == ' ':
			b.WriteRune('\u3000')
		case '!' <= r && r <= '~':
			b.WriteRune(r - '!' + '\uff01')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Encoded spellings in any control leg downgrade.
func TestWave14CEncodedControlsDowngrade(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	email := "alice-private@lab.local"
	pv := []PrivateValue{{Field: "email", Value: email}}
	cases := []struct {
		name  string
		apply func(*Input)
		rule  string
	}{
		{"base64 marker unauthenticated", func(in *Input) {
			in.UnauthenticatedBody = `{"note":"` + base64.StdEncoding.EncodeToString([]byte(marker)) + `"}`
		}, RulePublicAccess},
		{"base64url unpadded marker negative control", func(in *Input) {
			in.NegativeControlBody = `{"echo":"` + base64.RawURLEncoding.EncodeToString([]byte(marker)) + `"}`
		}, RuleReflectedInput},
		{"hex marker baseline", func(in *Input) {
			in.BaselineBodies = []string{`{"note":"` + hex.EncodeToString([]byte(marker)) + `"}`}
		}, RuleSharedBaseline},
		{"quoted-printable email negative control", func(in *Input) {
			in.PrivateValues = pv
			in.NegativeControlBody = `<p>alice-private=40lab.local</p>`
		}, RuleReflectedInput},
		{"fullwidth email unauthenticated", func(in *Input) {
			in.PrivateValues = pv
			in.UnauthenticatedBody = `<p>` + wave14cFullwidth(email) + `</p>`
		}, RulePublicAccess},
		{"zero-width split marker baseline", func(in *Input) {
			in.BaselineBodies = []string{"{\"note\":\"" + marker[:10] + "\u200b" + marker[10:] + "\"}"}
		}, RuleSharedBaseline},
		{"triple percent marker negative control", func(in *Input) {
			in.NegativeControlBody = `{"echo":"` + strings.ReplaceAll(marker, "-", "%25252d") + `"}`
		}, RuleReflectedInput},
		{"octal escape marker unauthenticated", func(in *Input) {
			in.UnauthenticatedBody = `{"note":"` + strings.ReplaceAll(marker, "-", `\055`) + `"}`
		}, RulePublicAccess},
		{"hex email baseline", func(in *Input) {
			in.PrivateValues = pv
			in.BaselineBodies = []string{`{"email":"` + strings.ToUpper(hex.EncodeToString([]byte(email))) + `"}`}
		}, RuleSharedBaseline},
	}
	for _, c := range cases {
		body := `{"body":"` + marker + `","email":"` + email + `"}`
		in := Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: result(200, body)}
		c.apply(&in)
		// When the case targets the private value, drop
		// the registry so the canary cannot decide first.
		if in.PrivateValues != nil {
			in.Registry = nil
			in.Replay = result(200, `{"email":"`+email+`"}`)
		}
		if d := Judge(in); d.Verdict != Inconclusive || d.Rule != c.rule {
			t.Errorf("%s: got %s/%s (%s), want INCONCLUSIVE/%s", c.name, d.Verdict, d.Rule, d.Reason, c.rule)
		}
	}
}

// The same encoded spellings in the replay body are
// still the proof value when controls are clean, and
// encodings of a different value are inert.
func TestWave14CEncodedLeakConfirmsAndLookalikesInert(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	for name, body := range map[string]string{
		"base64 marker": `{"note":"` + base64.StdEncoding.EncodeToString([]byte(marker)) + `"}`,
		"hex marker":    `{"note":"` + hex.EncodeToString([]byte(marker)) + `"}`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay:              result(200, body),
			NegativeControlBody: `{"error":"not found"}`,
			UnauthenticatedBody: `{"error":"unauthenticated"}`})
		if d.Verdict != Confirmed || d.Rule != RuleCanaryMarker {
			t.Errorf("%s leak missed: %+v", name, d)
		}
		if strings.Contains(d.Reason, marker) {
			t.Errorf("%s: raw marker in reason: %+v", name, d)
		}
	}
	email := "alice-private@lab.local"
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues:       []PrivateValue{{Field: "email", Value: email}},
		Replay:              result(200, `{"email":"`+base64.RawStdEncoding.EncodeToString([]byte(email))+`"}`),
		UnauthenticatedBody: `{"error":"unauthenticated"}`})
	if d.Verdict != Confirmed || d.Rule != RulePrivateValue {
		t.Errorf("base64 private-value leak missed: %+v", d)
	}
	// Inert: encodings of someone else's marker/value in
	// a control do not downgrade a clean raw leak.
	_, other := registryWith(t, "carol")
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay:              result(200, `{"body":"`+marker+`"}`),
		NegativeControlBody: `{"echo":"` + base64.StdEncoding.EncodeToString([]byte(other)) + `"}`,
		UnauthenticatedBody: `{"note":"` + hex.EncodeToString([]byte("carol@lab.local")) + `"}`})
	if d.Verdict != Confirmed {
		t.Errorf("lookalike encodings downgraded a clean leak: %+v", d)
	}
}

// A generic (non-email, non-canary) private value that a
// control carries case-normalised is the same data:
// shared/public/reflected. The case variant alone in
// the replay body remains non-proof (proof matching
// stays case-sensitive for generic values).
func TestWave14CControlCaseVariantDowngradesGenericValue(t *testing.T) {
	pv := []PrivateValue{{Field: "address", Value: "12 Rose Street, Muzaffarabad"}}
	raw := result(200, `{"address":"12 Rose Street, Muzaffarabad"}`)
	lower := `{"address":"12 rose street, muzaffarabad"}`
	for name, in := range map[string]Input{
		"baseline":  {BaselineBodies: []string{lower}},
		"public":    {UnauthenticatedBody: lower},
		"reflected": {NegativeControlBody: lower},
	} {
		in.OwnerLabel, in.AccessedAs, in.PrivateValues, in.Replay = "alice", "bob", pv, raw
		if d := Judge(in); d.Verdict != Inconclusive {
			t.Errorf("%s case-variant control confirmed: %+v", name, d)
		}
	}
	// Reflected through the request itself, case-folded.
	res := raw
	res.Exchange.RequestHeaders = []models.HeaderRecord{
		{Name: "Referer", Value: "http://x.test/?q=12+ROSE+STREET,+MUZAFFARABAD", Present: true},
	}
	if d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: pv, Replay: res}); d.Verdict != Inconclusive || d.Rule != RuleReflectedInput {
		t.Errorf("case-folded header reflection confirmed: %+v", d)
	}
	// Proof side unchanged: lower-case-only replay body
	// does not confirm a generic value.
	if d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: pv, Replay: result(200, lower)}); d.Verdict == Confirmed {
		t.Errorf("case-variant generic value confirmed as proof: %+v", d)
	}
}

// A control body past the decode bound still downgrades
// when it carries an encoded spelling: padding a control
// response must not evade the downgrade.
func TestWave14CLargeControlBodyStillDowngrades(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	pad := strings.Repeat("x", maxDecodeBytes+1024)
	for name, control := range map[string]string{
		"entity": pad + strings.ReplaceAll(marker, "-", "&#45;"),
		"base64": pad + base64.StdEncoding.EncodeToString([]byte(marker)),
		"hex":    pad + hex.EncodeToString([]byte(marker)),
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay:              result(200, `{"body":"`+marker+`"}`),
			UnauthenticatedBody: control})
		if d.Verdict != Inconclusive || d.Rule != RulePublicAccess {
			t.Errorf("large %s control evaded downgrade: %+v", name, d)
		}
	}
}

// A control leg that could not be judged blocks
// confirmation (fail-closed, wave 14C): the empty body of
// a failed leg is not a clean control. It does not
// manufacture a verdict where there is no proof, and a
// more specific downgrade (public/shared) still wins.
func TestWave14CControlFailedNeverConfirms(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	body := result(200, `{"body":"`+marker+`"}`)
	for name, in := range map[string]Input{
		"reflection failed": {NegativeControlFailed: true},
		"public failed":     {UnauthenticatedFailed: true},
		"both failed":       {NegativeControlFailed: true, UnauthenticatedFailed: true},
	} {
		in.OwnerLabel, in.AccessedAs, in.Registry, in.Replay = "alice", "bob", reg, body
		if d := Judge(in); d.Verdict != Inconclusive || d.Rule != RuleControlFailed || d.Reportable {
			t.Errorf("%s: got %+v, want INCONCLUSIVE/control_failed", name, d)
		}
		// Twice is still not reportable, rule preserved.
		if d := ConfirmTwice(Judge(in), Judge(in)); d.Reportable || d.Rule != RuleControlFailed {
			t.Errorf("%s twice: %+v", name, d)
		}
	}
	// Private-value proof likewise.
	pv := []PrivateValue{{Field: "email", Value: "alice-private@lab.local"}}
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
		Replay:                result(200, `{"email":"alice-private@lab.local"}`),
		UnauthenticatedFailed: true})
	if d.Verdict != Inconclusive || d.Rule != RuleControlFailed || d.Field != "email" {
		t.Errorf("private control-failed: %+v", d)
	}
	// No proof + failed control: the refusal stands.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(403, `{"error":"forbidden"}`), NegativeControlFailed: true})
	if d.Verdict != NotConfirmed || d.Rule != RuleRefused {
		t.Errorf("refusal masked by failed control: %+v", d)
	}
	// Public proof + failed reflection control: the
	// specific public-access downgrade wins.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: body, UnauthenticatedBody: marker, NegativeControlFailed: true})
	if d.Verdict != Inconclusive || d.Rule != RulePublicAccess {
		t.Errorf("public downgrade masked by failed control: %+v", d)
	}
	// Clean controls still confirm.
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: body, NegativeControlBody: `{"error":"not found"}`,
		UnauthenticatedBody: `{"error":"unauthenticated"}`})
	if d.Verdict != Confirmed {
		t.Errorf("clean controls refused: %+v", d)
	}
}

// More control spellings: named entities, \u{...},
// escaped slash, quoted-printable soft break.
func TestWave14CMoreControlSpellings(t *testing.T) {
	pv := []PrivateValue{{Field: "email", Value: "alice-private@lab.local"}}
	for name, control := range map[string]string{
		"named entity":     `<p>alice-private&commat;lab&period;local</p>`,
		"unicode brace":    `alice-private\u{40}lab.local`,
		"qp soft break":    "alice-private@lab.lo=\ncal",
		"double entity":    `<p>alice-private&amp;#64;lab.local</p>`,
		"double backslash": `alice-private\\u0040lab.local`,
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: pv,
			Replay:              result(200, `{"email":"alice-private@lab.local"}`),
			NegativeControlBody: control})
		if d.Verdict != Inconclusive || d.Rule != RuleReflectedInput {
			t.Errorf("%s control confirmed past: %+v", name, d)
		}
	}
	slashPV := []PrivateValue{{Field: "address", Value: "12/Rose Street"}}
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", PrivateValues: slashPV,
		Replay:              result(200, `{"address":"12/Rose Street"}`),
		UnauthenticatedBody: `{"address":"12\/Rose Street"}`})
	if d.Verdict != Inconclusive || d.Rule != RulePublicAccess {
		t.Errorf("escaped-slash public control confirmed past: %+v", d)
	}
}

// BenchmarkJudgeWave14CControls: encoded-spelling and
// case-fold control matching must not make judging with
// a large baseline corpus quadratic-feeling.
func BenchmarkJudgeWave14CControls(b *testing.B) {
	reg, marker := registryWith(&testing.T{}, "alice")
	baselines := make([]string, 256)
	for i := range baselines {
		baselines[i] = `{"id":"note-` + string(rune('a'+i%26)) +
			`","body":"ordinary baseline content without the marker"}`
	}
	in := Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay:              result(200, `{"body":"`+marker+`"}`),
		BaselineBodies:      baselines,
		NegativeControlBody: `{"error":"not found"}`,
		UnauthenticatedBody: `{"error":"unauthenticated"}`}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if d := Judge(in); d.Verdict != Confirmed {
			b.Fatalf("verdict %s", d.Verdict)
		}
	}
}
