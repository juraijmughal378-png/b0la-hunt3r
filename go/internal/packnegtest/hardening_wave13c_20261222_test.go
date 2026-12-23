package packnegtest

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/evidence"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/negtest"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Wave13C (2026-12-22) adapter hardening. Each test pins
// a gap found by probing the pack->negtest adapter the
// way a crafted or sloppy evidence pack would: secrets
// riding in URLs and skip reasons, verdict/rule records
// that contradict themselves, ambiguous exchanges, and
// cross-finding collisions that used to fail the whole
// suite instead of skipping one finding.

func wave13cOne(t *testing.T, in PackFinding) Result {
	t.Helper()
	return Convert([]PackFinding{in})
}

func wave13cSkipped(t *testing.T, in PackFinding, wantSub string) Skipped {
	t.Helper()
	res := wave13cOne(t, in)
	if len(res.Findings) != 0 || len(res.Skipped) != 1 {
		t.Fatalf("result = %+v, want exactly one skip", res)
	}
	if wantSub != "" && !strings.Contains(res.Skipped[0].Reason, wantSub) {
		t.Fatalf("reason = %q, want substring %q", res.Skipped[0].Reason, wantSub)
	}
	return res.Skipped[0]
}

// Skip reasons are reported and logged by callers, so a
// reason must never quote the accessed URL: the query
// string and fragment are exactly where tokens ride, and
// a matrix parameter is a session id in the path. The
// same applies to free-text rule/verdict/identity values
// beside a skip.
func TestWave13CSkipReasonsNeverQuoteSecrets(t *testing.T) {
	const secret = "s3cr3t-value-12345"
	for name, mutate := range map[string]func(*PackFinding){
		"query token": func(f *PackFinding) {
			f.URL = "https://lab.example.com/api/v1/orders/42?access_token=" + secret
		},
		"fragment token": func(f *PackFinding) {
			f.URL = "https://lab.example.com/api/v1/orders/42#access_token=" + secret
		},
		"userinfo": func(f *PackFinding) {
			f.URL = "https://alice:" + secret + "@lab.example.com/api/v1/orders/42"
		},
		"matrix session": func(f *PackFinding) {
			f.URL = "https://lab.example.com/api/v1/orders/42;jsessionid=" + secret
		},
		"matrix encoded name": func(f *PackFinding) {
			f.URL = "https://lab.example.com/api/v1/orders/42;%6asessionid=" + secret
		},
		"template matrix session": func(f *PackFinding) {
			f.URL = ""
			f.URLTemplate = "/api/v1/orders/42;session_id=" + secret
		},
		"unparseable": func(f *PackFinding) {
			f.URL = "https://lab.example.com/api/v1/orders/%zz?token=" + secret
		},
		"no path": func(f *PackFinding) {
			f.URL = "https://lab.example.com?token=" + secret
		},
	} {
		in := confirmed()
		mutate(&in)
		s := wave13cSkipped(t, in, "")
		if strings.Contains(s.Reason, secret) {
			t.Fatalf("%s: skip reason leaks the secret: %q", name, s.Reason)
		}
		if strings.Contains(s.Reason, "lab.example.com") {
			t.Fatalf("%s: skip reason quotes the URL: %q", name, s.Reason)
		}
	}

	// A rule is free text in a crafted pack: newline log
	// injection and secret-shaped rules are withheld,
	// while a plain known rule still rides along.
	in := confirmed()
	in.Verdict = "NOT_CONFIRMED"
	in.Rule = "access_refused\nFAKE LOG LINE " + secret
	s := wave13cSkipped(t, in, "NOT_CONFIRMED")
	if strings.Contains(s.Reason, secret) || strings.Contains(s.Reason, "\n") ||
		strings.Contains(s.Reason, "FAKE LOG") {
		t.Fatalf("rule injection reached the reason: %q", s.Reason)
	}
	in.Rule = "ghp_" + strings.Repeat("a", 36)
	s = wave13cSkipped(t, in, "NOT_CONFIRMED")
	if strings.Contains(s.Reason, "ghp_") {
		t.Fatalf("secret-shaped rule reached the reason: %q", s.Reason)
	}
	in.Rule = "access_refused"
	s = wave13cSkipped(t, in, "access_refused")

	// Unknown verdicts and same-identity labels are quoted
	// only in plain enum/label shape, never verbatim.
	in = confirmed()
	in.Verdict = secret + strings.Repeat("x", 64)
	s = wave13cSkipped(t, in, "unknown verdict")
	if strings.Contains(s.Reason, secret) {
		t.Fatalf("unknown verdict quoted verbatim: %q", s.Reason)
	}
	in = confirmed()
	in.Owner, in.Attacker = secret, secret
	s = wave13cSkipped(t, in, "same identity")
	if strings.Contains(s.Reason, secret) {
		t.Fatalf("same-identity reason quotes the label: %q", s.Reason)
	}
}

// Only an http/https accessed URL (host dropped, base URL
// from the environment) or a bare absolute path converts.
// Other schemes, scheme-relative and opaque forms, a
// hostless scheme URL, userinfo, an empty fragment and
// literal whitespace/backslash are ambiguous records,
// never silently reinterpreted as an HTTP path.
func TestWave13CURLSchemeAndShape(t *testing.T) {
	for _, raw := range []string{
		"file:///etc/passwd",
		"ftp://lab.example.com/api/v1/orders/42",
		"ws://lab.example.com/api/v1/orders/42",
		"//lab.example.com/api/v1/orders/42",
		"https:///api/v1/orders/42",
		"https:api/v1/orders/42",
		"https://alice:pw@lab.example.com/api/v1/orders/42",
		"/api/v1/orders/42#",
		"/api/v1/or ders/42",
		`/api\v1\orders\42`,
		"api/v1/orders/42",
	} {
		in := confirmed()
		in.URL = raw
		wave13cSkipped(t, in, "")
	}
	for raw, wantPath := range map[string]string{
		"https://lab.example.com/api/v1/orders/42":     "/api/v1/orders/42",
		"HTTPS://LAB.example.com/API/Orders/42":        "/API/Orders/42",
		"http://lab.example.com:8080/api/v1/orders/42": "/api/v1/orders/42",
		"/api/v1/orders/42":                            "/api/v1/orders/42",
		"/api/v1/orders/42;v=2":                        "/api/v1/orders/42;v=2",
	} {
		in := confirmed()
		in.URL = raw
		res := wave13cOne(t, in)
		if len(res.Findings) != 1 || res.Findings[0].URLTemplate != wantPath {
			t.Fatalf("URL %q: result = %+v, want path %q", raw, res, wantPath)
		}
	}
}

// The shared-baseline downgrade and every known
// refusal/downgrade rule contradict a CONFIRMED verdict,
// in any spelling the adapter accepts for verdicts. A
// contradictory record is not a proven hole and must not
// be pinned; confirming and unknown custom rules convert.
func TestWave13CSharedAndInconsistentRules(t *testing.T) {
	for _, rule := range []string{
		"shared_baseline", " Shared_Baseline ", "SHARED-BASELINE",
		"shared\tbaseline", "shared.baseline",
		"access_refused", "no_private_data", "transport_error",
		"server_error", "redirect", "reflected_input",
		"public_access", "unproven_2xx", "empty_response",
		"object_without_marker", "cache_leak", "same_identity",
		"state_unchanged", "state_ambiguous", "no_canary_pre_state",
		"function_refused", "function_public_access",
		"function_no_privileged_proof", "function_not_reproduced",
	} {
		in := confirmed()
		in.Rule = rule
		wave13cSkipped(t, in, "")
	}
	for _, rule := range []string{
		"canary_marker_match", "owner_private_value_match",
		"state_deleted_by_other", "state_altered_by_other",
		"function_privileged_proof", "function_state_effect_verified",
		"custom_operator_rule", "",
	} {
		in := confirmed()
		in.Rule = rule
		if res := wave13cOne(t, in); len(res.Findings) != 1 {
			t.Fatalf("rule %q: result = %+v, want conversion", rule, res)
		}
	}
}

// Pack verdict spellings are read the same way direct
// verdicts are: case/space variants of confirmed still
// get the reproduction gate (not a false "not
// reportable"), and a shared-baseline rule variant still
// downgrades.
func TestWave13CFromContractVerdictSpellings(t *testing.T) {
	pack := confirmedPack()
	pack.Contract.Oracle.Verdict = " Confirmed "
	res := Convert([]PackFinding{FromPack(pack)})
	if len(res.Findings) != 1 {
		t.Fatalf("case-variant confirmed pack: %+v", res)
	}
	pack.Contract.Reproduction.SecondRunConfirmed = false
	res = Convert([]PackFinding{FromPack(pack)})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "not reportable") {
		t.Fatalf("unreproduced case-variant pack: %+v", res)
	}
	pack = confirmedPack()
	pack.Contract.Oracle.Verdict = "REFUSED"
	res = Convert([]PackFinding{FromPack(pack)})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "NOT_CONFIRMED") {
		t.Fatalf("case-variant refused pack: %+v", res)
	}
	pack = confirmedPack()
	pack.Contract.Oracle.Rule = "Shared-Baseline"
	res = Convert([]PackFinding{FromPack(pack)})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "shared-downgraded") {
		t.Fatalf("shared rule variant pack: %+v", res)
	}
}

// Exchanges are the provenance of the finding. Two
// different accessed exchanges, an accessed exchange not
// made as the attacker, or a reproduction of a different
// request make the pack ambiguous: skip, never last-wins.
// Baseline ambiguity only stops the status being
// borrowed; it does not block the finding.
func TestWave13CFromContractExchangeAmbiguity(t *testing.T) {
	accessed := proofcontract.Exchange{
		Role: proofcontract.RoleAccessed, Identity: "bob", Method: "GET",
		URL: "https://lab.example.com/api/v1/orders/42", Status: 200,
	}

	pack := confirmedPack()
	other := accessed
	other.URL = "https://lab.example.com/api/v1/orders/99"
	pack.Contract.Exchanges = append(pack.Contract.Exchanges, other)
	res := Convert([]PackFinding{FromPack(pack)})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "ambiguous") {
		t.Fatalf("conflicting accessed exchanges: %+v", res)
	}

	// Byte-identical duplicates are one exchange recorded
	// twice, not ambiguity.
	pack = confirmedPack()
	pack.Contract.Exchanges = append(pack.Contract.Exchanges, accessed)
	if res := Convert([]PackFinding{FromPack(pack)}); len(res.Findings) != 1 {
		t.Fatalf("identical accessed duplicate: %+v", res)
	}

	for name, identity := range map[string]string{"owner": "alice", "empty": "", "third": "carol"} {
		pack = confirmedPack()
		pack.Contract.Exchanges[1].Identity = identity
		res = Convert([]PackFinding{FromPack(pack)})
		if len(res.Findings) != 0 || len(res.Skipped) != 1 {
			t.Fatalf("accessed identity %s (%q): %+v", name, identity, res)
		}
	}

	pack = confirmedPack()
	pack.Contract.Exchanges[2].URL = "https://lab.example.com/api/v1/orders/99"
	res = Convert([]PackFinding{FromPack(pack)})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "reproduction") {
		t.Fatalf("reproduction of a different request: %+v", res)
	}

	// Baseline for a different object, as a different
	// identity, or with a conflicting duplicate: the
	// finding converts, the status is not borrowed.
	for name, mutate := range map[string]func(*evidence.Pack){
		"different object": func(p *evidence.Pack) {
			p.Contract.Exchanges[0].URL = "https://lab.example.com/api/v1/orders/99"
			p.Contract.Exchanges[0].Status = 201
		},
		"different identity": func(p *evidence.Pack) {
			p.Contract.Exchanges[0].Identity = "bob"
			p.Contract.Exchanges[0].Status = 201
		},
		"conflicting duplicate": func(p *evidence.Pack) {
			dup := p.Contract.Exchanges[0]
			dup.Status = 201
			p.Contract.Exchanges = append(p.Contract.Exchanges, dup)
		},
	} {
		pack = confirmedPack()
		mutate(&pack)
		f := FromPack(pack)
		if f.OwnerStatus != 0 {
			t.Fatalf("%s: OwnerStatus = %d, want 0 (not borrowed)", name, f.OwnerStatus)
		}
		if res := Convert([]PackFinding{f}); len(res.Findings) != 1 {
			t.Fatalf("%s: result = %+v, want conversion", name, res)
		}
	}
}

// An explicit canary env that squats on another finding's
// token env used to pass Convert and then fail the whole
// Generate. The squatting finding is skipped; the rest
// of the suite still generates. Sharing one canary env
// across cases stays allowed (one planted marker).
func TestWave13CCanaryTokenCrossCollision(t *testing.T) {
	squat := confirmed()
	squat.CanaryEnv = "BOLA_NEGTEST_TOKEN_CAROL"
	other := confirmed()
	other.URL = "https://lab.example.com/api/v1/invoices/7"
	other.Owner, other.Attacker = "carol", "dave"

	suite, res, err := Generate([]PackFinding{squat, other}, negtest.Options{})
	if err != nil {
		t.Fatalf("Generate: %v (skipped %+v)", err, res.Skipped)
	}
	if len(suite.Cases) != 1 || suite.Cases[0].Owner != "carol" {
		t.Fatalf("cases = %+v, want only the carol case", suite.Cases)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Index != 0 ||
		!strings.Contains(res.Skipped[0].Reason, "canary") {
		t.Fatalf("skipped = %+v, want the squatting finding", res.Skipped)
	}

	a, b := confirmed(), confirmed()
	a.CanaryEnv = "SHARED_CANARY"
	b.CanaryEnv = "SHARED_CANARY"
	b.URL = "https://lab.example.com/api/v1/invoices/7"
	if res := Convert([]PackFinding{a, b}); len(res.Findings) != 2 {
		t.Fatalf("shared canary env: %+v, want both converted", res)
	}
}

// negtest caps a suite at 500 cases. Convert keeps the
// first 500 in deterministic order and skips the excess
// with a reason, instead of handing Generate a batch it
// must reject whole.
func TestWave13CCap500(t *testing.T) {
	inputs := make([]PackFinding, 0, 501)
	for i := 0; i < 501; i++ {
		in := confirmed()
		in.URL = fmt.Sprintf("https://lab.example.com/api/v1/orders/%d", 1000+i)
		inputs = append(inputs, in)
	}
	res := Convert(inputs)
	if len(res.Findings) != 500 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "500") {
		t.Fatalf("findings=%d skipped=%+v, want 500 + 1 cap skip",
			len(res.Findings), res.Skipped)
	}
	// The kept set does not depend on input order.
	reversed := make([]PackFinding, 0, len(inputs))
	for i := len(inputs) - 1; i >= 0; i-- {
		reversed = append(reversed, inputs[i])
	}
	res2 := Convert(reversed)
	if !reflect.DeepEqual(res.Findings, res2.Findings) {
		t.Fatal("cap kept-set differs by input order")
	}
	// The kept batch is exactly what negtest accepts.
	suite, err := negtest.Generate(res.Findings, negtest.Options{})
	if err != nil || len(suite.Cases) != 500 {
		t.Fatalf("negtest.Generate(kept): err=%v cases=%d, want 500", err, len(suite.Cases))
	}
}

// Duplicate cases that differ only in suite-affecting
// fields beyond the old sort key (owner status, status
// sets, canary env, content type) must resolve to the
// same kept finding in any input order, and status sets
// / content type are canonicalised in the converted
// finding.
func TestWave13CDeterministicDuplicateChoice(t *testing.T) {
	a := confirmed()
	a.OwnerStatus = 201
	a.EnforcedStatuses = []int{404, 403, 404}
	a.ContentType = "Application/JSON"
	a.RequestBody = `{"note":"a"}`
	b := confirmed()
	b.OwnerStatus = 200
	b.EnforcedStatuses = []int{403}
	b.CanaryEnv = "ORDER_CANARY"
	b.RequestBody = `{"note":"a"}`

	suite1, res1, err := Generate([]PackFinding{a, b}, negtest.Options{})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	suite2, res2, err := Generate([]PackFinding{b, a}, negtest.Options{})
	if err != nil {
		t.Fatalf("Generate shuffled: %v", err)
	}
	if !reflect.DeepEqual(res1.Findings, res2.Findings) {
		t.Fatalf("kept duplicate differs by order:\n%+v\n%+v", res1.Findings, res2.Findings)
	}
	if suite1.GoTest != suite2.GoTest || suite1.Manifest != suite2.Manifest {
		t.Fatal("suite artefacts differ by input order")
	}
	if len(res1.Findings) != 1 {
		t.Fatalf("findings = %+v, want 1 kept duplicate", res1.Findings)
	}
	// Canonical forms: status set sorted/deduped, content
	// type lower-cased, whichever copy was kept.
	kept := res1.Findings[0]
	if kept.ContentType != "" && kept.ContentType != "application/json" {
		t.Fatalf("content type not canonical: %q", kept.ContentType)
	}
	for i := 1; i < len(kept.EnforcedStatuses); i++ {
		if kept.EnforcedStatuses[i-1] >= kept.EnforcedStatuses[i] {
			t.Fatalf("enforced statuses not sorted/deduped: %v", kept.EnforcedStatuses)
		}
	}

	// Same finding, status spelling variants only: the
	// converted findings are identical.
	c := confirmed()
	c.EnforcedStatuses = []int{404, 403, 404}
	c.UnauthenticatedStatuses = []int{404, 401, 404}
	d := confirmed()
	d.EnforcedStatuses = []int{403, 404}
	d.UnauthenticatedStatuses = []int{401, 404}
	rc, rd := Convert([]PackFinding{c}), Convert([]PackFinding{d})
	if !reflect.DeepEqual(rc.Findings, rd.Findings) {
		t.Fatalf("status spelling variants convert differently:\n%+v\n%+v",
			rc.Findings, rd.Findings)
	}
}

// Oversized descriptor fields are skipped with a bounded
// generic reason, not a trial-validation error quoting
// the whole value into logs.
func TestWave13COversizedFieldsGenericReasons(t *testing.T) {
	long := strings.Repeat("a", 600)
	for name, mutate := range map[string]func(*PackFinding){
		"template": func(f *PackFinding) { f.URLTemplate = "/" + long },
		"body": func(f *PackFinding) {
			f.RequestBody = long + long + long + long + long + long + long + long + long + long + long + long + long + long
		},
		"identity": func(f *PackFinding) { f.Owner = "a" + long },
		"id":       func(f *PackFinding) { f.ID = long },
		"canary":   func(f *PackFinding) { f.CanaryEnv = "A" + strings.ToUpper(long) },
		"method":   func(f *PackFinding) { f.Method = long },
		"object": func(f *PackFinding) {
			f.URLTemplate = "/api/v1/orders/{id}"
			f.ObjectID = long
		},
	} {
		in := confirmed()
		mutate(&in)
		s := wave13cSkipped(t, in, "")
		if len(s.Reason) > 200 || strings.Contains(s.Reason, long[:64]) {
			t.Fatalf("%s: reason not bounded/generic (%d bytes): %.120q",
				name, len(s.Reason), s.Reason)
		}
	}
}

// Convert never mutates its input, and converted findings
// do not alias the input's status slices.
func TestWave13CInputNotMutatedOrAliased(t *testing.T) {
	in := confirmed()
	in.EnforcedStatuses = []int{404, 403}
	inputs := []PackFinding{in}
	res := Convert(inputs)
	if len(res.Findings) != 1 {
		t.Fatalf("result = %+v", res)
	}
	if !reflect.DeepEqual(inputs[0].EnforcedStatuses, []int{404, 403}) {
		t.Fatalf("input status slice mutated: %v", inputs[0].EnforcedStatuses)
	}
	inputs[0].EnforcedStatuses[0] = 401
	if res.Findings[0].EnforcedStatuses[1] == 401 {
		t.Fatal("converted finding aliases the input status slice")
	}
}

// Invariant: whatever Convert keeps, Generate accepts
// (default options) — cross-finding collisions and the
// case cap are Convert's job, so a kept batch can never
// fail whole. Skip reasons are single-line.
func FuzzWave13CConvertGenerateInvariant(f *testing.F) {
	f.Add("CONFIRMED", "canary_marker_match", "GET",
		"https://lab.example.com/api/v1/orders/42", "alice", "bob", "")
	f.Add("CONFIRMED", "shared_baseline", "DELETE",
		"https://lab.example.com/api/v1/orders/42?token=x", "alice-b", "alice_b", "BOLA_NEGTEST_TOKEN_ALICE")
	f.Add("PROBABLY", "evil\nrule", "BREW", "file:///etc/passwd",
		"alice@example.com", "alice", "PATH")
	// Canary squatting on the other finding's token env.
	f.Add("CONFIRMED", "canary_marker_match", "GET",
		"https://lab.example.com/api/v1/orders/42", "alice", "bob",
		"BOLA_NEGTEST_TOKEN_CAROL")
	f.Fuzz(func(t *testing.T, verdict, rule, method, rawURL, owner, attacker, canary string) {
		in := PackFinding{
			Verdict: verdict, Reportable: true, Rule: rule,
			Method: method, URL: rawURL, Owner: owner,
			Attacker: attacker, CanaryEnv: canary,
		}
		other := confirmed()
		other.URL = "https://lab.example.com/api/v1/invoices/7"
		other.Owner, other.Attacker = "carol", "dave"
		res := Convert([]PackFinding{in, other})
		for _, s := range res.Skipped {
			if strings.Contains(s.Reason, "\n") {
				t.Fatalf("multi-line skip reason: %q", s.Reason)
			}
		}
		if len(res.Findings) == 0 {
			t.Fatal("the known-good finding must always convert")
		}
		if _, _, err := Generate([]PackFinding{in, other}, negtest.Options{}); err != nil {
			t.Fatalf("kept findings failed Generate: %v (findings %+v)", err, res.Findings)
		}
	})
}
