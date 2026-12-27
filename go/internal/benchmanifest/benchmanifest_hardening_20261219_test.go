package benchmanifest

// Adversarial hardening tests (2026-12-19): seal hash
// coverage/canonicalisation, Autorize label spellings,
// indeterminate/missing scoring, strata boundaries,
// duplicate/case-fold IDs, secret leakage through
// errors, and input caps. A benchmark scorer that
// silently flips ground truth, mis-buckets an
// indeterminate verdict, or echoes a pasted token
// into a log is worse than one that refuses.

import (
	"fmt"
	"strings"
	"testing"
)

const hSecret = "SECRET-SENTINEL-9f27-do-not-echo"

func hProblemsContain(t *testing.T, m Manifest, want string) {
	t.Helper()
	probs := strings.Join(m.Validate(), "\n")
	if !strings.Contains(probs, want) {
		t.Fatalf("problems missing %q:\n%s", want, probs)
	}
}

func hNoSecret(t *testing.T, what, s string) {
	t.Helper()
	if strings.Contains(s, hSecret) {
		t.Fatalf("%s leaked the sentinel value: %s", what, s)
	}
}

// --- seal hash ---------------------------------------

func TestHardeningSealHashCoversEveryField(t *testing.T) {
	base := sample()
	baseHash := base.SealHash()
	if len(baseHash) != 64 || baseHash != strings.ToLower(baseHash) {
		t.Fatalf("seal hash not 64 lowercase hex: %q", baseHash)
	}
	mutations := map[string]func(*Manifest){
		"version":       func(m *Manifest) { m.Version = "2" },
		"protocol":      func(m *Manifest) { m.Protocol = "other.md" },
		"protocol_hash": func(m *Manifest) { m.ProtocolHash = strings.Repeat("b", 64) },
		"lab_versions":  func(m *Manifest) { m.LabVersions = "juice v99" },
		"tool_versions": func(m *Manifest) { m.ToolVersions = "autorize 9.9" },
		"sealed_at":     func(m *Manifest) { m.SealedAt = "2026-12-19T10:00:00+05:00" },
		"case id":       func(m *Manifest) { m.Cases[0].ID = "c1-renamed" },
		"case lab":      func(m *Manifest) { m.Cases[0].Lab = "other-lab" },
		"case method":   func(m *Manifest) { m.Cases[0].Method = "POST" },
		"case endpoint": func(m *Manifest) { m.Cases[0].EndpointTemplate = "/vehicles/{id}/x" },
		"case object":   func(m *Manifest) { m.Cases[0].ObjectRef = "alice-other" },
		"case owner":    func(m *Manifest) { m.Cases[0].Owner = "carol" },
		"case attacker": func(m *Manifest) { m.Cases[0].Attacker = "dave" },
		"case access":   func(m *Manifest) { m.Cases[0].AccessType = "write" },
		"case label":    func(m *Manifest) { m.Cases[0].Vulnerable = boolp(false) },
		"case unlabel":  func(m *Manifest) { m.Cases[0].Vulnerable = nil },
		"case note":     func(m *Manifest) { m.Cases[0].Note = "edited after seal" },
		"case removed":  func(m *Manifest) { m.Cases = m.Cases[:2] },
		"case duplicated": func(m *Manifest) {
			m.Cases = append(m.Cases, m.Cases[0])
		},
	}
	for name, mutate := range mutations {
		m := sample()
		mutate(&m)
		if m.SealHash() == baseHash {
			t.Errorf("seal hash ignores %s edit", name)
		}
	}
}

func TestHardeningSealHashCanonicalOrder(t *testing.T) {
	m := sample()
	want := m.SealHash()
	// Permuting cases must not change the seal, and
	// SealHash must not reorder the receiver.
	permuted := sample()
	permuted.Cases[0], permuted.Cases[2] = permuted.Cases[2], permuted.Cases[0]
	if permuted.SealHash() != want {
		t.Fatal("seal hash depends on case order")
	}
	if permuted.Cases[0].ID != "c3" || permuted.Cases[2].ID != "c1" {
		t.Fatal("SealHash mutated receiver case order")
	}
	// Nil vs empty case list is the same (invalid)
	// manifest and must seal identically.
	empty, nilCases := sample(), sample()
	empty.Cases, nilCases.Cases = []Case{}, nil
	if empty.SealHash() != nilCases.SealHash() {
		t.Fatal("nil and empty case lists seal differently")
	}
	// Even for (invalid) duplicate IDs sharing a unit
	// key, the seal is a function of the case multiset,
	// not input order: two same-ID/same-key cases
	// differing only in note/label must canonicalise.
	a := sample()
	dup := a.Cases[0]
	dup.Note, dup.Vulnerable = "second", boolp(false)
	a.Cases = append(a.Cases, dup)
	b := sample()
	b.Cases = append([]Case{dup}, b.Cases...)
	if a.SealHash() != b.SealHash() {
		t.Fatal("seal hash depends on order of duplicate-ID cases")
	}
}

// --- label normalisation -----------------------------

func TestHardeningNormaliseLabelAutorizeSpellings(t *testing.T) {
	accept := map[string]string{
		"Bypassed!": "positive", "bypassed!": "positive",
		"  BYPASSED!  ": "positive", "Bypassed": "positive",
		"CONFIRMED": "positive", "positive": "positive",
		"Is enforced!": "negative", "is enforced!": "negative",
		"\tIS ENFORCED!\n": "negative", "enforced": "negative",
		"NOT_CONFIRMED": "negative", "not confirmed": "negative",
		"Is enforced??": "indeterminate", "is enforced??": "indeterminate",
		"  Is Enforced?? ": "indeterminate", "INCONCLUSIVE": "indeterminate",
	}
	for in, want := range accept {
		if got, ok := NormaliseLabel(in); !ok || got != want {
			t.Errorf("NormaliseLabel(%q) = %q,%v want %q,true", in, got, ok, want)
		}
	}
	// Hedged/questioned/compound spellings must never be
	// silently bucketed: in Autorize's vocabulary the
	// punctuation IS the verdict, so "Is enforced?"
	// must not become negative and "Bypassed?" must not
	// become positive.
	reject := []string{
		"", "   ", "Is enforced?", "Is enforced???", "Bypassed?",
		"Bypassed!!", "Is enforced?!", "Is enforced!?",
		"Is not enforced!", "not bypassed", "partially bypassed",
		"maybe", "unknown", "n/a", "Is  enforced!",
		"Is\tenforced!", "Is\u00a0enforced!", "Bypassed\uff01",
		"Is enforced\uff1f\uff1f", "Bypassed!\x00",
		"conf\u200birmed", strings.Repeat("bypassed!", 10),
	}
	for _, in := range reject {
		if got, ok := NormaliseLabel(in); ok {
			t.Errorf("NormaliseLabel(%q) = %q,true; want rejection", in, got)
		}
	}
}

// --- scoring: indeterminate / missing ----------------

func TestHardeningScoringIndeterminateMissing(t *testing.T) {
	m := sample() // c1 vuln, c2 safe, c3 vuln
	scenarios := []struct {
		name     string
		verdicts map[string]string
		want     Score
	}{
		{"all indeterminate", map[string]string{
			"c1": "Is enforced??", "c2": "Is enforced??", "c3": "Is enforced??"},
			Score{Indeterminate: 3, FN: 2, Flags: 3}},
		{"all missing", map[string]string{},
			Score{Missing: 3, FN: 2}},
		{"indeterminate safe is not TN or FP", map[string]string{
			"c1": "Bypassed!", "c2": "Is enforced??", "c3": "Bypassed!"},
			Score{TP: 2, Indeterminate: 1, Flags: 3}},
		{"missing safe is not TN", map[string]string{
			"c1": "Bypassed!", "c3": "Is enforced!"},
			Score{TP: 1, FN: 1, Missing: 1, Flags: 1}},
		{"perfect", map[string]string{
			"c1": "Bypassed!", "c2": "Is enforced!", "c3": "Bypassed!"},
			Score{TP: 2, TN: 1, Flags: 2}},
	}
	for _, s := range scenarios {
		sc, err := m.ScoreExternal(s.verdicts)
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		got := Score{TP: sc.TP, FP: sc.FP, FN: sc.FN, TN: sc.TN,
			Indeterminate: sc.Indeterminate, Missing: sc.Missing, Flags: sc.Flags}
		if got != s.want {
			t.Errorf("%s: counts %+v want %+v", s.name, got, s.want)
		}
		// TP/FP/TN/indeterminate count supplied verdicts
		// only (a negative-on-vulnerable verdict shows
		// solely in FN, which also overlaps indeterminate
		// and missing); TP+FN is exactly the vulnerable
		// ground truth.
		if sc.TP+sc.FP+sc.TN+sc.Indeterminate > len(s.verdicts) {
			t.Errorf("%s: verdict buckets exceed verdicts: %+v", s.name, sc)
		}
		if sc.Missing != len(m.Cases)-len(s.verdicts) {
			t.Errorf("%s: missing=%d", s.name, sc.Missing)
		}
		if sc.TP+sc.FN != 2 {
			t.Errorf("%s: TP+FN=%d want 2 vulnerable", s.name, sc.TP+sc.FN)
		}
		if sc.Recall == nil || *sc.Recall != float64(sc.TP)/2 {
			t.Errorf("%s: recall %v", s.name, sc.Recall)
		}
	}
	// No positive claims: precision/F1/flags-per-TP are
	// undefined (nil), recall is a real 0.
	sc, err := m.ScoreExternal(map[string]string{
		"c1": "Is enforced??", "c2": "Is enforced!", "c3": "Is enforced??"})
	if err != nil {
		t.Fatal(err)
	}
	if sc.Precision != nil || sc.F1 != nil || sc.FlagsPerTP != nil {
		t.Fatalf("undefined ratios must be nil: %+v", sc)
	}
	if sc.Recall == nil || *sc.Recall != 0 {
		t.Fatalf("recall must be 0: %+v", sc)
	}
	// Positive claims, all wrong: precision=recall=0 and
	// F1 is 0, not n/a — the worst score must not hide.
	sc, err = m.ScoreExternal(map[string]string{
		"c1": "Is enforced!", "c2": "Bypassed!", "c3": "Is enforced!"})
	if err != nil {
		t.Fatal(err)
	}
	if sc.Precision == nil || *sc.Precision != 0 ||
		sc.F1 == nil || *sc.F1 != 0 {
		t.Fatalf("all-wrong F1 must be 0: precision=%v f1=%v", sc.Precision, sc.F1)
	}
	// Exact fractions: P=1/2, R=1/2, F1=1/2, flags/TP=3.
	sc, err = m.ScoreExternal(map[string]string{
		"c1": "Bypassed!", "c2": "Bypassed!", "c3": "Is enforced??"})
	if err != nil {
		t.Fatal(err)
	}
	if *sc.Precision != 0.5 || *sc.Recall != 0.5 || *sc.F1 != 0.5 ||
		sc.Flags != 3 || *sc.FlagsPerTP != 3 {
		t.Fatalf("fractions: %+v", sc)
	}
}

// --- strata ------------------------------------------

func hStrataManifest(n int, access []string) Manifest {
	m := Manifest{Version: "1", ProtocolHash: strings.Repeat("a", 64),
		SealedAt: "2026-12-18T10:00:00+05:00"}
	for i := 0; i < n; i++ {
		m.Cases = append(m.Cases, Case{
			ID: fmt.Sprintf("case-%d", i), Lab: "juice", Method: "GET",
			EndpointTemplate: fmt.Sprintf("/x%d/{id}", i),
			ObjectRef:        "obj", Owner: "alice", Attacker: "bob",
			AccessType: access[i%len(access)], Vulnerable: boolp(i%2 == 0),
		})
	}
	return m
}

func TestHardeningStrataBoundaries(t *testing.T) {
	all := []string{"read", "write", "delete", "list-leak", "function-level"}
	// Below 10 cases strata are not yet required.
	if probs := hStrataManifest(9, []string{"read"}).Validate(); len(probs) != 0 {
		t.Fatalf("9-case manifest problems: %v", probs)
	}
	// At 10, every missing stratum is named.
	m := hStrataManifest(10, []string{"read"})
	for _, missing := range []string{"write", "delete", "list-leak", "function-level"} {
		hProblemsContain(t, m, fmt.Sprintf("stratum %q", missing))
	}
	// Exactly covering all five at 10 passes; an invalid
	// access type does not fill a stratum.
	if probs := hStrataManifest(10, all).Validate(); len(probs) != 0 {
		t.Fatalf("full-strata problems: %v", probs)
	}
	bad := hStrataManifest(10, all)
	bad.Cases[4].AccessType, bad.Cases[9].AccessType = "READ", "READ"
	hProblemsContain(t, bad, `stratum "function-level"`)
	hProblemsContain(t, bad, "access_type")
	// The corpus skeleton stays exempt by design, but a
	// version merely containing the word is not.
	skel := hStrataManifest(10, []string{"read"})
	skel.Version = "corpus-skeleton-1"
	// Exact offline shape only (review 2026-12-27).
	skel.ProtocolHash = strings.Repeat("0", 64)
	skel.SealedAt = "1970-01-01T00:00:00Z"
	for i := range skel.Cases {
		skel.Cases[i].Lab = "offline-corpus"
	}
	if probs := skel.Validate(); len(probs) != 0 {
		t.Fatalf("skeleton problems: %v", probs)
	}
	skel.Version = "real-corpus-skeleton-1"
	hProblemsContain(t, skel, "stratum")
}

// --- duplicate / case-fold IDs -----------------------

func TestHardeningDuplicateAndCaseFoldIDs(t *testing.T) {
	// IDs differing only by case or surrounding space are
	// ambiguous (exports/spreadsheets fold them) and must
	// be refused at seal time, not scored as two cases.
	for _, second := range []string{"C1", "c1 ", " c1"} {
		m := sample()
		m.Cases[1].ID = second
		hProblemsContain(t, m, "duplicate case id")
	}
	// Whitespace/control inside an ID is refused.
	for _, id := range []string{"", "  ", "c 1", "c1\n", "c1\t", strings.Repeat("c", 129)} {
		m := sample()
		m.Cases[0].ID = id
		if len(m.Validate()) == 0 {
			t.Errorf("case id %q accepted", id)
		}
	}
	// Owner/attacker identical after trim/case-fold is a
	// self-attack, not a cross-identity case.
	for _, pair := range [][2]string{{"alice", "Alice"}, {"alice", " alice "}, {" ", "bob"}} {
		m := sample()
		m.Cases[0].Owner, m.Cases[0].Attacker = pair[0], pair[1]
		hProblemsContain(t, m, "owner/attacker")
	}
	// Whitespace-only unit fields are missing fields.
	m := sample()
	m.Cases[0].Lab, m.Cases[0].EndpointTemplate = " ", "\t"
	hProblemsContain(t, m, "missing lab/method/endpoint_template/object_ref")
	// Same unit differing only by lab/owner case or
	// method case is still the same unit of analysis.
	m = sample()
	dup := m.Cases[0]
	dup.ID, dup.Lab, dup.Owner, dup.Method = "c9", "CRAPI", "Alice", "get"
	m.Cases = append(m.Cases, dup)
	hProblemsContain(t, m, "same unit of analysis")
	// Verdict files: case-fold/whitespace duplicate keys
	// are refused, not last-wins.
	for _, raw := range []string{
		`{"c1":"Bypassed!","C1":"Is enforced!"}`,
		`{"c1":"Bypassed!"," c1":"Is enforced!"}`,
		`{"c1":"Bypassed!","c1 ":"Is enforced!"}`,
	} {
		if _, err := ParseVerdicts([]byte(raw)); err == nil {
			t.Errorf("ambiguous verdict keys accepted: %s", raw)
		}
	}
	// A case-variant verdict key does not silently match
	// the sealed case.
	if _, err := sample().ScoreExternal(
		map[string]string{"C1": "Bypassed!"}); err == nil {
		t.Fatal("case-variant verdict id matched sealed case")
	}
}

// --- duplicate JSON keys / ground-truth flips --------

func TestHardeningParseRejectsDuplicateKeys(t *testing.T) {
	// Go's decoder is last-wins and matches field names
	// case-insensitively: without a guard, a duplicated
	// "vulnerable" key silently flips sealed ground
	// truth. Every duplicate, exact or case-folded, at
	// any depth, must be refused.
	for name, raw := range map[string]string{
		"top exact":     `{"version":"1","version":"2"}`,
		"top case-fold": `{"version":"1","Version":"2"}`,
		"case label": `{"version":"1","cases":[{"id":"c1","vulnerable":true,` +
			`"vulnerable":false}]}`,
		"case label fold": `{"version":"1","cases":[{"id":"c1","vulnerable":true,` +
			`"Vulnerable":false}]}`,
		"case id fold": `{"version":"1","cases":[{"id":"c1","ID":"c2"}]}`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s: duplicate key accepted: %s", name, raw)
		}
	}
	// The same key in sibling objects is fine.
	ok := `{"version":"1","protocol_hash":"` + strings.Repeat("a", 64) +
		`","sealed_at":"2026-12-18T10:00:00+05:00","cases":[` +
		`{"id":"c1","lab":"juice","method":"GET","endpoint_template":"/x",` +
		`"object_ref":"o","owner":"alice","attacker":"bob",` +
		`"access_type":"read","vulnerable":true},` +
		`{"id":"c2","lab":"juice","method":"GET","endpoint_template":"/y",` +
		`"object_ref":"o","owner":"alice","attacker":"bob",` +
		`"access_type":"read","vulnerable":false}]}`
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatalf("sibling keys refused: %v", err)
	}
}

// --- secret leakage in errors ------------------------

func TestHardeningErrorsDoNotLeakValues(t *testing.T) {
	m := sample()
	// Unrecognised label carrying a pasted token.
	_, err := m.ScoreExternal(map[string]string{"c1": hSecret})
	if err == nil {
		t.Fatal("secret label accepted")
	}
	hNoSecret(t, "unrecognised-label error", err.Error())
	// Unknown case ID carrying a token.
	_, err = m.ScoreExternal(map[string]string{hSecret: "Bypassed!"})
	if err == nil {
		t.Fatal("unknown secret id accepted")
	}
	hNoSecret(t, "unknown-case error", err.Error())
	// Duplicate verdict ID.
	_, err = ParseVerdicts([]byte(
		`{"` + hSecret + `":"Bypassed!","` + hSecret + `":"Is enforced!"}`))
	if err == nil {
		t.Fatal("duplicate verdict id accepted")
	}
	hNoSecret(t, "duplicate-verdict error", err.Error())
	// Unknown manifest field named like a token.
	_, err = Parse([]byte(`{"version":"1","` + hSecret + `":true}`))
	if err == nil {
		t.Fatal("unknown field accepted")
	}
	hNoSecret(t, "unknown-field error", err.Error())
	// Validate problems: bad access_type / duplicate id.
	bad := sample()
	bad.Cases[0].AccessType = hSecret
	bad.Cases[1].ID = bad.Cases[0].ID
	hNoSecret(t, "validate problems", strings.Join(bad.Validate(), "\n"))
	dupID := sample()
	dupID.Cases[0].ID, dupID.Cases[1].ID = hSecret, hSecret
	hNoSecret(t, "duplicate-id problems", strings.Join(dupID.Validate(), "\n"))
	// ScoreAll arm name.
	_, _, err = m.ScoreAll(map[string]map[string]string{
		hSecret: {"nope": "Bypassed!"}})
	if err == nil {
		t.Fatal("bad arm accepted")
	}
	hNoSecret(t, "score-all error", err.Error())
	// Coverage is a one-line report: control characters
	// in lab/access values must not inject extra lines.
	cov := sample()
	cov.Cases[0].Lab = "juice\nFAKE-RESULT TP=999"
	cov.Cases[0].AccessType = "read\r\nFAKE"
	if strings.ContainsAny(cov.Coverage(), "\n\r") {
		t.Fatalf("coverage line injection: %q", cov.Coverage())
	}
}

// --- caps --------------------------------------------

func TestHardeningCaps(t *testing.T) {
	// Parse: oversize input refused before decoding.
	big := `{"version":"` + strings.Repeat("a", 8<<20) + `"}`
	if _, err := Parse([]byte(big)); err == nil {
		t.Fatal("oversize manifest accepted")
	}
	if _, err := ParseVerdicts([]byte(big)); err == nil {
		t.Fatal("oversize verdicts accepted")
	}
	// Deeply nested JSON refused, not a stack crash.
	if _, err := Parse([]byte(strings.Repeat("[", 100000))); err == nil {
		t.Fatal("deeply nested manifest accepted")
	}
	// Case count cap.
	m := hStrataManifest(10001,
		[]string{"read", "write", "delete", "list-leak", "function-level"})
	hProblemsContain(t, m, "too many cases")
	// Verdict count cap (file and in-memory map).
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < 10001; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"case-%d":"Bypassed!"`, i)
	}
	b.WriteByte('}')
	if _, err := ParseVerdicts([]byte(b.String())); err == nil {
		t.Fatal("10001 verdicts accepted")
	}
	verdicts := map[string]string{}
	for i := 0; i < 10001; i++ {
		verdicts[fmt.Sprintf("case-%d", i)] = "Bypassed!"
	}
	if _, err := sample().ScoreExternal(verdicts); err == nil {
		t.Fatal("10001-verdict map scored")
	}
	// Arm count cap.
	arms := map[string]map[string]string{}
	for i := 0; i < 129; i++ {
		arms[fmt.Sprintf("arm-%d", i)] = map[string]string{}
	}
	if _, _, err := sample().ScoreAll(arms); err == nil {
		t.Fatal("129 arms scored")
	}
	// Overlong verdict ID/label refused by ParseVerdicts.
	if _, err := ParseVerdicts([]byte(
		`{"` + strings.Repeat("c", 129) + `":"Bypassed!"}`)); err == nil {
		t.Fatal("overlong verdict id accepted")
	}
	if _, err := ParseVerdicts([]byte(
		`{"c1":"` + strings.Repeat("x", 65) + `"}`)); err == nil {
		t.Fatal("overlong verdict label accepted")
	}
	// Overlong case fields refused by Validate.
	long := sample()
	long.Cases[0].Note = strings.Repeat("n", 8193)
	if len(long.Validate()) == 0 {
		t.Fatal("overlong note accepted")
	}
}

// --- protocol hash strictness ------------------------

func TestHardeningProtocolHashStrict(t *testing.T) {
	for _, h := range []string{
		" " + strings.Repeat("a", 64),
		strings.Repeat("a", 64) + " ",
		strings.Repeat("a", 63), strings.Repeat("a", 65),
		strings.Repeat("g", 64), "sha256:" + strings.Repeat("a", 64),
	} {
		m := sample()
		m.ProtocolHash = h
		hProblemsContain(t, m, "protocol_hash")
	}
	// Uppercase hex is the same digest and stays valid.
	m := sample()
	m.ProtocolHash = strings.Repeat("AB", 32)
	if probs := m.Validate(); len(probs) != 0 {
		t.Fatalf("uppercase protocol hash refused: %v", probs)
	}
}
