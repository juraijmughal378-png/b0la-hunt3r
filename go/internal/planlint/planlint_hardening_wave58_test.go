package planlint

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Hardening wave 58 (2026-12-17): adversarial probing of
// planlint against the runner shapes it mirrors.
// Findings pinned here:
//   - lint messages echoed raw URLs (userinfo passwords,
//     query tokens) and raw kind/method/admin/unknown-field
//     values, so a secret pasted into a plan leaked into
//     lint output; a valid https URL with embedded
//     credentials linted clean although scope refuses
//     userinfo, and out-of-range ports / padded URLs
//     linted clean although the runner sends URLs
//     verbatim and scope refuses them.
//   - Parse accepted duplicate JSON keys (last wins), so
//     the reviewed plan could differ from the run plan.
//   - restore_method was never validated, restore fields
//     without restore_url were silently ignored, and
//     whitespace-only restore/verify/admin/as values were
//     treated as absent by lint but as set (and failing)
//     by the runner; padded identity labels never match
//     the identities file, and a padded "read" kind is
//     mishandled by the runner (EqualFold without trim),
//     unlike padded write/function kinds.
//   - the expect-value length floor counted bytes, not
//     runes as bfla does, and the reflection check only
//     looked for the raw expect value, missing the
//     percent/JSON-escaped spellings bfla refuses.
//   - {{marker}} in read/write/restore URLs of a
//     non-function check is never substituted by the
//     runner yet linted clean; case-variant placeholders
//     ({{Marker}}) were quiet everywhere although
//     substitution is exact; the function spaced-marker
//     check omitted restore_url.
//   - control/format characters in a check name flowed
//     raw into the problem label (log-line injection).

func wave58NoLeak(t *testing.T, where, text string, canaries ...string) {
	t.Helper()
	for _, canary := range canaries {
		if strings.Contains(text, canary) {
			t.Errorf("%s leaks canary %q", where, canary)
		}
	}
}

func wave58ProblemsText(problems []Problem) string {
	var b strings.Builder
	for _, p := range problems {
		b.WriteString(p.Check)
		b.WriteByte(' ')
		b.WriteString(p.Severity)
		b.WriteByte(' ')
		b.WriteString(p.Message)
		b.WriteByte('\n')
	}
	return b.String()
}

func TestWave58SecretsNeverEchoed(t *testing.T) {
	const pw = "CANARY-PASSWORD-58"
	const tok = "CANARY-TOKEN-58"

	urlCases := []struct {
		name string
		mut  func(*Check)
	}{
		{"ftp userinfo", func(c *Check) {
			c.ReadURL = "ftp://user:" + pw + "@lab.example/api?token=" + tok
		}},
		{"hostless with query token", func(c *Check) {
			c.ReadURL = "https:///api?token=" + tok
		}},
		{"invalid port token", func(c *Check) {
			c.ReadURL = "https://lab.example:" + tok + "/api"
		}},
		{"unparseable with secret", func(c *Check) {
			c.ReadURL = "https://lab example/api?token=" + tok
		}},
		{"relative with token", func(c *Check) {
			c.ReadURL = "/api?token=" + tok
		}},
	}
	for _, tc := range urlCases {
		c := validRead()
		tc.mut(&c)
		problems := lintOne(t, c)
		if !HasErrors(problems) {
			t.Errorf("%s: problems = %v, want an error", tc.name, problems)
		}
		wave58NoLeak(t, tc.name, wave58ProblemsText(problems), pw, tok)
	}

	// A well-formed https URL carrying embedded
	// credentials is refused by scope before traffic;
	// lint must say so offline, without echoing them.
	c := validRead()
	c.ReadURL = "https://user:" + pw + "@lab.example/api/notes/1"
	problems := lintOne(t, c)
	wantProblem(t, problems, SeverityError, "embedded credentials")
	wave58NoLeak(t, "userinfo", wave58ProblemsText(problems), pw)
	// Username-only userinfo is refused by scope too.
	c.ReadURL = "https://user@lab.example/api/notes/1"
	wantProblem(t, lintOne(t, c), SeverityError, "embedded credentials")

	// Enum-shaped fields: a secret pasted where a kind or
	// method belongs must not be echoed back. Short
	// ordinary values keep being named (existing pins).
	w := validWrite()
	w.Kind = "Bearer " + tok
	problems = lintOne(t, w)
	wantProblem(t, problems, SeverityError, "is not \"read\", \"write\", \"function\" or \"markerless-delete\"")
	wave58NoLeak(t, "kind", wave58ProblemsText(problems), tok)

	w = validWrite()
	w.WriteMethod = tok + "-with-plenty-of-extra-length"
	problems = lintOne(t, w)
	wantProblem(t, problems, SeverityError, "write_method")
	wave58NoLeak(t, "write_method", wave58ProblemsText(problems), tok)

	f := validFunction()
	f.Method = "Bearer " + tok
	problems = lintOne(t, f)
	wantProblem(t, problems, SeverityError, "method")
	wave58NoLeak(t, "method", wave58ProblemsText(problems), tok)

	// admin == as must not echo the identity value.
	f = validFunction()
	f.Admin, f.As = tok, tok
	problems = lintOne(t, f)
	wantProblem(t, problems, SeverityError, "distinct")
	wave58NoLeak(t, "admin/as", wave58ProblemsText(problems), tok)

	// Parse: an unknown field whose name is a pasted
	// secret must not echo; a plausible misspelling is
	// still named so the operator can fix it.
	if _, err := Parse([]byte(`{"checks":[{"name":"x","` + tok + `":1}]}`)); err == nil {
		t.Error("Parse unknown secret field: nil error")
	} else {
		wave58NoLeak(t, "parse unknown field", err.Error(), tok)
	}
	if _, err := Parse([]byte(`{"checks":[{"name":"x","restore_ulr":"https://lab.example/a"}]}`)); err == nil ||
		!strings.Contains(err.Error(), "restore_ulr") {
		t.Errorf("Parse misspelled field error = %v, want it to name restore_ulr", err)
	}
	// Trailing data carrying a secret is not echoed.
	if _, err := Parse([]byte(`{"checks":[]} {"token":"` + tok + `"}`)); err == nil {
		t.Error("Parse trailing data: nil error")
	} else {
		wave58NoLeak(t, "parse trailing", err.Error(), tok)
	}
}

func TestWave58ParseDuplicateAndEncodedShapes(t *testing.T) {
	dups := []struct{ name, raw string }{
		{"top-level checks twice",
			`{"checks":[{"name":"a","kind":"read","read_url":"https://lab.example/1"}],` +
				`"checks":[{"name":"b","kind":"read","read_url":"https://lab.example/2"}]}`},
		{"check field twice",
			`{"checks":[{"name":"a","name":"b","kind":"read","read_url":"https://lab.example/1"}]}`},
		{"case-fold duplicate",
			`{"checks":[{"name":"a","NAME":"b","kind":"read","read_url":"https://lab.example/1"}]}`},
		{"escaped duplicate",
			`{"checks":[{"name":"a","na\u006de":"b","kind":"read","read_url":"https://lab.example/1"}]}`},
	}
	for _, tc := range dups {
		if plan, err := Parse([]byte(tc.raw)); err == nil {
			t.Errorf("%s: Parse = %+v, nil error; want duplicate-key error", tc.name, plan)
		} else if !strings.Contains(err.Error(), "duplicate") {
			t.Errorf("%s: Parse error = %v, want duplicate-key error", tc.name, err)
		}
	}
	// Lookalike: duplicate keys inside a write_body
	// *string* are body content, not plan structure.
	plan, err := Parse([]byte(`{"checks":[{"name":"w","kind":"write",` +
		`"read_url":"https://lab.example/1","write_method":"PUT",` +
		`"write_url":"https://lab.example/1",` +
		`"write_body":"{\"a\":1,\"a\":2}",` +
		`"restore_url":"https://lab.example/1",` +
		`"restore_body":"{\"t\":\"{{marker}}\"}"}]}`))
	if err != nil {
		t.Fatalf("Parse body-string duplicates: %v", err)
	}
	if problems := Lint(plan); len(problems) != 0 {
		t.Errorf("body-string duplicates lint = %v, want clean", problems)
	}
	// Escaped placeholder in JSON decodes to the exact
	// token, so the write-body marker rule still fires.
	plan, err = Parse([]byte(`{"checks":[{"name":"w","kind":"write",` +
		`"read_url":"https://lab.example/1","write_method":"PUT",` +
		`"write_url":"https://lab.example/1",` +
		`"write_body":"{\"t\":\"\u007b\u007bmarker\u007d\u007d\"}"}]}`))
	if err != nil {
		t.Fatalf("Parse escaped marker: %v", err)
	}
	wantProblem(t, Lint(plan), SeverityError, "write_body contains {{marker}}")

	// Deep nesting and other malformed shapes error
	// cleanly (bounded, no panic, no stack exhaustion).
	deep := `{"checks":` + strings.Repeat("[", 20000) + strings.Repeat("]", 20000) + `}`
	if _, err := Parse([]byte(deep)); err == nil {
		t.Error("Parse deeply nested checks: nil error")
	}
	for _, raw := range []string{
		"\xef\xbb\xbf{\"checks\":[]}", // BOM
		`{"checks":[null]}`,
		`{"checks":[{"name":null,"kind":"read","read_url":"https://lab.example/1"}]}`,
	} {
		plan, err := Parse([]byte(raw))
		if err == nil && !HasErrors(Lint(plan)) {
			t.Errorf("Parse(%q) linted clean, want error somewhere", raw)
		}
	}
}

func TestWave58RestoreBlankAndPaddingShapes(t *testing.T) {
	// restore_method is validated against what the
	// runner accepts: state-changing methods for write
	// checks, the bfla method set for function checks.
	w := validWrite()
	w.RestoreMethod = "GET"
	wantProblem(t, lintOne(t, w), SeverityError, "restore_method")
	w.RestoreMethod = "FETCH"
	wantProblem(t, lintOne(t, w), SeverityError, "restore_method")
	w.RestoreMethod = " delete "
	if problems := lintOne(t, w); len(problems) != 0 {
		t.Errorf("padded lowercase restore_method: %v, want clean", problems)
	}
	f := validFunction()
	f.VerifyURL = "https://lab.example/admin/state"
	f.RestoreURL = "https://lab.example/admin/reset"
	f.RestoreMethod = "FETCH"
	wantProblem(t, lintOne(t, f), SeverityError, "restore_method")
	f.RestoreMethod = "GET" // bfla allows a read restore
	if problems := lintOne(t, f); len(problems) != 0 {
		t.Errorf("function GET restore: %v, want clean", problems)
	}

	// Restore fields with no restore_url are ignored by
	// the runner; say so instead of silently dropping
	// the operator's cleanup.
	w = validWrite()
	w.RestoreURL = ""
	wantProblem(t, lintOne(t, w), SeverityWarning, "without restore_url")
	f = validFunction()
	f.RestoreBody = `{"name":"{{marker}}"}`
	wantProblem(t, lintOne(t, f), SeverityWarning, "without restore_url")

	// Whitespace-only values: lint treated them as
	// absent, the runner treats them as set and fails
	// (restore/verify URL, identity lookup).
	w = validWrite()
	w.RestoreURL = " "
	wantProblem(t, lintOne(t, w), SeverityError, "restore_url is blank")
	f = validFunction()
	f.VerifyURL = " "
	wantProblem(t, lintOne(t, f), SeverityError, "verify_url is blank")
	f = validFunction()
	f.Admin = " "
	wantProblem(t, lintOne(t, f), SeverityError, "admin is blank")
	f = validFunction()
	f.As = "\t"
	wantProblem(t, lintOne(t, f), SeverityError, "as is blank")
	// A blank marker_file overrides the default marker
	// file in the runner; warn (a path of spaces could
	// theoretically exist, so not an error).
	r := validRead()
	r.MarkerFile = " "
	wantProblem(t, lintOne(t, r), SeverityWarning, "marker_file is blank")

	// Identity padding: labels in the identities file
	// are trimmed, so a padded label never matches; and
	// admin/as equal after trimming are not distinct.
	f = validFunction()
	f.Admin, f.As = " root ", "bob"
	wantProblem(t, lintOne(t, f), SeverityError, "admin")
	f.Admin, f.As = "bob", " bob "
	wantProblem(t, lintOne(t, f), SeverityError, "distinct")

	// URL padding: URLs are sent verbatim, so padding
	// that lint used to trim away fails scope/replay.
	r = validRead()
	r.ReadURL = " https://lab.example/api/notes/1 "
	wantProblem(t, lintOne(t, r), SeverityError, "read_url")
	// Out-of-range ports are refused by scope.
	for _, u := range []string{"https://lab.example:0/api", "https://lab.example:65536/api", "https://lab.example:99999/api"} {
		r.ReadURL = u
		wantProblem(t, lintOne(t, r), SeverityError, "port")
	}
	r.ReadURL = "https://lab.example:65535/api"
	if problems := lintOne(t, r); len(problems) != 0 {
		t.Errorf("max port: %v, want clean", problems)
	}
	// A fragment is never sent; warn, do not block.
	r.ReadURL = "https://lab.example/api/notes/1#section"
	wantProblem(t, lintOne(t, r), SeverityWarning, "fragment")

	// Padded read kind: the runner trims kind for
	// write/function but compares read with EqualFold
	// and no trim, so " read " would run as a write.
	// (No existing pin covers padded read; padded
	// write/function stay clean per existing pins.)
	r = validRead()
	r.Kind = " read "
	wantProblem(t, lintOne(t, r), SeverityError, "kind")
}

func TestWave58FunctionExpectBoundariesAndEncoding(t *testing.T) {
	// Length floor counts runes, as bfla does: seven
	// multibyte runes are 14 bytes but still too short.
	f := validFunction()
	f.ExpectContains = strings.Repeat("é", 7)
	wantProblem(t, lintOne(t, f), SeverityError, "shorter than 8")
	f.ExpectContains = strings.Repeat("é", 8)
	if problems := lintOne(t, f); len(problems) != 0 {
		t.Errorf("8-rune expect: %v, want clean", problems)
	}
	// All-whitespace proof value collides with ordinary
	// content exactly like a short one.
	f.ExpectContains = "        "
	wantProblem(t, lintOne(t, f), SeverityError, "whitespace")

	// Encoded spellings of the expect value in the
	// recorded request are reflection, not proof —
	// the same variants bfla refuses.
	encoded := []struct{ name, url, body string }{
		{"percent-encoded url", "https://lab.example/admin/root%2Dnote%2Dvalue", ""},
		{"double percent-encoded url", "https://lab.example/admin/root%252Dnote%252Dvalue", ""},
		{"unicode-escaped body", "https://lab.example/admin/users", `{"note":"root\u002dnote\u002dvalue"}`},
		{"percent-encoded body", "https://lab.example/admin/users", `{"note":"root%2Dnote%2Dvalue"}`},
	}
	for _, tc := range encoded {
		f = validFunction() // expect root-note-value
		f.URL, f.Body = tc.url, tc.body
		wantProblem(t, lintOne(t, f), SeverityError, "reflection, not proof")
	}
	// Query-escape spelling of a value with a space.
	f = validFunction()
	f.ExpectContains = "root note value"
	f.URL = "https://lab.example/admin?q=root+note+value"
	wantProblem(t, lintOne(t, f), SeverityError, "reflection, not proof")
	// Lookalike: a different value that merely shares a
	// prefix stays quiet.
	f = validFunction()
	f.Body = `{"note":"root-note"}`
	if problems := lintOne(t, f); len(problems) != 0 {
		t.Errorf("prefix lookalike body: %v, want clean", problems)
	}
}

func TestWave58MarkerPlaceholderPlacement(t *testing.T) {
	// Non-function checks: the runner substitutes
	// {{marker}} only in restore_body. In read/write/
	// restore URLs it would be sent literally.
	for _, tc := range []struct {
		name string
		mut  func(*Check)
	}{
		{"read_url", func(c *Check) { c.ReadURL = "https://lab.example/api/{{marker}}" }},
		{"write_url", func(c *Check) { c.WriteURL = "https://lab.example/api/{{marker}}" }},
		{"restore_url", func(c *Check) { c.RestoreURL = "https://lab.example/api/{{marker}}" }},
		{"spaced restore_url", func(c *Check) { c.RestoreURL = "https://lab.example/api/{{ marker }}" }},
	} {
		w := validWrite()
		tc.mut(&w)
		wantProblem(t, lintOne(t, w), SeverityError, "never substituted")
	}
	// Case-variant placeholder in the write body is the
	// same operator-expectation trap as the spaced one.
	w := validWrite()
	w.WriteBody = `{"title":"{{Marker}}"}`
	wantProblem(t, lintOne(t, w), SeverityError, "marker must never be sent as the attacker")
	// Lookalikes stay quiet.
	for _, body := range []string{
		`{"title":"{{markers}}"}`, `{"title":"{{marker_id}}"}`, `{"title":"{marker}"}`,
	} {
		w = validWrite()
		w.WriteBody = body
		if problems := lintOne(t, w); len(problems) != 0 {
			t.Errorf("lookalike body %s: %v, want clean", body, problems)
		}
	}

	// Function checks: spaced/case-variant placeholders
	// are errors in every templated field, restore_url
	// included (it was omitted from the list).
	f := validFunction()
	f.ExpectContains = ""
	f.Method = "POST"
	f.Body = `{"name":"{{marker}}"}`
	f.VerifyURL = "https://lab.example/admin/widgets-list"
	f.RestoreURL = "https://lab.example/admin/widgets/{{ marker }}"
	wantProblem(t, lintOne(t, f), SeverityError, "spaced {{ marker }}")
	f.RestoreURL = "https://lab.example/admin/widgets/{{Marker}}"
	wantProblem(t, lintOne(t, f), SeverityError, "spaced {{ marker }}")
	f.RestoreURL = "https://lab.example/admin/widgets/{{marker}}"
	if problems := lintOne(t, f); len(problems) != 0 {
		t.Errorf("exact templated restore_url: %v, want clean", problems)
	}

	// Control/format characters in a check name must
	// not flow raw into the problem label.
	r := validRead()
	r.Name = "evil\n[error] forged"
	r.ReadURL = ""
	problems := lintOne(t, r)
	wantProblem(t, problems, SeverityError, "control")
	for _, p := range problems {
		if strings.ContainsAny(p.Check, "\n\r\x1b") {
			t.Errorf("problem label carries raw control characters: %q", p.Check)
		}
	}
	r.Name = "zero\u200bwidth"
	wantProblem(t, lintOne(t, r), SeverityError, "control")
}

func TestWave58HugeAndDeterministic(t *testing.T) {
	// Many checks, huge bodies: lint stays linear,
	// deterministic, and quiet on benign shapes.
	checks := make([]Check, 0, 20000)
	for i := 0; i < 20000; i++ {
		c := validRead()
		c.Name = fmt.Sprintf("read-%d", i)
		checks = append(checks, c)
	}
	plan := Plan{Checks: checks}
	first := Lint(plan)
	if len(first) != 0 {
		t.Fatalf("20000 valid reads: %v, want clean", first[:1])
	}
	if again := Lint(plan); !reflect.DeepEqual(first, again) {
		t.Fatal("Lint not deterministic on large plan")
	}
	w := validWrite()
	w.WriteBody = strings.Repeat("x", 1<<20) + "{{marker}}"
	wantProblem(t, lintOne(t, w), SeverityError, "write_body contains {{marker}}")
	w.WriteBody = strings.Repeat("{{markers}}", 50000)
	if problems := lintOne(t, w); len(problems) != 0 {
		t.Errorf("huge lookalike body: %v, want clean", problems)
	}
	// A large plan through Parse (duplicate-key scan
	// included) round-trips to the same verdict.
	var b strings.Builder
	b.WriteString(`{"checks":[`)
	for i := 0; i < 5000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":"r%d","kind":"read","read_url":"https://lab.example/%d"}`, i, i)
	}
	b.WriteString(`]}`)
	parsed, err := Parse([]byte(b.String()))
	if err != nil {
		t.Fatalf("Parse large plan: %v", err)
	}
	if problems := Lint(parsed); len(problems) != 0 {
		t.Errorf("large parsed plan lint = %v, want clean", problems)
	}
}
