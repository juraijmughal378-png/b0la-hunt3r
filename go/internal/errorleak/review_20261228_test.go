package errorleak

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-J review (2026-12-28): connection-string internal
// hosts, JS/base64/hex/form-encoded signatures, newer
// framework/SQL shapes, PII-shaped template segments and
// hand-built Detail verdict honesty. Fake secret/PII
// values are assembled at runtime from parts only.

func TestReview20261228ConnectionStringInternalHost(t *testing.T) {
	pass := strings.Join([]string{"hun", "ter", "2"}, "")
	bodies := []string{
		"failed: postgres://app:" + pass + "@10.0.3.14:5432/appdb",
		"redis://:" + pass + "@172.16.0.9:6379/0 unreachable",
		"mongodb://svc:" + pass + "@192.168.1.20:27017/db",
		"Server=db.internal;Database=app;User Id=sa;Password=" + pass + ";",
		"Data Source=sql.corp;Initial Catalog=app;Pwd=" + pass,
	}
	for _, body := range bodies {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, body),
		}))
		if e.Categories[CategoryInternalHost] != 1 {
			t.Fatalf("DSN body evaded internal_host: %+v", e)
		}
		if strings.Contains(e.Detail(), pass) || strings.Contains(e.Template, pass) {
			t.Fatalf("detail/template echoed DSN password: %q %s", e.Detail(), e.Template)
		}
	}
	// Positive controls: public DSN / documentation shapes stay generic.
	for _, body := range []string{
		"postgres://app@db.example.com:5432/appdb",
		"Server=example.com;Database=docs;Integrated Security=true",
		"see redis://cache.example.com:6379 in the public docs",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, body),
		}))
		if e.Verdict != VerdictGeneric {
			t.Fatalf("public DSN fabricated leak: %q %+v", body, e)
		}
	}
}

func TestReview20261228EncodedSignatures(t *testing.T) {
	plain := "Traceback (most recent call last):"
	bodies := []string{
		`{"error":"\x54raceback (most recent call last):"}`,
		`{"error":"\u{54}raceback (most recent call last):"}`,
		"Traceback+(most+recent+call+last)%3A",
		"blob " + base64.StdEncoding.EncodeToString([]byte(plain)),
		"blob " + hex.EncodeToString([]byte(plain)),
	}
	for _, body := range bodies {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, body),
		}))
		if e.Categories[CategoryStackTrace] != 1 {
			t.Fatalf("encoded body evaded stack_trace: %q %+v", body, e)
		}
	}
	// Positive controls: encoded generic text and inert
	// lookalikes stay generic.
	for _, body := range []string{
		"blob " + base64.StdEncoding.EncodeToString([]byte("something went wrong")),
		"blob " + hex.EncodeToString([]byte("something went wrong")),
		`{"error":"\x54hank you, try again later"}`,
		"a+b=c and 2+2=4",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, body),
		}))
		if e.Verdict != VerdictGeneric {
			t.Fatalf("benign encoded body fabricated leak: %q %+v", body, e)
		}
	}
}

func TestReview20261228NewerLeakShapes(t *testing.T) {
	cases := []struct{ body, category string }{
		{"panicked at src/main.rs:2:5:\nindex out of bounds", CategoryStackTrace},
		{"Unclosed quotation mark after the character string 'x'.", CategorySQLError},
		{`ERROR: syntax error at or near "SELCT" at character 1`, CategorySQLError},
		{"ActiveRecord::StatementInvalid: PG::UndefinedTable: relation missing", CategorySQLError},
		{"lighttpd/1.4.69", CategoryVersionBanner},
		{"X-AspNet-Version: 4.0.30319", CategoryVersionBanner},
		{"open /root/.ssh/id_rsa: permission denied", CategoryFilePath},
		{"failed to load /home/deploy/.aws/credentials", CategoryFilePath},
	}
	for _, c := range cases {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, c.body),
		}))
		if e.Categories[c.category] != 1 {
			t.Fatalf("body %q evaded %s: %+v", c.body, c.category, e)
		}
	}
	for _, body := range []string{
		"syntax error in your essay, please revise",
		"panicked at the disco: doors at 8",
		"lighttpd documentation and release notes",
		"your ssh key settings page",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, body),
		}))
		if e.Verdict != VerdictGeneric {
			t.Fatalf("near miss fabricated leak: %q %+v", body, e)
		}
	}
}

func TestReview20261228PIITemplateSegments(t *testing.T) {
	phone := strings.Join([]string{"+92", "300", "1234567"}, "-")
	card := strings.Join([]string{"4111", "1111", "1111", "1111"}, "-")
	cnic := strings.Join([]string{"35202", "1234567", "1"}, "-")
	for _, seg := range []string{phone, card, cnic} {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/users/"+seg, 500, "boom"),
		}))
		if strings.Contains(e.Template, seg) || strings.Contains(e.Detail(), seg) {
			t.Fatalf("template/detail echoed PII segment: %s %q", e.Template, e.Detail())
		}
		hand := Entry{Template: "/users/" + seg, Verdict: VerdictGeneric, ErrorHits: 1}
		if strings.Contains(hand.Detail(), seg) {
			t.Fatalf("hand-built detail echoed PII segment: %q", hand.Detail())
		}
	}
	// Positive controls: ordinary route words survive.
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/password-reset", 500, "boom"),
	}))
	if e.Template != "/password-reset" {
		t.Fatalf("route word folded: %s", e.Template)
	}
}

func TestReview20261228DetailVerdictHonesty(t *testing.T) {
	// Unknown verdict must not fabricate the generic shape.
	e := Entry{Template: "/x", Verdict: "bogus_verdict", ErrorHits: 2}
	if d := e.Detail(); strings.Contains(d, "no leak category matched") ||
		strings.Contains(d, "generic shape") {
		t.Fatalf("unknown verdict fabricated generic claim: %q", d)
	}
	// Leak verdict with zero leak hits / non-positive
	// category counts must not claim a match.
	e = Entry{Template: "/x", Verdict: VerdictLeak, ErrorHits: 3, LeakHits: 0,
		Categories: map[string]int{CategoryStackTrace: 0, CategorySQLError: -2}}
	if d := e.Detail(); strings.Contains(d, "matched leak categories") ||
		strings.Contains(d, "stack_trace") || strings.Contains(d, "sql_error") {
		t.Fatalf("empty leak detail fabricated match: %q", d)
	}
	// Generic verdict with only zero-count categories is
	// still the generic shape.
	e = Entry{Template: "/x", Verdict: VerdictGeneric, ErrorHits: 2,
		Categories: map[string]int{CategoryStackTrace: 0}}
	if d := e.Detail(); !strings.Contains(d, "no leak category matched") {
		t.Fatalf("zero-count generic detail contradicted itself: %q", d)
	}
	// Positive controls: genuine entries render as before.
	e = Entry{Template: "/x", Verdict: VerdictLeak, ErrorHits: 4, LeakHits: 1,
		Categories: map[string]int{CategoryStackTrace: 1}}
	if d := e.Detail(); !strings.Contains(d, "stack_trace") ||
		!strings.Contains(d, "1 of 4") {
		t.Fatalf("genuine leak detail broken: %q", d)
	}
}
