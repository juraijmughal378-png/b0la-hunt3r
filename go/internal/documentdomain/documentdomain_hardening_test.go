package documentdomain

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2 (2026-12-16): adversarial shapes. Every
// behaviour change below was confirmed failing first. The
// documented comment/string-literal counting is unchanged.

func hardAnalyze(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/dashboard", body),
	})
}

func TestHardeningCaseSensitiveIdentifiers(t *testing.T) {
	// JavaScript identifiers are case-sensitive: Document is
	// the constructor function, DOCUMENT/Domain are other
	// names entirely — none of these relax the SOP.
	cases := map[string]string{
		"Document":       `<script>Document.domain = "example.test";</script>`,
		"DOCUMENT":       `<script>DOCUMENT.DOMAIN = "example.test";</script>`,
		"bracket Domain": `<script>document['Domain'] = "example.test";</script>`,
		// $ and unicode letters are identifier characters, so
		// these are different variables / properties.
		"dollar document":  `<script>$document.domain = "example.test";</script>`,
		"unicode document": "<script>\u00e9document.domain = \"example.test\";</script>",
		"domain dollar":    `<script>document.domain$ = "example.test";</script>`,
		"domain unicode":   "<script>document.domain\u00e9 = \"example.test\";</script>",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if entries := hardAnalyze(body); len(entries) != 0 {
				t.Fatalf("entries = %+v", entries)
			}
		})
	}
}

func TestHardeningEscapedAndCommentedShapesFlag(t *testing.T) {
	cases := map[string]string{
		// Unicode escapes are valid in JS identifiers and in
		// the bracket string.
		"escaped domain":   `<script>document.dom\u0061in = "example.test";</script>`,
		"escaped document": `<script>docu\u006dent.domain = "example.test";</script>`,
		"escaped bracket":  `<script>document['dom\u0061in'] = "example.test";</script>`,
		"brace escape":     `<script>document.dom\u{61}in = "example.test";</script>`,
		"template bracket": "<script>document[`domain`] = \"example.test\";</script>",
		// Comments between tokens are whitespace in JS.
		"comment between": `<script>document /*x*/ . /*y*/ domain /*z*/ = "example.test";</script>`,
		"line comment":    "<script>document //x\n.domain = \"example.test\";</script>",
		// Logical assignment is still an assignment shape.
		"logical and": `<script>document.domain &&= "example.test";</script>`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			entries := hardAnalyze(body)
			if e, ok := verdicts(entries)[VerdictAssignment]; !ok || !e.Loud {
				t.Fatalf("entries = %+v", entries)
			}
		})
	}
	// An escape that decodes to punctuation is not an
	// identifier character: document\u002edomain is not
	// member access and must not be manufactured.
	if entries := hardAnalyze(`<script>document\u002edomain = "example.test";</script>`); len(entries) != 0 {
		t.Fatalf("punctuation escape entries = %+v", entries)
	}
	// Comparisons stay quiet, including after a comment.
	entries := hardAnalyze(`<script>if (document.domain /*x*/ === "app.example.test") {}</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictRead || entries[0].Loud {
		t.Fatalf("comparison entries = %+v", entries)
	}
	// Huge body with the assignment at the end of the scan
	// window still flags; value never leaks.
	body := strings.Repeat("x", 100000) + `<script>document.domain = "secret.example.test";</script>`
	entries = hardAnalyze(body)
	if e, ok := verdicts(entries)[VerdictAssignment]; !ok ||
		strings.Contains(e.Detail(), "secret") {
		t.Fatalf("huge entries = %+v", entries)
	}
}

func TestHardeningEscapeAndCommentEdges(t *testing.T) {
	// Out-of-range and punctuation escapes are left alone.
	if got := decodeIdentifierEscapes(`a\u{110000}b\u002ec`); got != `a\u{110000}b\u002ec` {
		t.Fatalf("decodeIdentifierEscapes = %q", got)
	}
	if got := stripLeadingSpaceAndComments(" /* unterminated"); got != "" {
		t.Fatalf("unterminated block comment = %q", got)
	}
	if got := stripLeadingSpaceAndComments("// line only"); got != "" {
		t.Fatalf("unterminated line comment = %q", got)
	}
	if got := stripLeadingSpaceAndComments(" /*x*/ //y\n = \"v\""); got != "= \"v\"" {
		t.Fatalf("stripLeadingSpaceAndComments = %q", got)
	}
	// Logical-or / nullish assignment shapes are assignments.
	for _, body := range []string{
		`<script>document.domain ||= "example.test";</script>`,
		`<script>document.domain ??= "example.test";</script>`,
	} {
		if _, ok := verdicts(hardAnalyze(body))[VerdictAssignment]; !ok {
			t.Fatalf("%s entries = %+v", body, hardAnalyze(body))
		}
	}
}
