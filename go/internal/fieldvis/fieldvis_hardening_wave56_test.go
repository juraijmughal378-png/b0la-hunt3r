package fieldvis

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 56 hardening. Contract additions under test:
// sensitive-name matching is whole-token (lookalikes stay
// quiet) after undoing encoded/obfuscated spellings;
// identity/method padding aggregates instead of splitting;
// no recorded label, field name or template segment can
// inject a line into Detail; dynamic map keys and
// matrix/name=value path values never print; field-path
// recording is unambiguous (dotted/empty/NUL keys) and
// bounded on huge bodies.

func wave56Only(t *testing.T, templates []Template) Template {
	t.Helper()
	if len(templates) != 1 {
		t.Fatalf("want 1 template, got %d: %+v", len(templates), templates)
	}
	return templates[0]
}

func wave56Rendered(tmpl Template) string {
	return fmt.Sprintf("%+v\n%s", tmpl, tmpl.Detail())
}

// Encoded/obfuscated sensitive spellings flag; benign
// lookalikes that merely contain a sensitive substring
// stay quiet; established pins (tokenCount, x-api-key,
// owner.apiToken) keep flagging.
func TestWave56SensitiveSpellingsAndLookalikes(t *testing.T) {
	flag := []string{
		"pass_word", "pass-word", "pass word", "pass.word",
		"pass_wo_rd", "passphrase", "passcode", "pwd",
		"p@ssword", "passw0rd", "s3cret", "t0ken", "r0le",
		"api.key", "api key", "pass%77ord", "pass%2577ord",
		"pass\u200bword", "secr\u00adet", "ｐａｓｓｗｏｒｄ",
		"pаssword", // Cyrillic а
		"pinCode", "pincode", "salt", "iban", "authorization",
		"jwt", "tokenCount", "x-api-key", "apiKeys", "roles",
		"credentials", "password1", "hashedPassword",
	}
	for _, field := range flag {
		tmpl := wave56Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/x", 200, fmt.Sprintf(`{%q:"v"}`, field)),
		}))
		if tmpl.Verdict != VerdictSensitive {
			t.Errorf("field %q: verdict = %s, want sensitive (fields %v)", field, tmpl.Verdict, tmpl.FieldsByID)
		}
	}
	quiet := []string{
		"discardCount", "wildcard", "cardinality", "cardboard",
		"scorecard", "cardigan", "secretary", "secretaryName",
		"hashtag", "hashbrown", "bankruptcy", "riverbank",
		"administered", "internalization", "sessional",
		"hotpot", "roleplay", "tokenized", "author", "authorName",
		"shipping", "enrolledCount", "name", "title", "email",
	}
	for _, field := range quiet {
		tmpl := wave56Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/x", 200, fmt.Sprintf(`{%q:"v"}`, field)),
		}))
		if tmpl.Verdict != VerdictUniform || len(tmpl.SensitiveFields) != 0 {
			t.Errorf("field %q: verdict = %s sensitive %v, want uniform quiet", field, tmpl.Verdict, tmpl.SensitiveFields)
		}
	}
	// Nested: last component decides, dotted single key too.
	tmpl := wave56Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/x", 200, `{"owner":{"role":"m"},"token":{"name":"t"}}`),
	}))
	if got := strings.Join(tmpl.SensitiveFields, ","); got != "owner.role,token" {
		t.Fatalf("nested sensitive = %q, want owner.role,token", got)
	}
}

// Identity and method padding aggregate onto one record
// instead of fabricating a split/difference; control
// characters and commas in labels, methods and field
// names cannot inject lines or list items into Detail;
// empty method and unparseable/empty URLs are skipped
// rather than grouped at "/" or "".
func TestWave56PaddingAggregationAndDetailInjection(t *testing.T) {
	tmpl := wave56Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p", 200, `{"id":1}`),
		ex(" alice\t", " get ", "http://lab/api/p", 200, `{"id":2,"name":"a"}`),
		ex("bob", "\tGeT\n", "http://lab/api/p", 200, `{"id":3,"name":"b"}`),
	}))
	if tmpl.Method != "GET" || len(tmpl.Identities) != 2 || tmpl.Verdict != VerdictUniform {
		t.Fatalf("padded aggregation = %+v, want GET, 2 identities, uniform", tmpl)
	}
	// Injection attempts in every rendered surface.
	tmpl = wave56Only(t, Analyze([]models.Exchange{
		ex("alice\nFAKE, eve", "GET\nFAKE sensitive_fields_exposed", "http://lab/api/do%0acs/42", 200,
			"{\"role\\nFAKE LINE\":\"x\",\"ssn, cvv\":\"y\"}"),
		ex("carol", "GET\nFAKE sensitive_fields_exposed", "http://lab/api/do%0acs/43", 200, `{"id":2}`),
	}))
	if strings.Contains(tmpl.Detail(), "\n") || strings.Contains(tmpl.Template, "\n") ||
		strings.Contains(tmpl.Method, "\n") {
		t.Fatalf("line injection survived: method=%q template=%q detail=%q", tmpl.Method, tmpl.Template, tmpl.Detail())
	}
	for _, id := range tmpl.Identities {
		if strings.ContainsAny(id, "\n\r\t") {
			t.Fatalf("identity carries controls: %q", id)
		}
	}
	if strings.Contains(tmpl.Detail(), "ssn, cvv") {
		t.Fatalf("comma in field name fabricates list items: %q", tmpl.Detail())
	}
	// A manually built Template is sanitised by Detail too.
	manual := Template{Method: "GET\nFAKE", Template: "/api/x\nFAKE", Verdict: VerdictDiffers,
		Identities: []string{"alice, bob\nFAKE", "carol"}}
	if strings.Contains(manual.Detail(), "\n") || strings.Contains(manual.Detail(), "(alice, bob") {
		t.Fatalf("manual Detail injection: %q", manual.Detail())
	}
	// Empty method / empty or unparseable URL: no fabricated
	// grouping with the real root endpoint.
	templates := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/", 200, `{"id":1}`),
		ex("bob", "GET", "://bad url", 200, `{"id":2,"email":"b"}`),
		ex("carol", "GET", "", 200, `{"id":3,"name":"c"}`),
		ex("dave", " ", "http://lab/api/p", 200, `{"id":4,"name":"d"}`),
		ex("erin", "", "http://lab/api/p", 200, `{"id":5}`),
	})
	tmpl = wave56Only(t, templates)
	if tmpl.Template != "/" || tmpl.Verdict != VerdictUniform || len(tmpl.Identities) != 1 {
		t.Fatalf("malformed grouping = %+v, want only the real root record", tmpl)
	}
}

// Secret/ID values riding in matrix params, name=value
// segments and dynamic JSON map keys never print, and
// encoded/dot-segment/extension spellings of one endpoint
// aggregate instead of splitting.
func TestWave56SecretsNeverPrintedAndTemplateSpellings(t *testing.T) {
	cases := []struct{ url, secret, want string }{
		{"http://lab/api/users/42;jsessionid=SECRETVALUE123", "SECRETVALUE123", "/api/users/{id}"},
		{"http://lab/api/users;token=abc123secret/42", "abc123secret", "/api/users/{id}"},
		{"http://lab/api/token=abc123secret/x", "abc123secret", "/api/token={redacted}/x"},
		{"http://lab/api/users/%3Bjsessionid%3DSECRETVALUE123", "SECRETVALUE123", "/api/users"},
		{"http://lab/api/users/%2534%2532", "%34%32", "/api/users/{id}"},
		{"http://lab/api/./users/42", "", "/api/users/{id}"},
		{"http://lab/api/x/../users/42", "", "/api/users/{id}"},
		{"http://lab/api/users/%2e%2e/admin", "", "/api/admin"},
		{"http://lab/api/users/..;/admin", "", "/api/admin"},
		{"http://lab/api/users/42.json", "42.json", "/api/users/{id}.json"},
		{"http://lab/api/users/+42", "+42", "/api/users/{id}"},
		{"http://lab/api/users/0x2a", "0x2a", "/api/users/{id}"},
		{`http://lab\api\users\42`, "", "/api/users/{id}"},
		{"http://lab/api/users%5c42", "", "/api/users/{id}"},
		{"http://lab/api/users%252f42", "", "/api/users/{id}"},
	}
	for _, tc := range cases {
		tmpl := wave56Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", tc.url, 200, `{"id":1}`),
		}))
		if tmpl.Template != tc.want {
			t.Errorf("%s: template = %q, want %q", tc.url, tmpl.Template, tc.want)
		}
		if tc.secret != "" && strings.Contains(wave56Rendered(tmpl), tc.secret) {
			t.Errorf("%s: rendered leaks %q: %s", tc.url, tc.secret, wave56Rendered(tmpl))
		}
	}
	// Extension IDs aggregate across concrete values.
	tmpl := wave56Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/42.json", 200, `{"id":1}`),
		ex("bob", "GET", "http://lab/api/users/43.json", 200, `{"id":2,"name":"b"}`),
	}))
	if tmpl.Verdict != VerdictDiffers {
		t.Fatalf("extension aggregation = %+v, want differs", tmpl)
	}
	// Dynamic map keys: identifier/token values fold, while
	// digit-bearing sensitive field names keep their name.
	body := `{"alice@example.com":{"name":"a"},` +
		`"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart":{"name":"a"},` +
		`"550e8400-e29b-41d4-a716-446655440000":{"name":"a"},` +
		`"0123456789abcdef0123456789abcdef":{"name":"a"},` +
		`"wallet-abcdef-123":{"name":"a"},"42":{"name":"a"},` +
		`"sha256Hash":"x","base64Token":"y"}`
	tmpl = wave56Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p", 200, body),
	}))
	rendered := wave56Rendered(tmpl)
	for _, leak := range []string{
		"alice@example.com", "eyJhbGciOiJIUzI1NiJ9",
		"550e8400-e29b-41d4-a716-446655440000",
		"0123456789abcdef0123456789abcdef", "wallet-abcdef-123",
	} {
		if strings.Contains(rendered, leak) {
			t.Errorf("dynamic key leaks %q: %s", leak, rendered)
		}
	}
	if tmpl.Verdict != VerdictSensitive {
		t.Fatalf("verdict = %s, want sensitive via sha256Hash/base64Token", tmpl.Verdict)
	}
	for _, field := range []string{"sha256Hash", "base64Token", "{redacted}.name", "{id}.name"} {
		found := false
		for _, f := range tmpl.FieldsByID["alice"] {
			if f == field {
				found = true
			}
		}
		if !found {
			t.Errorf("fields %v missing %q", tmpl.FieldsByID["alice"], field)
		}
	}
}

// Field-path recording is unambiguous: a dotted key is
// not a nested object, an empty key keeps its level, and
// a NUL-bearing key cannot fabricate field-set equality.
// Reversed input (including cross-host origin separation
// with equal field sets, lane AC 2026-12-25) is identical.
func TestWave56FieldPathAmbiguityAndDeterminism(t *testing.T) {
	tmpl := wave56Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p", 200, `{"a.b":1,"a":2}`),
		ex("bob", "GET", "http://lab/api/p", 200, `{"a":{"b":1}}`),
	}))
	if tmpl.Verdict != VerdictDiffers {
		t.Fatalf("dotted-key verdict = %s fields %v, want differs", tmpl.Verdict, tmpl.FieldsByID)
	}
	if got := strings.Join(tmpl.FieldsByID["alice"], ","); got != `a,a\.b` {
		t.Fatalf("alice fields = %q, want a,a\\.b", got)
	}
	tmpl = wave56Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p", 200, `{"":{"name":"a"}}`),
		ex("bob", "GET", "http://lab/api/p", 200, `{"name":"b"}`),
	}))
	if tmpl.Verdict != VerdictDiffers ||
		strings.Join(tmpl.FieldsByID["alice"], ",") != ",.name" {
		t.Fatalf("empty-key nesting = %+v, want differs with ,.name", tmpl)
	}
	tmpl = wave56Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p", 200, "{\"a\\u0000b\":1}"),
		ex("bob", "GET", "http://lab/api/p", 200, `{"a":1,"b":2}`),
	}))
	if tmpl.Verdict != VerdictDiffers {
		t.Fatalf("NUL-key verdict = %s fields %v, want differs", tmpl.Verdict, tmpl.FieldsByID)
	}
	exchanges := []models.Exchange{
		ex("bob", "GET", "http://b.lab/api/users/43", 200, `{"id":2,"name":"b"}`),
		ex("alice", "GET", "http://a.lab/api/users/42", 200, `{"id":1,"name":"a"}`),
		ex("alice", "PUT", "http://a.lab/api/users/42", 200, `{"id":1,"role":"m"}`),
	}
	baseline := Analyze(exchanges)
	reversed := []models.Exchange{exchanges[2], exchanges[1], exchanges[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("reversed differs:\n%+v\nvs\n%+v", got, baseline)
	}
	// Cross-host same template, equal field sets: origin
	// separation must not fabricate a difference, and the
	// two GET origins stay two records.
	getRecords := 0
	for _, tm := range baseline {
		if tm.Method == "GET" {
			getRecords++
			if tm.Verdict != VerdictUniform {
				t.Fatalf("cross-host equal sets verdict = %s, want uniform", tm.Verdict)
			}
		}
	}
	if getRecords != 2 {
		t.Fatalf("cross-host GET records = %d, want 2 origins", getRecords)
	}
}

// Huge bodies stay bounded: breadth is node-budgeted,
// a giant key cannot amplify into every child path, and
// malformed/empty shapes still record nothing.
func TestWave56HugeAndMalformedBounded(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("[")
	for i := 0; i < 200000; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"f%d":1}`, i)
	}
	sb.WriteString("]")
	tmpl := wave56Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p", 200, sb.String()),
	}))
	if n := len(tmpl.FieldsByID["alice"]); n == 0 || n > 100000 {
		t.Fatalf("huge breadth recorded %d fields, want 1..100000", n)
	}
	// Giant parent key with many children: recorded paths
	// stay short (no prefix amplification).
	var body strings.Builder
	body.WriteString(`{"`)
	body.WriteString(strings.Repeat("k", 100000))
	body.WriteString(`":{`)
	for i := 0; i < 1000; i++ {
		if i > 0 {
			body.WriteString(",")
		}
		fmt.Fprintf(&body, `"c%d":1`, i)
	}
	body.WriteString("}}")
	tmpl = wave56Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p", 200, body.String()),
	}))
	for _, field := range tmpl.FieldsByID["alice"] {
		if len(field) > 600 {
			t.Fatalf("recorded field path length %d, want <= 600", len(field))
		}
	}
	// Long identity/method/segment labels are capped.
	tmpl = wave56Only(t, Analyze([]models.Exchange{
		ex(strings.Repeat("a", 5000), strings.Repeat("G", 5000),
			"http://lab/api/"+strings.Repeat("s", 5000), 200, `{"id":1}`),
	}))
	if len(tmpl.Identities[0]) > 300 || len(tmpl.Method) > 300 || len(tmpl.Template) > 400 {
		t.Fatalf("labels uncapped: id %d method %d template %d",
			len(tmpl.Identities[0]), len(tmpl.Method), len(tmpl.Template))
	}
	for _, bad := range []string{``, ` `, `{`, `{"a":}`, `[1,2`, `{"a":1} {"b":2}`} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/p", 200, bad),
		}); len(got) != 0 {
			t.Errorf("malformed body %q recorded %+v", bad, got)
		}
	}
}
