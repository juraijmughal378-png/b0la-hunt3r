package fieldvis

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. Documented contract under
// test: 2xx JSON responses only; per (method, template)
// field sets per identity; sensitive-named fields (last
// path component) outrank differing field sets; field
// names only are recorded — never values, and identifier
// values in the URL must not survive into the template
// or Detail (the opaque-ID leak class fixed centrally in
// models.FoldPathSegment earlier today).

func hardeningOnly(t *testing.T, templates []Template) Template {
	t.Helper()
	if len(templates) != 1 {
		t.Fatalf("want 1 template, got %d: %+v", len(templates), templates)
	}
	return templates[0]
}

func hardeningRendered(tmpl Template) string {
	return fmt.Sprintf("%+v\n%s", tmpl, tmpl.Detail())
}

// Opaque/separator/negative identifier values in the path
// must collapse, never print verbatim in Template or
// Detail; token/email segments fold to {redacted};
// userinfo, query and fragment secrets never appear.
func TestHardeningOpaqueIDValuesNeverPrinted(t *testing.T) {
	cases := []struct {
		url     string
		secret  string
		wantSeg string
	}{
		{"http://lab/api/wallets/wallet-abcdef-123", "wallet-abcdef-123", "{id}"},
		{"http://lab/api/wallets/wallet_abcdef_123", "wallet_abcdef_123", "{id}"},
		{"http://lab/api/wallets/wallet.abcdef.123", "wallet.abcdef.123", "{id}"},
		{"http://lab/api/wallets/a1b2c3d4e5", "a1b2c3d4e5", "{id}"},
		{"http://lab/api/orders/-123456", "-123456", "{id}"},
		{"http://lab/api/users/alice@example.com", "alice@example.com", "{redacted}"},
		{"http://lab/api/reset/0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef", "{redacted}"},
		{"http://user:hunter2secret@lab/api/users/42?token=querysecret123#fragsecret", "hunter2secret", "{id}"},
	}
	for _, tc := range cases {
		tmpl := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", tc.url, 200, `{"id":1,"name":"a"}`),
		}))
		rendered := hardeningRendered(tmpl)
		for _, leak := range []string{tc.secret, "querysecret123", "fragsecret"} {
			if strings.Contains(rendered, leak) {
				t.Errorf("%s: rendered template leaks %q: %s", tc.url, leak, rendered)
			}
		}
		if !strings.Contains(tmpl.Template, tc.wantSeg) {
			t.Errorf("%s: template = %q, want segment %s", tc.url, tmpl.Template, tc.wantSeg)
		}
	}
	// Two concrete opaque IDs aggregate onto one template.
	tmpl := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/wallets/wallet-abcdef-123", 200, `{"id":1,"balance":5}`),
		ex("bob", "GET", "http://lab/api/wallets/wallet-999999-xyz", 200, `{"id":2}`),
	}))
	if tmpl.Template != "/api/wallets/{id}" || tmpl.Verdict != VerdictDiffers {
		t.Fatalf("aggregated opaque template = %+v", tmpl)
	}
}

// Field values are never recorded: secret/canary values in
// the response body (including under sensitive names and
// nested/array positions) must not appear anywhere in the
// rendered inventory, while the field names do.
func TestHardeningValuesNeverRecorded(t *testing.T) {
	body := `{"id":1,"passwordHash":"canary-hash-value","owner":{"apiToken":"canary-token-value"},` +
		`"items":[{"secretNote":"canary-secret-value"}],"name":"canary-plain-value"}`
	tmpl := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/42", 200, body),
	}))
	rendered := hardeningRendered(tmpl)
	for _, canary := range []string{
		"canary-hash-value", "canary-token-value",
		"canary-secret-value", "canary-plain-value",
	} {
		if strings.Contains(rendered, canary) {
			t.Errorf("rendered template leaks value %q: %s", canary, rendered)
		}
	}
	if tmpl.Verdict != VerdictSensitive {
		t.Fatalf("verdict = %s, want sensitive", tmpl.Verdict)
	}
	for _, field := range []string{"passwordHash", "owner.apiToken", "items.secretNote"} {
		found := false
		for _, f := range tmpl.SensitiveFields {
			if f == field {
				found = true
			}
		}
		if !found {
			t.Errorf("sensitive fields %v missing %q", tmpl.SensitiveFields, field)
		}
	}
}

// Served is exactly 200-299; everything else is ignored
// even when the body carries sensitive fields.
func TestHardeningStatusBoundaries(t *testing.T) {
	for _, status := range []int{-1, 0, 100, 199, 300, 301, 400, 403, 404, 500} {
		templates := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/users/42", status, `{"passwordHash":"x"}`),
		})
		if len(templates) != 0 {
			t.Errorf("status %d: templates = %+v, want none", status, templates)
		}
	}
	for _, status := range []int{200, 201, 204, 299} {
		tmpl := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/users/42", status, `{"name":"a"}`),
		}))
		if tmpl.Verdict != VerdictUniform {
			t.Errorf("status %d: verdict = %s, want uniform", status, tmpl.Verdict)
		}
	}
}

// Every documented sensitive fragment flags, in camelCase,
// snake_case and nested positions (last component decides);
// sensitive outranks differs.
func TestHardeningSensitiveFragments(t *testing.T) {
	fields := []string{
		"password", "passwdHash", "passwordHash", "apiToken",
		"clientSecret", "apiKey", "api_key", "ssn", "userRole",
		"isAdmin", "internalNotes", "privateKey", "salaryBand",
		"bankAccount", "creditCard", "cvv", "otpCode",
		"sessionId", "credentialId",
	}
	for _, field := range fields {
		body := fmt.Sprintf(`{"id":1,%q:"x"}`, field)
		tmpl := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/users/42", 200, body),
			ex("bob", "GET", "http://lab/api/users/43", 200, `{"id":2}`),
		}))
		if tmpl.Verdict != VerdictSensitive {
			t.Errorf("field %q: verdict = %s, want sensitive (fields %v)", field, tmpl.Verdict, tmpl.SensitiveFields)
		}
	}
	// Nested: last component decides, in both directions.
	tmpl := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/42", 200,
			`{"owner":{"role":"member"},"tokenCount":3}`),
	}))
	// tokenCount contains the "token" fragment: substring
	// matching flags it by design.
	if strings.Join(tmpl.SensitiveFields, ",") != "owner.role,tokenCount" {
		t.Fatalf("sensitive = %v, want [owner.role tokenCount]", tmpl.SensitiveFields)
	}
	// Hyphenated api-key spelling: api_key is a documented
	// fragment, so the hyphen form must flag too.
	tmpl = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/42", 200, `{"x-api-key":"x"}`),
	}))
	if tmpl.Verdict != VerdictSensitive {
		t.Fatalf("x-api-key verdict = %s, want sensitive", tmpl.Verdict)
	}
}

// Field-path shapes: root arrays union their elements,
// nested arrays traverse, scalar/empty roots record
// nothing, duplicate keys record once.
func TestHardeningFieldPathShapes(t *testing.T) {
	tmpl := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users", 200,
			`[{"id":1,"name":"a"},{"id":2,"email":"b@x"}]`),
	}))
	if got := strings.Join(tmpl.FieldsByID["alice"], ","); got != "email,id,name" {
		t.Fatalf("root array fields = %q, want email,id,name", got)
	}
	tmpl = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/grid", 200,
			`{"rows":[[{"sku":"a"}]],"tags":["x","y"],"meta":null}`),
	}))
	if got := strings.Join(tmpl.FieldsByID["alice"], ","); got != "meta,rows,rows.sku,tags" {
		t.Fatalf("nested array fields = %q", got)
	}
	for _, body := range []string{`42`, `"text"`, `true`, `null`, `{}`, `[]`, ``, `   `} {
		if templates := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/x", 200, body),
		}); len(templates) != 0 {
			t.Errorf("body %q: templates = %+v, want none", body, templates)
		}
	}
	// Duplicate JSON keys: one field path, last value wins
	// upstream; the inventory records the name once.
	tmpl = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/42", 200, `{"name":"a","name":"b"}`),
	}))
	if got := strings.Join(tmpl.FieldsByID["alice"], ","); got != "name" {
		t.Fatalf("duplicate key fields = %q, want name", got)
	}
}

// An identity whose only field is the empty-string key
// still has a field set; differing from another identity
// must verdict differs deterministically, every run.
func TestHardeningEmptyKeyFieldDiffersDeterministic(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "GET", "http://lab/api/profile", 200, `{"":1}`),
		ex("bob", "GET", "http://lab/api/profile", 200, `{"name":"bob"}`),
	}
	for i := 0; i < 100; i++ {
		tmpl := hardeningOnly(t, Analyze(exchanges))
		if tmpl.Verdict != VerdictDiffers {
			t.Fatalf("run %d: verdict = %s, want differs (fields %v)", i, tmpl.Verdict, tmpl.FieldsByID)
		}
	}
}

// Aggregation: field sets union across an identity's
// exchanges; identity labels compare exactly (empty and
// case variants are distinct); method case normalises.
func TestHardeningAggregationAndIdentityEdges(t *testing.T) {
	tmpl := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "get", "http://lab/api/profile", 200, `{"id":1,"name":"a"}`),
		ex("alice", "GET", "http://lab/api/profile", 200, `{"id":1,"email":"a@x"}`),
		ex("bob", "Get", "http://lab/api/profile", 200, `{"id":2,"name":"b","email":"b@x"}`),
	}))
	if tmpl.Method != "GET" || tmpl.Verdict != VerdictUniform {
		t.Fatalf("union template = %+v, want GET uniform", tmpl)
	}
	if got := strings.Join(tmpl.FieldsByID["alice"], ","); got != "email,id,name" {
		t.Fatalf("alice union fields = %q", got)
	}
	// Empty label and case variants are their own identities.
	tmpl = hardeningOnly(t, Analyze([]models.Exchange{
		ex("", "GET", "http://lab/api/profile", 200, `{"id":1}`),
		ex("alice", "GET", "http://lab/api/profile", 200, `{"id":2,"name":"a"}`),
		ex("Alice", "GET", "http://lab/api/profile", 200, `{"id":3,"name":"A"}`),
	}))
	if len(tmpl.Identities) != 3 || tmpl.Verdict != VerdictDiffers {
		t.Fatalf("identity edges = %+v", tmpl)
	}
	// One identity alone never differs.
	tmpl = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/profile", 200, `{"id":1}`),
	}))
	if tmpl.Verdict != VerdictUniform {
		t.Fatalf("single identity verdict = %s", tmpl.Verdict)
	}
}

// Template shapes: ID forms collapse, route words stay,
// slashes normalise, host/query/fragment do not split.
func TestHardeningTemplateShapes(t *testing.T) {
	cases := []struct{ url, want string }{
		{"http://lab/api/users/0042", "/api/users/{id}"},
		{"http://lab/api/users/550E8400-E29B-41D4-A716-446655440000", "/api/users/{id}"},
		{"http://lab/api/users/507f1f77bcf86cd799439011", "/api/users/{id}"},
		{"http://lab/api/users/%34%32", "/api/users/{id}"},
		{"http://lab/api/users/all", "/api/users/all"},
		{"http://lab/api/users/", "/api/users"},
		{"http://lab//api//users//42//", "/api/users/{id}"},
		{"http://lab/api/users/42?expand=owner#top", "/api/users/{id}"},
		{"/api/users/42", "/api/users/{id}"},
		{"http://lab/", "/"},
	}
	for _, tc := range cases {
		if got := templateOf(tc.url); got != tc.want {
			t.Errorf("templateOf(%q) = %q, want %q", tc.url, got, tc.want)
		}
	}
	// Same template on two hosts is two surfaces (lane AC
	// 2026-12-25): merging fabricated field_set_differs.
	crossHost := Analyze([]models.Exchange{
		ex("alice", "GET", "http://a.lab/api/users/42", 200, `{"id":1}`),
		ex("bob", "GET", "http://b.lab/api/users/43", 200, `{"id":2,"name":"b"}`),
	})
	if len(crossHost) != 2 {
		t.Fatalf("cross-host records = %+v, want 2 origins", crossHost)
	}
	for _, tm := range crossHost {
		if tm.Verdict != VerdictUniform || len(tm.Identities) != 1 {
			t.Fatalf("cross-host record = %+v, want uniform single identity", tm)
		}
	}
}

// Depth cap: a sensitive field inside the cap flags; one
// buried beyond it is not recorded (documented cap), and
// a pathological deep body neither panics nor explodes.
func TestHardeningDepthCapSensitive(t *testing.T) {
	within := `{"a":{"b":{"passwordHash":"x"}}}`
	tmpl := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/x", 200, within),
	}))
	if tmpl.Verdict != VerdictSensitive {
		t.Fatalf("within-cap verdict = %s", tmpl.Verdict)
	}
	deep := strings.Repeat(`{"a":`, 20) + `{"passwordHash":"x"}` + strings.Repeat(`}`, 20)
	tmpl = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/x", 200, deep),
	}))
	if tmpl.Verdict != VerdictUniform {
		t.Fatalf("beyond-cap verdict = %s, want uniform (cap is documented)", tmpl.Verdict)
	}
	if len(tmpl.FieldsByID["alice"]) > 6 {
		t.Fatalf("deep fields = %v, want at most 6 levels", tmpl.FieldsByID["alice"])
	}
}

// Malformed bodies record nothing and never poison a
// valid exchange on the same template; the request body
// is never inventoried.
func TestHardeningMalformedBodies(t *testing.T) {
	for _, body := range []string{
		`{"id":1`, `{"id":1} {"id":2}`, `{"id":}`, `<html>{}</html>`,
		`{"id":1,}`, `{'id':1}`,
	} {
		if templates := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/x", 200, body),
		}); len(templates) != 0 {
			t.Errorf("malformed body %q: templates = %+v, want none", body, templates)
		}
	}
	tmpl := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/42", 200, `{"id":1`),
		{IdentityLabel: "alice", Method: "GET", URL: "http://lab/api/users/42",
			Status: 200, RequestBody: `{"passwordHash":"x"}`,
			ResponseBody: `{"id":1,"name":"a"}`},
	}))
	if tmpl.Verdict != VerdictUniform {
		t.Fatalf("valid-after-malformed verdict = %s, want uniform", tmpl.Verdict)
	}
}

// Determinism and immutability: repeated and reversed
// input give identical output; inputs are not mutated;
// mutating a returned record does not poison re-runs.
func TestHardeningDeterministicImmutable(t *testing.T) {
	exchanges := []models.Exchange{
		ex("bob", "GET", "http://lab/api/users/43", 200, `{"id":2,"name":"b"}`),
		ex("alice", "GET", "http://lab/api/users/42", 200, `{"id":1,"name":"a","role":"member"}`),
		ex("alice", "PUT", "http://lab/api/users/42", 200, `{"id":1}`),
		ex("bob", "GET", "http://lab/api/docs/9", 200, `{"id":9,"title":"t"}`),
	}
	snapshot := append([]models.Exchange{}, exchanges...)
	baseline := Analyze(exchanges)
	for i := 0; i < 50; i++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, baseline) {
			t.Fatalf("run %d differs:\n%+v\nvs\n%+v", i, got, baseline)
		}
	}
	reversed := []models.Exchange{exchanges[3], exchanges[2], exchanges[1], exchanges[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("reversed input differs:\n%+v\nvs\n%+v", got, baseline)
	}
	if !reflect.DeepEqual(exchanges, snapshot) {
		t.Fatalf("input mutated: %+v", exchanges)
	}
	baseline[0].FieldsByID["alice"] = []string{"MUTATED"}
	baseline[0].Identities[0] = "MUTATED"
	if got := Analyze(exchanges); strings.Contains(fmt.Sprintf("%+v", got), "MUTATED") {
		t.Fatalf("returned-record mutation poisoned re-run: %+v", got)
	}
	// nil and empty agree, non-nil empty result.
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("Analyze(nil) = %+v, want non-nil empty", got)
	}
	if got := Analyze([]models.Exchange{}); got == nil || len(got) != 0 {
		t.Fatalf("Analyze(empty) = %+v, want non-nil empty", got)
	}
}

// Sort order: severity, then template, then method.
func TestHardeningSortOrder(t *testing.T) {
	templates := Analyze([]models.Exchange{
		ex("alice", "PUT", "http://lab/api/users/42", 200, `{"id":1}`),
		ex("alice", "GET", "http://lab/api/users/42", 200, `{"id":1}`),
		ex("alice", "DELETE", "http://lab/api/users/42", 200, `{"id":1}`),
		ex("alice", "GET", "http://lab/api/admin/42", 200, `{"id":1,"role":"x"}`),
	})
	if len(templates) != 4 {
		t.Fatalf("templates = %+v", templates)
	}
	if templates[0].Verdict != VerdictSensitive {
		t.Fatalf("first = %+v, want sensitive first", templates[0])
	}
	gotMethods := []string{templates[1].Method, templates[2].Method, templates[3].Method}
	if strings.Join(gotMethods, ",") != "DELETE,GET,PUT" {
		t.Fatalf("method order = %v, want DELETE,GET,PUT", gotMethods)
	}
}
