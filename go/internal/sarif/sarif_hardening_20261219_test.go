package sarif

// 2026-12-19 adversarial hardening, second pass over the
// wave-53 surface. Focus: secret/marker leakage through
// spellings wave 53 did not exercise (JSON-quoted and
// compound credential keys, whole Cookie/Authorization
// headers, slash-bearing base64, fullwidth and
// format-character-split markers, sensitive-named property
// keys), escaping of control/bidi characters into parsed
// messages, duplicate-result collapse, fingerprint-key
// determinism, and verdict/kind/signal class mapping.
// Planted values are assembled at runtime so no complete
// secret-shaped literal sits in the repo.

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func h19Marker() string {
	// The project's real canary shape: b0la-canary-<32 hex>.
	return "b0la-" + "canary-" + "0123456789abcdef" + "0123456789abcdef"
}

func h19Short() string { return "hunt" + "er2-value" }

func h19Marshal(t *testing.T, log *Log) string {
	t.Helper()
	data, err := log.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !json.Valid(data) {
		t.Fatalf("output is not valid JSON:\n%s", data)
	}
	return string(data)
}

func h19AssertAbsent(t *testing.T, text string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			t.Errorf("leaked %q into SARIF output:\n%s", secret, text)
		}
	}
}

// Credential key=value spellings a recorded exchange or a
// detail string plausibly carries: JSON-quoted keys,
// backslash-escaped JSON, compound keys (auth_token,
// csrf-token, x-api-key), a spaced "api key", and whole
// Cookie / Authorization headers whose later pairs are as
// secret as the first.
func TestH19CredentialKeySpellingsNeverLeak(t *testing.T) {
	short := h19Short()
	details := []string{
		`{"password":"` + short + `"}`,
		`{"token": "` + short + `", "user": "bob"}`,
		`'client_secret': '` + short + `'`,
		`{\"password\":\"` + short + `\"}`,
		"auth_token=" + short,
		"csrf-token: " + short,
		"x-api-key: " + short,
		"api key: " + short,
		"session_token=" + short + "; theme=dark",
		"Cookie: theme=dark; pref=" + short + "; lang=en",
		"Set-Cookie: pref=" + short + "; Path=/; HttpOnly",
		`Authorization: Digest username="bob", response="` + short + `"`,
		"Proxy-Authorization: Custom " + short,
	}
	for _, detail := range details {
		log := BuildLog([]FlaggedVerdict{{
			Verdict: models.AccessVerdict{IdentityLabel: "bob", ObjectID: "42",
				Expected: "denied", Verdict: "policy_violation", Detail: detail},
			Method: "GET", URL: "https://api.example.test/posts/42", Status: 200,
		}}, nil)
		h19AssertAbsent(t, h19Marshal(t, log), short)
	}
	// The same spellings riding in signal detail/remediation
	// and in a hand-built result message/property.
	signal := BuildSignalLog([]SignalInput{{
		Module: "auth", Verdict: "open", Subject: "/admin",
		Detail: `{"password":"` + short + `"}`, Remediation: "rotate auth_token=" + short,
		Loud: true,
	}})
	h19AssertAbsent(t, h19Marshal(t, signal), short)
	manual := &Log{Runs: []Run{{Results: []Result{{
		RuleID: "CUSTOM", Level: "warning",
		Message:    Text{`{"api_key":"` + short + `"}`},
		Properties: map[string]any{"note": "Cookie: a=1; pref=" + short},
	}}}}}
	h19AssertAbsent(t, h19Marshal(t, manual), short)
	// Ordinary prose around a credential key survives; the
	// value alone is redacted.
	log := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{IdentityLabel: "bob", ObjectID: "42",
			Expected: "denied", Verdict: "inconclusive",
			Detail: "the password field was returned for bob"},
		Method: "GET", URL: "https://api.example.test/posts/42", Status: 200,
	}}, nil)
	if text := h19Marshal(t, log); !strings.Contains(text, "the password field was returned") {
		t.Errorf("ordinary prose mentioning a field name was mangled:\n%s", text)
	}
}

// A base64 secret whose encoding contains '/' (the AWS
// secret-key shape) must not slip past the candidate scan
// by being split at the slashes; an ordinary mixed-case
// route in prose must survive.
func TestH19SlashBearingBase64SecretNeverLeaks(t *testing.T) {
	secret := "wJalrXUtnFEMI" + "/" + "K7MDENG" + "/" + "bPxRfiCYEXAMPLEKEY"
	log := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{IdentityLabel: "bob", ObjectID: "42",
			Expected: "denied", Verdict: "policy_violation",
			Detail: "key material " + secret + " was returned"},
		Method: "GET", URL: "https://api.example.test/posts/42", Status: 200,
	}}, nil)
	h19AssertAbsent(t, h19Marshal(t, log), secret, "wJalrXUtnFEMI", "bPxRfiCYEXAMPLEKEY")

	normal := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{IdentityLabel: "bob", ObjectID: "42",
			Expected: "denied", Verdict: "inconclusive",
			Detail: "see community/api/v2/community/posts/42 for the object"},
		Method: "GET", URL: "https://api.example.test/community/api/v2/community/posts/42",
		Status: 404,
	}}, nil)
	if text := h19Marshal(t, normal); !strings.Contains(text, "community/api/v2/community/posts/42") {
		t.Errorf("ordinary route in prose was redacted:\n%s", text)
	}
}

// Marker spellings that render as the marker but dodge the
// ASCII shape checks: fullwidth characters, and format
// characters (soft hyphen, variation selector, word joiner
// variants) splitting the marker. None may reach the output
// in any field, and the hex suffix must not survive either.
func TestH19MarkerLookalikeSpellingsNeverLeak(t *testing.T) {
	marker := h19Marker()
	fullwidth := strings.Map(func(r rune) rune {
		if r >= '!' && r <= '~' {
			return r - '!' + '！'
		}
		return r
	}, marker)
	spellings := []string{
		fullwidth,
		"b0la-canary-\u00ad" + marker[len("b0la-canary-"):],
		"b0la-cana\ufe0fry-" + marker[len("b0la-canary-"):],
		"b0la\u2063-canary-" + marker[len("b0la-canary-"):],
		"b0la-canary\u061c-" + marker[len("b0la-canary-"):],
	}
	for _, spelling := range spellings {
		log := BuildLog([]FlaggedVerdict{{
			Verdict: models.AccessVerdict{IdentityLabel: spelling, ObjectID: spelling,
				Expected: "denied", Verdict: "policy_violation",
				Detail: "returned " + spelling},
			Method: "GET", URL: "https://api.example.test/posts/42", Status: 200,
		}}, []models.ExposureFinding{{
			Method: "GET", URL: "https://api.example.test/users",
			Operation: "GET /users", FieldPath: "data." + spelling,
			Kind: "sensitive_field", Identities: []string{spelling}, Occurrences: 1,
		}})
		text := h19Marshal(t, log)
		h19AssertAbsent(t, text, spelling, fullwidth, marker,
			"0123456789abcdef0123456789abcdef")
		signal := BuildSignalLog([]SignalInput{{
			Module: "m", Verdict: "v", Subject: "/x/" + spelling,
			Detail: spelling, Loud: false,
		}})
		h19AssertAbsent(t, h19Marshal(t, signal), spelling, marker,
			"0123456789abcdef0123456789abcdef")
	}
}

// A hand-built Log whose property keys name credentials:
// the value is secret by name whatever its shape or type,
// at any nesting depth. A canary as a property key or a
// fingerprint key is likewise not output.
func TestH19SensitivePropertyKeysRedactedByName(t *testing.T) {
	short, marker := h19Short(), h19Marker()
	manual := &Log{Runs: []Run{{Results: []Result{{
		RuleID: "CUSTOM", Level: "warning", Message: Text{"m"},
		Fingerprints: map[string]string{marker: "abc", "b0la/v1": "def"},
		Properties: map[string]any{
			"password":     short,
			"api_key":      short,
			"auth-token":   short,
			"session":      12345678,
			"nested":       map[string]any{"client_secret": short, "keep": "visible"},
			"list":         []any{map[string]any{"token": short}},
			marker:         "visible-too",
			"ordinaryNote": "visible",
		},
	}}}}}
	text := h19Marshal(t, manual)
	h19AssertAbsent(t, text, short, marker, "12345678")
	for _, want := range []string{"visible", "visible-too", "ordinaryNote"} {
		if !strings.Contains(text, want) {
			t.Errorf("ordinary property content %q lost:\n%s", want, text)
		}
	}
}

// Escaping: bidi overrides and format characters in any
// free-text or label field must not survive into the parsed
// SARIF strings — Code Scanning renders these fields, so a
// planted detail must not reorder displayed text. (Control
// characters in prose are preserved by design, JSON-escaped
// and pinned by the earlier hardening test; structural
// labels still collapse them to spaces.) Newline and tab in
// prose are legitimate and stay. Markup characters
// round-trip through JSON unchanged.
func TestH19BidiAndFormatCharactersNeverSurvive(t *testing.T) {
	dirty := "ok\u202eevil\u202c\u2066x\u2069\u00adsoft"
	log := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{IdentityLabel: "bo\x1bb\u202e", ObjectID: "4\r2",
			Expected: "denied", Verdict: "policy_violation", Detail: dirty},
		Method: "GET", URL: "https://api.example.test/posts/42", Status: 200,
	}}, nil)
	signal := BuildSignalLog([]SignalInput{{
		Module: "m\x1b", Verdict: "v\u202e", Subject: "/admin",
		Detail: dirty, Remediation: dirty, Loud: true,
	}})
	manual := &Log{Runs: []Run{{Results: []Result{{
		RuleID: "CUSTOM", Level: "warning", Message: Text{dirty},
		Locations: []Location{{
			PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: "/x"}},
			LogicalLocations: []LogicalLocation{{Name: dirty, Kind: dirty}},
		}},
		Properties: map[string]any{"note": dirty, "list": []string{dirty}},
	}}}}}
	for name, l := range map[string]*Log{"build": log, "signal": signal, "manual": manual} {
		text := h19Marshal(t, l)
		var decoded any
		if err := json.Unmarshal([]byte(text), &decoded); err != nil {
			t.Fatalf("%s: unmarshal: %v", name, err)
		}
		var walk func(v any)
		walk = func(v any) {
			switch value := v.(type) {
			case string:
				for _, r := range value {
					if (r >= '\u202a' && r <= '\u202e') ||
						(r >= '\u2066' && r <= '\u2069') ||
						r == '\u00ad' {
						t.Errorf("%s: parsed string %q carries control/format rune %U",
							name, value, r)
					}
				}
				if !utf8.ValidString(value) {
					t.Errorf("%s: parsed string %q is not valid UTF-8", name, value)
				}
			case []any:
				for _, item := range value {
					walk(item)
				}
			case map[string]any:
				for _, item := range value {
					walk(item)
				}
			}
		}
		walk(decoded)
		// No literal control byte in the raw JSON either.
		for i := 0; i < len(text); i++ {
			if text[i] < 0x20 && text[i] != '\n' {
				t.Errorf("%s: raw JSON carries control byte %#x", name, text[i])
			}
		}
	}
	// Prose newline/tab and markup survive the round trip.
	prose := "line one\n\tindented <tag> & \"quoted\" ${x} `tick`"
	log = BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{IdentityLabel: "bob", ObjectID: "42",
			Expected: "denied", Verdict: "inconclusive", Detail: prose},
		Method: "GET", URL: "https://api.example.test/posts/42", Status: 404,
	}}, nil)
	var decoded Log
	if err := json.Unmarshal([]byte(h19Marshal(t, log)), &decoded); err != nil {
		t.Fatalf("unmarshal prose log: %v", err)
	}
	if msg := decoded.Runs[0].Results[0].Message.Text; !strings.Contains(msg, prose) {
		t.Errorf("prose did not round-trip: %q", msg)
	}
}

// Duplicate results: inputs that differ only in dropped or
// canonicalised parts (query/fragment/userinfo, method and
// enum case/padding, identity order) are one result, in
// every builder and at Marshal time. Results that differ in
// a kept field stay distinct even when the fingerprint —
// the Code Scanning dedupe key — is shared.
func TestH19CanonicalDuplicatesCollapse(t *testing.T) {
	verdict := func(method, rawURL, verdictName, expected, identity string) FlaggedVerdict {
		return FlaggedVerdict{
			Verdict: models.AccessVerdict{IdentityLabel: identity, ObjectID: "42",
				Expected: expected, Verdict: verdictName, Detail: "content returned"},
			Method: method, URL: rawURL, Status: 200,
		}
	}
	log := BuildLog([]FlaggedVerdict{
		verdict("GET", "https://api.example.test/posts/42", "policy_violation", "denied", "bob"),
		verdict(" get ", "https://user:pw@api.example.test/posts/42?token=x#frag",
			" Policy_Violation ", " Denied", " bob "),
		verdict("GET", "https://api.example.test/posts/42?other=1",
			"policy_violation", "denied", "bob"),
	}, []models.ExposureFinding{
		{Method: "GET", URL: "https://api.example.test/users?a=1",
			Operation: "GET /users", FieldPath: "[*].email", Kind: "undeclared_field",
			Identities: []string{"bob", "alice", "bob"}, Occurrences: 2},
		{Method: " get", URL: "https://api.example.test/users?a=2#x",
			Operation: "GET /users", FieldPath: "[*].email", Kind: " Undeclared_Field ",
			Identities: []string{" alice ", "bob"}, Occurrences: 2},
	})
	if got := len(log.Runs[0].Results); got != 2 {
		t.Errorf("canonical duplicates produced %d results, want 2:\n%s",
			got, h19Marshal(t, log))
	}

	signal := BuildSignalLog([]SignalInput{
		{Module: "admin", Verdict: "open", Subject: "GET /admin?token=x",
			Detail: "d", Loud: true},
		{Module: "admin", Verdict: "open", Subject: "GET /admin?token=y#z",
			Detail: "d", Loud: true},
		{Module: "admin", Verdict: "open", Subject: "GET /admin",
			Detail: "different detail, same fingerprint", Loud: true},
	})
	results := signal.Runs[0].Results
	if len(results) != 2 {
		t.Fatalf("signal duplicates produced %d results, want 2", len(results))
	}
	if results[0].Fingerprints["b0la/v1"] != results[1].Fingerprints["b0la/v1"] {
		t.Errorf("distinct-detail signals should share the dedupe fingerprint")
	}

	// Hand-built duplicates (exact, and differing only in
	// property key order/spelling that canonicalises away)
	// collapse at Marshal; duplicate rules collapse too.
	result := Result{
		RuleID: "CUSTOM", Level: "warning", Message: Text{"m"},
		Locations: []Location{{
			PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: "/x"}},
			LogicalLocations: []LogicalLocation{{Name: "GET /x", Kind: "function"}},
		}},
		Fingerprints: map[string]string{"b0la/v1": strings.Repeat("a", 64)},
		Properties:   map[string]any{"note": "n"},
	}
	manual := &Log{Runs: []Run{{
		Tool: Tool{Driver: Driver{Rules: []Rule{
			{ID: "CUSTOM", Name: "Custom"},
			{ID: " custom ", Name: "Custom"},
		}}},
		Results: []Result{result, result, result},
	}}}
	var decoded Log
	if err := json.Unmarshal([]byte(h19Marshal(t, manual)), &decoded); err != nil {
		t.Fatalf("unmarshal manual log: %v", err)
	}
	if got := len(decoded.Runs[0].Results); got != 1 {
		t.Errorf("hand-built duplicates produced %d results, want 1", got)
	}
	if got := len(decoded.Runs[0].Tool.Driver.Rules); got != 1 {
		t.Errorf("duplicate rules produced %d rules, want 1", got)
	}
}

// Fingerprint keys that canonicalise to the same key must
// resolve deterministically: Marshal of the same hand-built
// log is byte-identical every time (map iteration order
// must not pick the surviving fingerprint).
func TestH19FingerprintKeyCollisionDeterministic(t *testing.T) {
	manual := &Log{Runs: []Run{{Results: []Result{{
		RuleID: "CUSTOM", Level: "warning", Message: Text{"m"},
		Fingerprints: map[string]string{
			"b0la/v1":   strings.Repeat("a", 64),
			" b0la/v1 ": strings.Repeat("b", 64),
			"b0la/v1\t": strings.Repeat("c", 64),
		},
	}}}}}
	first := h19Marshal(t, manual)
	for i := 0; i < 50; i++ {
		if got := h19Marshal(t, manual); got != first {
			t.Fatalf("Marshal not deterministic under fingerprint key collision:\n%s\n---\n%s",
				first, got)
		}
	}
}

// Class mapping: only the exact canonical verdict class is
// an error; every other spelling (hyphen/space/dot
// variants, unknown, empty, as_expected) fails safe to the
// inconclusive note, never up. Exposure kind likewise only
// the exact sensitive class maps to the sensitive rule.
// Signals are never error however they are labelled. Every
// BuildLog result level matches its rule's default level,
// and every emitted rule is declared exactly once.
func TestH19ClassMappingFailsSafe(t *testing.T) {
	verdictResultFor := func(v string) Result {
		return BuildLog([]FlaggedVerdict{{
			Verdict: models.AccessVerdict{IdentityLabel: "bob", ObjectID: "42",
				Expected: "denied", Verdict: v, Detail: "d"},
			Method: "GET", URL: "https://api.example.test/posts/42", Status: 200,
		}}, nil).Runs[0].Results[0]
	}
	for _, v := range []string{"policy_violation", "POLICY_VIOLATION",
		" policy_violation\n", "policy\u200b_violation"} {
		if r := verdictResultFor(v); r.RuleID != RulePolicyViolation || r.Level != "error" {
			t.Errorf("verdict %q mapped to %s/%s, want %s/error",
				v, r.RuleID, r.Level, RulePolicyViolation)
		}
	}
	for _, v := range []string{"policy-violation", "policy violation",
		"policy_violation.", "policyviolation", "violation", "confirmed",
		"as_expected", "inconclusive", "", "error"} {
		if r := verdictResultFor(v); r.RuleID != RuleInconclusive || r.Level != "note" {
			t.Errorf("verdict %q mapped to %s/%s, want %s/note (fail safe)",
				v, r.RuleID, r.Level, RuleInconclusive)
		}
	}

	exposureFor := func(kind string, declared *bool) Result {
		return BuildLog(nil, []models.ExposureFinding{{
			Method: "GET", URL: "https://api.example.test/users",
			Operation: "GET /users", FieldPath: "[*].password_hash", Kind: kind,
			Declared: declared, Identities: []string{"alice"}, Occurrences: 1,
		}}).Runs[0].Results[0]
	}
	yes, no := true, false
	if r := exposureFor("sensitive_field", &yes); r.RuleID != RuleExposureSensitive ||
		r.Level != "warning" {
		t.Errorf("declared sensitive field mapped to %s/%s, want %s/warning",
			r.RuleID, r.Level, RuleExposureSensitive)
	}
	for _, kind := range []string{"sensitive-field", "sensitive field",
		"sensitive", "undeclared_field", "", "error"} {
		if r := exposureFor(kind, &no); r.RuleID != RuleExposureUndeclared ||
			r.Level != "warning" {
			t.Errorf("kind %q mapped to %s/%s, want %s/warning",
				kind, r.RuleID, r.Level, RuleExposureUndeclared)
		}
	}

	for _, loud := range []bool{true, false} {
		signal := BuildSignalLog([]SignalInput{{
			Module: "oracle", Verdict: "confirmed_bola", Subject: "/admin",
			Detail: "d", Loud: loud,
		}})
		r := signal.Runs[0].Results[0]
		want := "note"
		if loud {
			want = "warning"
		}
		if r.Level != want {
			t.Errorf("signal loud=%v level = %s, want %s (never error)", loud, r.Level, want)
		}
	}

	// Rule/result level agreement and single declaration in
	// a mixed BuildLog.
	log := BuildLog([]FlaggedVerdict{
		{Verdict: models.AccessVerdict{IdentityLabel: "bob", ObjectID: "42",
			Expected: "denied", Verdict: "policy_violation", Detail: "d"},
			Method: "GET", URL: "https://api.example.test/posts/42", Status: 200},
		{Verdict: models.AccessVerdict{IdentityLabel: "bob", ObjectID: "43",
			Expected: "denied", Verdict: "inconclusive", Detail: "d"},
			Method: "GET", URL: "https://api.example.test/posts/43", Status: 404},
	}, []models.ExposureFinding{
		{Method: "GET", URL: "https://api.example.test/users", Operation: "GET /users",
			FieldPath: "[*].email", Kind: "undeclared_field",
			Identities: []string{"alice"}, Occurrences: 1},
		{Method: "GET", URL: "https://api.example.test/users", Operation: "GET /users",
			FieldPath: "[*].password_hash", Kind: "sensitive_field",
			Identities: []string{"alice"}, Occurrences: 1},
	})
	var decoded Log
	if err := json.Unmarshal([]byte(h19Marshal(t, log)), &decoded); err != nil {
		t.Fatalf("unmarshal mixed log: %v", err)
	}
	// Built rule names are identifiers, not secrets: Marshal
	// normalisation must not redact the long camelCase ones
	// as base64-shaped tokens.
	names := map[string]bool{}
	for _, rule := range decoded.Runs[0].Tool.Driver.Rules {
		names[rule.Name] = true
	}
	for _, want := range []string{"PolicyViolation", "InconclusiveVerdict",
		"ExcessiveDataExposureUndeclaredField",
		"ExcessiveDataExposureSensitiveField"} {
		if !names[want] {
			t.Errorf("rule name %q did not survive Marshal: %v", want, names)
		}
	}
	defaults := map[string]string{}
	for _, rule := range decoded.Runs[0].Tool.Driver.Rules {
		if _, dup := defaults[rule.ID]; dup {
			t.Errorf("rule %s declared twice", rule.ID)
		}
		defaults[rule.ID] = rule.DefaultConfiguration.Level
	}
	for _, result := range decoded.Runs[0].Results {
		level, declared := defaults[result.RuleID]
		if !declared {
			t.Errorf("result rule %s is not declared", result.RuleID)
		} else if level != result.Level {
			t.Errorf("result %s level %s != rule default %s",
				result.RuleID, result.Level, level)
		}
	}
}
