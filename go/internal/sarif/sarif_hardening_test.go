package sarif

// Hardening tests (2026-12-15): SARIF 2.1.0 structural validity
// of the emitted JSON, escaping of special characters in
// messages and URLs, secret-shaped values never passing
// through the URL rendering, and empty-input behaviour.
//
// Known gaps found while writing these tests, deliberately
// NOT asserted as correct here (reported, not fixed):
//   - BuildSignalLog copies SignalInput.Subject verbatim into
//     artifactLocation.uri / logicalLocations / properties and
//     Detail/Remediation verbatim into the message, so a
//     secret-shaped subject or detail passes through, and a
//     subject like "POST /items" is not a valid URI-reference.
//   - artifactURI/endpointName percent-decode path segments
//     (via url.Parse), so %20, %22 and %3C in a request URL
//     render as a literal space, quote and "<" inside the
//     artifact URI — JSON-escaped, but not a valid
//     URI-reference.
//   - Free-text inputs (verdict Detail/IdentityLabel/ObjectID,
//     exposure Operation/FieldPath/Identities) are copied
//     verbatim; only the URL positions are redacted. Callers
//     must keep secrets out of those fields.

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// hardeningSecret assembles a secret-shaped value at runtime
// so no complete credential-shaped string sits in the repo.
func hardeningSecret() string {
	return "sk-" + strings.Repeat("A1b2C3", 8)
}

func hardeningMarshal(t *testing.T, log *Log) []byte {
	t.Helper()
	data, err := log.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !json.Valid(data) {
		t.Fatalf("Marshal produced invalid JSON:\n%s", data)
	}
	if !utf8.Valid(data) {
		t.Fatalf("Marshal produced invalid UTF-8:\n%q", data)
	}
	return data
}

// hardeningCheckStructure validates the SARIF 2.1.0 subset
// this package emits, as generic JSON (not via the Go
// structs, so a wrong json tag cannot hide): version and
// schema, exactly one run, a named/versioned driver, unique
// rules with descriptions and valid default levels, and
// results that only reference declared rules, carry a valid
// level, a non-empty message, a location, and a 64-hex
// partial fingerprint.
func hardeningCheckStructure(t *testing.T, log *Log) map[string]any {
	t.Helper()
	generic := decode(t, log)
	if generic["version"] != "2.1.0" {
		t.Errorf("version = %v, want 2.1.0", generic["version"])
	}
	if generic["$schema"] != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Errorf("$schema = %v", generic["$schema"])
	}
	runs, ok := generic["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("runs = %v, want exactly one run", generic["runs"])
	}
	run := runs[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "B0LA-HUNT3R" || driver["version"] != ToolVersion {
		t.Errorf("driver name/version = %v/%v", driver["name"], driver["version"])
	}
	if uri, _ := driver["informationUri"].(string); !strings.HasPrefix(uri, "https://") {
		t.Errorf("informationUri = %v", driver["informationUri"])
	}
	validLevels := map[string]bool{"none": true, "note": true, "warning": true, "error": true}
	declared := map[string]bool{}
	rules, ok := driver["rules"].([]any)
	if !ok {
		t.Fatalf("driver.rules is %T, want array (never null)", driver["rules"])
	}
	for _, raw := range rules {
		rule := raw.(map[string]any)
		id, _ := rule["id"].(string)
		if id == "" || declared[id] {
			t.Errorf("rule id %q empty or duplicated", id)
		}
		declared[id] = true
		if name, _ := rule["name"].(string); name == "" {
			t.Errorf("rule %s has no name", id)
		}
		for _, field := range []string{"shortDescription", "fullDescription"} {
			text, _ := rule[field].(map[string]any)["text"].(string)
			if text == "" {
				t.Errorf("rule %s %s.text is empty", id, field)
			}
		}
		level, _ := rule["defaultConfiguration"].(map[string]any)["level"].(string)
		if !validLevels[level] {
			t.Errorf("rule %s default level %q is not a SARIF level", id, level)
		}
	}
	results, ok := run["results"].([]any)
	if !ok {
		t.Fatalf("run.results is %T, want array (never null)", run["results"])
	}
	for _, raw := range results {
		result := raw.(map[string]any)
		ruleID, _ := result["ruleId"].(string)
		if !declared[ruleID] {
			t.Errorf("result references undeclared rule %q", ruleID)
		}
		if level, _ := result["level"].(string); !validLevels[level] {
			t.Errorf("result level %q is not a SARIF level", level)
		}
		if text, _ := result["message"].(map[string]any)["text"].(string); text == "" {
			t.Errorf("result %s has an empty message", ruleID)
		}
		locations, ok := result["locations"].([]any)
		if !ok || len(locations) != 1 {
			t.Fatalf("result %s locations = %v, want one", ruleID, result["locations"])
		}
		location := locations[0].(map[string]any)
		uri, _ := location["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)["uri"].(string)
		if uri == "" {
			t.Errorf("result %s has an empty artifact uri", ruleID)
		}
		logical, ok := location["logicalLocations"].([]any)
		if !ok || len(logical) != 1 {
			t.Fatalf("result %s logicalLocations = %v, want one", ruleID, location["logicalLocations"])
		}
		if name, _ := logical[0].(map[string]any)["name"].(string); name == "" {
			t.Errorf("result %s has an empty logical location name", ruleID)
		}
		fingerprint, _ := result["partialFingerprints"].(map[string]any)["b0la/v1"].(string)
		if raw, err := hex.DecodeString(fingerprint); err != nil || len(raw) != 32 {
			t.Errorf("result %s fingerprint %q is not 64 hex chars", ruleID, fingerprint)
		}
		if _, ok := result["properties"].(map[string]any); !ok {
			t.Errorf("result %s properties is %T, want object", ruleID, result["properties"])
		}
	}
	return generic
}

func TestHardeningStructureAllResultKinds(t *testing.T) {
	declared := false
	log := BuildLog([]FlaggedVerdict{
		{
			Verdict: models.AccessVerdict{
				IdentityLabel: "bob", ObjectID: "42", Expected: "denied",
				Verdict: "policy_violation", Detail: "content returned",
			},
			Method: "GET", URL: "http://127.0.0.1:8888/api/posts/42", Status: 200,
		},
		{
			Verdict: models.AccessVerdict{
				IdentityLabel: "bob", ObjectID: "44", Expected: "denied",
				Verdict: "inconclusive", Detail: "no content",
			},
			Method: "GET", URL: "http://127.0.0.1:8888/api/posts/44", Status: 200,
		},
	}, []models.ExposureFinding{
		{
			Method: "GET", URL: "http://127.0.0.1:8888/api/users/7",
			Operation: "GET /api/users/{id}", FieldPath: "[*].internalNote",
			Kind: "undeclared_field", Declared: &declared,
			Identities: []string{"alice"}, Occurrences: 2,
		},
		{
			Method: "GET", URL: "http://127.0.0.1:8888/api/users/7",
			Operation: "GET /api/users/{id}", FieldPath: "[*].passwordHash",
			Kind: "sensitive_field", Declared: &declared,
			Identities: []string{"alice"}, Occurrences: 1,
		},
	})
	generic := hardeningCheckStructure(t, log)
	results := generic["runs"].([]any)[0].(map[string]any)["results"].([]any)
	if len(results) != 4 {
		t.Fatalf("results = %d, want 4", len(results))
	}
	levels := map[string]string{}
	for _, raw := range results {
		result := raw.(map[string]any)
		levels[result["ruleId"].(string)] = result["level"].(string)
	}
	want := map[string]string{
		RulePolicyViolation:    "error",
		RuleInconclusive:       "note",
		RuleExposureUndeclared: "warning",
		RuleExposureSensitive:  "warning",
	}
	for rule, level := range want {
		if levels[rule] != level {
			t.Errorf("rule %s level = %q, want %q", rule, levels[rule], level)
		}
	}
}

func TestHardeningSignalStructureNeverError(t *testing.T) {
	log := BuildSignalLog([]SignalInput{
		{Module: "adminpath", Verdict: "privileged_route_open", Subject: "/admin/users", Detail: "open", Loud: true},
		{Module: "adminpath", Verdict: "privileged_route_open", Subject: "/admin/roles", Detail: "open", Loud: false},
		{Module: "graphql", Verdict: "cross_id_served", Subject: "/graphql", Detail: "served", Loud: true},
	})
	generic := hardeningCheckStructure(t, log)
	run := generic["runs"].([]any)[0].(map[string]any)
	results := run["results"].([]any)
	if len(results) != 3 {
		t.Fatalf("results = %d, want 3", len(results))
	}
	for _, raw := range results {
		if level := raw.(map[string]any)["level"]; level == "error" {
			t.Errorf("signal result level is error; signals are not findings")
		}
	}
	// Two module+verdict pairs, so exactly two generated rules.
	rules := run["tool"].(map[string]any)["driver"].(map[string]any)["rules"].([]any)
	if len(rules) != 2 {
		t.Errorf("rules = %d, want 2", len(rules))
	}
}

func TestHardeningMessageEscapingRoundTrip(t *testing.T) {
	detail := "quote \" backslash \\ newline\n tab\t cr\r " +
		"controls \x01\x1f angle <script>alert(1)</script> amp & " +
		"unicode \u00e9\u2028 end"
	log := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{
			IdentityLabel: "bob\"<>&", ObjectID: "4\"2", Expected: "denied",
			Verdict: "policy_violation", Detail: detail,
		},
		Method: "GET", URL: "http://127.0.0.1:8888/api/posts/42", Status: 200,
	}}, nil)
	data := hardeningMarshal(t, log)
	// No raw control bytes, and HTML-significant characters are
	// \u-escaped in the emitted JSON, never literal markup.
	for _, b := range data {
		if b < 0x20 && b != '\n' {
			t.Fatalf("raw control byte %#x in marshaled JSON", b)
		}
	}
	if strings.Contains(string(data), "<script>") {
		t.Errorf("marshaled JSON contains literal <script>:\n%s", data)
	}
	// Decoding restores the exact original text.
	generic := decode(t, log)
	result := generic["runs"].([]any)[0].(map[string]any)["results"].([]any)[0].(map[string]any)
	message := result["message"].(map[string]any)["text"].(string)
	if !strings.Contains(message, detail) {
		t.Errorf("decoded message %q does not contain original detail %q", message, detail)
	}
	if got := result["properties"].(map[string]any)["identity"]; got != "bob\"<>&" {
		t.Errorf("decoded identity = %q, want exact round-trip", got)
	}
}

func TestHardeningInvalidUTF8Sanitised(t *testing.T) {
	log := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{
			IdentityLabel: "bob", ObjectID: "42", Expected: "denied",
			Verdict: "inconclusive", Detail: "bad bytes \xff\xfe here",
		},
		Method: "GET", URL: "http://127.0.0.1:8888/api/posts/42", Status: 200,
	}}, nil)
	data := hardeningMarshal(t, log) // asserts valid JSON and UTF-8
	if strings.Contains(string(data), "\xff") {
		t.Errorf("invalid UTF-8 byte passed through:\n%q", data)
	}
	generic := decode(t, log)
	message := generic["runs"].([]any)[0].(map[string]any)["results"].([]any)[0].(map[string]any)["message"].(map[string]any)["text"].(string)
	if !strings.Contains(message, "\ufffd") {
		t.Errorf("invalid UTF-8 not replaced with U+FFFD in decoded message %q", message)
	}
}

func TestHardeningURLSecretsNeverPassThrough(t *testing.T) {
	secret := hardeningSecret()
	hexToken := strings.Repeat("a1", 20) // 40 hex chars with letters
	jwt := strings.Repeat("eyJ", 4) + "." + strings.Repeat("Ab1", 6) + "." + strings.Repeat("Cd2", 6)
	urls := []string{
		// Secret in userinfo, query and fragment at once.
		"http://user:" + secret + "@Example.COM/api/posts/42?token=" + secret + "#frag-" + secret,
		// Secret-shaped path segments: hex token and JWT.
		"http://127.0.0.1:8888/reset/" + hexToken,
		"http://127.0.0.1:8888/callback/" + jwt,
		// Secret as a query value under an innocuous key.
		"https://api.example.com/api/me?next=/home&session=" + secret,
	}
	for _, rawURL := range urls {
		log := BuildLog([]FlaggedVerdict{{
			Verdict: models.AccessVerdict{
				IdentityLabel: "bob", ObjectID: "42", Expected: "denied",
				Verdict: "policy_violation", Detail: "content returned",
			},
			Method: "GET", URL: rawURL, Status: 200,
		}}, []models.ExposureFinding{{
			Method: "GET", URL: rawURL, Operation: "GET /api/posts/{id}",
			FieldPath: "[*].passwordHash", Kind: "sensitive_field",
			Identities: []string{"alice"}, Occurrences: 1,
		}})
		data := string(hardeningMarshal(t, log))
		for _, leaked := range []string{secret, hexToken, jwt, "token=", "session=", "user:", "#frag"} {
			if strings.Contains(data, leaked) {
				t.Errorf("URL %q leaked %q into SARIF:\n%s", rawURL, leaked, data)
			}
		}
	}
	// The token path segment folds to {redacted} in both the
	// artifact URI and the logical location.
	log := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{
			IdentityLabel: "bob", ObjectID: "42", Expected: "denied",
			Verdict: "policy_violation", Detail: "content returned",
		},
		Method: "GET", URL: "http://127.0.0.1:8888/reset/" + hexToken, Status: 200,
	}}, nil)
	result := log.Runs[0].Results[0]
	uri := result.Locations[0].PhysicalLocation.ArtifactLocation.URI
	if uri != "http://127.0.0.1:8888/reset/{redacted}" {
		t.Errorf("artifact uri = %q, want token segment folded", uri)
	}
	if name := result.Locations[0].LogicalLocations[0].Name; name != "GET /reset/{redacted}" {
		t.Errorf("logical location = %q, want token segment folded", name)
	}
}

func TestHardeningUnparseableURLRendersSafe(t *testing.T) {
	secret := hardeningSecret()
	for _, rawURL := range []string{
		"http://exa mple.com/%zz?token=" + secret, // bad escape + space
		"://missing-scheme/" + secret,
		"",
	} {
		log := BuildLog([]FlaggedVerdict{{
			Verdict: models.AccessVerdict{
				IdentityLabel: "bob", ObjectID: "42", Expected: "denied",
				Verdict: "inconclusive", Detail: "no content",
			},
			Method: "GET", URL: rawURL, Status: 0,
		}}, nil)
		data := string(hardeningMarshal(t, log))
		if strings.Contains(data, secret) {
			t.Errorf("unparseable URL %q leaked the secret:\n%s", rawURL, data)
		}
		uri := log.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
		if strings.ContainsAny(uri, " \"<>") {
			t.Errorf("unparseable URL %q rendered unsafe uri %q", rawURL, uri)
		}
	}
}

func TestHardeningEmptyFindings(t *testing.T) {
	cases := map[string]*Log{
		"build nil":        BuildLog(nil, nil),
		"build empty":      BuildLog([]FlaggedVerdict{}, []models.ExposureFinding{}),
		"signal nil":       BuildSignalLog(nil),
		"signal empty":     BuildSignalLog([]SignalInput{}),
		"build one-sided":  BuildLog(nil, []models.ExposureFinding{}),
		"build other side": BuildLog([]FlaggedVerdict{}, nil),
	}
	for name, log := range cases {
		t.Run(name, func(t *testing.T) {
			data := hardeningMarshal(t, log)
			if strings.Contains(string(data), "null") {
				t.Errorf("empty log contains null:\n%s", data)
			}
			if !strings.Contains(string(data), `"results": []`) {
				t.Errorf("empty log results is not []:\n%s", data)
			}
			generic := hardeningCheckStructure(t, log)
			results := generic["runs"].([]any)[0].(map[string]any)["results"].([]any)
			if len(results) != 0 {
				t.Errorf("results = %d, want 0", len(results))
			}
		})
	}
	// An empty signal log still declares rules as [], and an
	// empty build log still declares all four rules so a
	// consumer can register them before any finding exists.
	signalData := string(hardeningMarshal(t, BuildSignalLog(nil)))
	if !strings.Contains(signalData, `"rules": []`) {
		t.Errorf("empty signal log rules is not []:\n%s", signalData)
	}
	if rules := BuildLog(nil, nil).Runs[0].Tool.Driver.Rules; len(rules) != 4 {
		t.Errorf("empty build log rules = %d, want 4", len(rules))
	}
}
