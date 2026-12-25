package sarif

// Wave 53 adversarial hardening: canary/secret material in
// ANY input field (not just URLs) must never reach the SARIF
// JSON, in raw or encoded spelling; output is always valid
// JSON, byte-deterministic under input reordering, and
// bounded for empty/nil/malformed/huge inputs.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wave53Canary assembles the planted marker at runtime so no
// complete marker sits in the repo.
func wave53Canary() string {
	return "W53" + "CANARY" + "9f8e7d6c5b4a"
}

func wave53Encoded(s string) []string {
	var pct, uni strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&pct, "%%%02X", s[i])
		fmt.Fprintf(&uni, "\\u%04x", s[i])
	}
	return []string{
		s,
		strings.ToLower(s),
		pct.String(),
		strings.ToLower(pct.String()),
		uni.String(),
		base64.StdEncoding.EncodeToString([]byte(s)),
		base64.RawURLEncoding.EncodeToString([]byte(s)),
		hex.EncodeToString([]byte(s)),
	}
}

func wave53AssertNoLeak(t *testing.T, data []byte, secrets ...string) {
	t.Helper()
	if !json.Valid(data) {
		t.Fatalf("output is not valid JSON:\n%s", data)
	}
	text := string(data)
	for _, secret := range secrets {
		for _, spelling := range wave53Encoded(secret) {
			if spelling != "" && strings.Contains(text, spelling) {
				t.Errorf("leaked spelling %q of planted secret into SARIF:\n%s", spelling, text)
			}
		}
	}
}

func wave53Marshal(t *testing.T, log *Log) []byte {
	t.Helper()
	data, err := log.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return data
}

func TestWave53CanaryNeverInOutputAnyField(t *testing.T) {
	canary := wave53Canary()
	short := "s3cr3t" + "-value-123"
	encoded := wave53Encoded(canary)
	log := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{
			IdentityLabel: "bob " + canary,
			ObjectID:      canary,
			Expected:      canary,
			Verdict:       canary,
			Detail: "leaked " + canary + " token=" + short +
				" Authorization: Bearer " + canary +
				" see https://user:" + canary + "@api.example.test/x?token=" + canary + "#" + canary +
				" encoded " + encoded[2] + " escaped " + encoded[4] +
				" b64 " + encoded[5] + " hex " + encoded[7],
		},
		Method: canary,
		URL: "https://user:" + canary + "@api.example.test/reset/" + canary +
			"/confirm/" + encoded[2] + "?token=" + canary + "#" + canary,
		Status: 200,
	}}, []models.ExposureFinding{{
		Method:      canary,
		URL:         "https://api.example.test/users/" + canary + "?session=" + short,
		Operation:   "GET /users/" + canary + "?token=" + canary,
		FieldPath:   "data." + canary + ".password=" + short,
		Kind:        canary,
		Identities:  []string{"alice", canary, "bob@example.test"},
		Occurrences: 3,
	}})
	wave53AssertNoLeak(t, wave53Marshal(t, log), canary, short)
	hardeningCheckStructure(t, log)

	signal := BuildSignalLog([]SignalInput{
		{
			Module: canary, Verdict: canary,
			Subject:     "GET https://user:" + canary + "@api.example.test/a/" + canary + "?token=" + canary + "#" + canary,
			Detail:      "detail " + canary + " password=" + short + " " + encoded[2],
			Remediation: "rotate " + canary,
			Loud:        true,
		},
		{
			Module: "adminpath", Verdict: "privileged_route_open",
			Subject: "/admin/" + encoded[4],
			Detail:  "escaped " + encoded[4] + " b64 " + encoded[6],
			Loud:    false,
		},
	})
	wave53AssertNoLeak(t, wave53Marshal(t, signal), canary, short)
	hardeningCheckStructure(t, signal)

	// A hand-built Log marshalled directly gets the same
	// guarantee: Marshal is the last line of defence.
	manual := &Log{Runs: []Run{{
		Tool: Tool{Driver: Driver{
			Name: canary, Version: canary, InformationURI: "https://user:" + canary + "@example.test/?t=" + canary,
			Rules: []Rule{{
				ID: canary, Name: canary,
				ShortDescription:     Text{canary},
				FullDescription:      Text{"token=" + short},
				DefaultConfiguration: Configuration{Level: canary},
			}},
		}},
		Results: []Result{{
			RuleID: canary, Level: canary, Message: Text{"msg " + canary},
			Locations: []Location{{
				PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLocation{
					URI: "https://user:" + canary + "@example.test/" + canary + "?t=" + canary}},
				LogicalLocations: []LogicalLocation{{Name: "GET /" + canary, Kind: canary}},
			}},
			Fingerprints: map[string]string{"b0la/v1": canary},
			Properties:   map[string]any{"note": canary, "nested": []any{canary}},
		}},
	}}}
	wave53AssertNoLeak(t, wave53Marshal(t, manual), canary, short)
	hardeningCheckStructure(t, manual)

	// The file writers inherit the guarantee.
	path := filepath.Join(t.TempDir(), "out.sarif")
	if err := WriteLog(path, []FlaggedVerdict{{
		Verdict: models.AccessVerdict{IdentityLabel: canary, ObjectID: "42",
			Expected: "denied", Verdict: "policy_violation", Detail: canary},
		Method: "GET", URL: "https://api.example.test/x?token=" + canary, Status: 200,
	}}, nil); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wave53AssertNoLeak(t, written, canary)
}

func TestWave53URLAndInjectionShapes(t *testing.T) {
	canary := wave53Canary()
	urls := []string{
		"javascript:alert(" + canary + ")",
		"data:text/plain," + canary,
		"file:///etc/" + canary,
		"//" + canary + ".example.test/api/x?token=" + canary,
		"https://api.example.test/api/a%20b%22c%3Cd",
		"https://api.example.test/api/x;jsessionid=" + canary,
		"https://api.example.test/api/%2F" + canary,
		"https://api.example.test/api/%252F" + canary,
		"https://api.example.test\\@evil.example.test/" + canary,
		"https://api.example.test/api/x?next=https://user:" + canary + "@evil.example.test/",
		"http://api.example.test:8888/api/posts/42",
		"/relative/" + canary + "?token=" + canary + "#" + canary,
		"not a url " + canary,
		"https://api.example.test/api/\x01" + canary,
	}
	for _, rawURL := range urls {
		log := BuildLog([]FlaggedVerdict{{
			Verdict: models.AccessVerdict{
				IdentityLabel: "  bob\nadmin\t ", ObjectID: "42",
				Expected: "denied", Verdict: "inconclusive", Detail: "no content",
			},
			Method: " get\r\nX-Injected: " + canary, URL: rawURL, Status: 200,
		}}, nil)
		data := wave53Marshal(t, log)
		wave53AssertNoLeak(t, data, canary)
		hardeningCheckStructure(t, log)
		result := log.Runs[0].Results[0]
		uri := result.Locations[0].PhysicalLocation.ArtifactLocation.URI
		if strings.ContainsAny(uri, " \t\r\n\"<>?#") || strings.Contains(uri, "@") {
			t.Errorf("URL %q rendered unsafe artifact uri %q", rawURL, uri)
		}
		name := result.Locations[0].LogicalLocations[0].Name
		if strings.ContainsAny(name, "\r\n\t") || !strings.HasPrefix(name, "GET /") {
			t.Errorf("URL %q rendered unsafe logical name %q", rawURL, name)
		}
		if got := result.Properties["identity"]; got != "bob admin" {
			t.Errorf("identity padding/newline not normalised: %q", got)
		}
	}

	subjects := []string{
		"POST /items?token=" + canary + "#frag",
		"GET https://user:" + canary + "@api.example.test/a?x=" + canary,
		canary,
		"  GET   /admin/users  ",
		"/admin/" + canary,
		"query user " + canary,
	}
	for _, subject := range subjects {
		log := BuildSignalLog([]SignalInput{{
			Module: "adminpath", Verdict: "privileged_route_open",
			Subject: subject, Detail: "open", Loud: true,
		}})
		wave53AssertNoLeak(t, wave53Marshal(t, log), canary)
		hardeningCheckStructure(t, log)
		result := log.Runs[0].Results[0]
		uri := result.Locations[0].PhysicalLocation.ArtifactLocation.URI
		if strings.ContainsAny(uri, " \t\r\n\"<>?#") || strings.Contains(uri, "@") {
			t.Errorf("subject %q rendered unsafe artifact uri %q", subject, uri)
		}
	}
	// A "METHOD /path" subject: the artifact is the path, the
	// logical location keeps the method.
	log := BuildSignalLog([]SignalInput{{
		Module: "safetypolicy", Verdict: "unsafe_write", Subject: "POST /items",
		Detail: "d", Loud: false,
	}})
	result := log.Runs[0].Results[0]
	if uri := result.Locations[0].PhysicalLocation.ArtifactLocation.URI; uri != "/items" {
		t.Errorf("signal artifact uri = %q, want /items", uri)
	}
	if name := result.Locations[0].LogicalLocations[0].Name; name != "POST /items" {
		t.Errorf("signal logical name = %q, want POST /items", name)
	}
}

func TestWave53DeterminismDuplicatesAndCollisions(t *testing.T) {
	mk := func(detail string, status int) FlaggedVerdict {
		return FlaggedVerdict{
			Verdict: models.AccessVerdict{IdentityLabel: "bob", ObjectID: "42",
				Expected: "denied", Verdict: "policy_violation", Detail: detail},
			Method: "GET", URL: "https://api.example.test/posts/42", Status: status,
		}
	}
	// Same fingerprint, different detail/status: input order
	// must not change a single output byte.
	a := wave53Marshal(t, BuildLog([]FlaggedVerdict{mk("first", 200), mk("second", 201)}, nil))
	b := wave53Marshal(t, BuildLog([]FlaggedVerdict{mk("second", 201), mk("first", 200)}, nil))
	if string(a) != string(b) {
		t.Errorf("same-fingerprint ordering is input-dependent:\n%s\n---\n%s", a, b)
	}
	// A difference only in the (dropped) query token must not
	// change the fingerprint or any output byte.
	q1 := mk("same", 200)
	q1.URL += "?token=aaaaaaaaaaaaaaaaaaaaaaaa"
	q2 := mk("same", 200)
	q2.URL += "?token=bbbbbbbbbbbbbbbbbbbbbbbb"
	if x, y := wave53Marshal(t, BuildLog([]FlaggedVerdict{q1}, nil)),
		wave53Marshal(t, BuildLog([]FlaggedVerdict{q2}, nil)); string(x) != string(y) {
		t.Errorf("query token changed the log:\n%s\n---\n%s", x, y)
	}
	// Fingerprint part boundaries are unambiguous.
	left := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{IdentityLabel: "a|b", ObjectID: "c",
			Expected: "denied", Verdict: "policy_violation", Detail: "d"},
		Method: "GET", URL: "https://api.example.test/x", Status: 200,
	}}, nil)
	right := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{IdentityLabel: "a", ObjectID: "b|c",
			Expected: "denied", Verdict: "policy_violation", Detail: "d"},
		Method: "GET", URL: "https://api.example.test/x", Status: 200,
	}}, nil)
	if left.Runs[0].Results[0].Fingerprints["b0la/v1"] ==
		right.Runs[0].Results[0].Fingerprints["b0la/v1"] {
		t.Errorf("fingerprint collides across part boundaries")
	}
	// Exact duplicates collapse to one result.
	dup := BuildLog([]FlaggedVerdict{mk("same", 200), mk("same", 200), mk("same", 200)}, nil)
	if got := len(dup.Runs[0].Results); got != 1 {
		t.Errorf("exact duplicates produced %d results, want 1", got)
	}
	// Identity order/duplicates in an exposure finding are
	// canonicalised.
	finding := func(ids []string) []models.ExposureFinding {
		return []models.ExposureFinding{{
			Method: "GET", URL: "https://api.example.test/users",
			Operation: "GET /users", FieldPath: "[*].email", Kind: "undeclared_field",
			Identities: ids, Occurrences: 2,
		}}
	}
	x := wave53Marshal(t, BuildLog(nil, finding([]string{"bob", "alice", "bob", " alice "})))
	y := wave53Marshal(t, BuildLog(nil, finding([]string{"alice", "bob"})))
	if string(x) != string(y) {
		t.Errorf("identity order/duplicates changed the log:\n%s\n---\n%s", x, y)
	}

	// Signals: loud+quiet sharing a rule, and module spellings
	// that normalise to one rule ID, are order-independent.
	signals := []SignalInput{
		{Module: "admin-path", Verdict: "open", Subject: "/admin", Detail: "loud", Loud: true},
		{Module: "admin_path", Verdict: "open", Subject: "/admin", Detail: "quiet", Loud: false},
		{Module: "ADMIN PATH", Verdict: "open", Subject: "/roles", Detail: "quiet", Loud: false},
	}
	reversed := []SignalInput{signals[2], signals[1], signals[0]}
	sa := wave53Marshal(t, BuildSignalLog(signals))
	sb := wave53Marshal(t, BuildSignalLog(reversed))
	if string(sa) != string(sb) {
		t.Errorf("signal log is input-order dependent:\n%s\n---\n%s", sa, sb)
	}
	rule := BuildSignalLog(signals).Runs[0].Tool.Driver.Rules
	if len(rule) != 1 || rule[0].DefaultConfiguration.Level != "warning" {
		t.Errorf("colliding signal rules = %+v, want one warning rule", rule)
	}
	for i := 0; i < 5; i++ {
		if got := wave53Marshal(t, BuildSignalLog(signals)); string(got) != string(sa) {
			t.Fatal("signal log not byte-identical across builds")
		}
	}
}

func TestWave53EmptyNilMalformedHugeBounded(t *testing.T) {
	canary := wave53Canary()
	// Nil and zero-value logs marshal to a valid empty SARIF
	// document, never "null".
	var nilLog *Log
	for name, log := range map[string]*Log{
		"nil log":     nilLog,
		"zero log":    {},
		"empty run":   {Runs: []Run{{}}},
		"zero result": {Runs: []Run{{Results: []Result{{}}}}},
	} {
		data := wave53Marshal(t, log)
		if strings.Contains(string(data), "null") {
			t.Errorf("%s: output contains null:\n%s", name, data)
		}
		hardeningCheckStructure(t, log)
	}
	// Zero-value inputs of every kind.
	zero := BuildLog([]FlaggedVerdict{{}}, []models.ExposureFinding{{Identities: nil}})
	hardeningCheckStructure(t, zero)
	if strings.Contains(string(wave53Marshal(t, zero)), "null") {
		t.Errorf("zero-value log contains null:\n%s", wave53Marshal(t, zero))
	}
	zeroSignal := BuildSignalLog([]SignalInput{{}})
	hardeningCheckStructure(t, zeroSignal)
	if id := zeroSignal.Runs[0].Results[0].RuleID; !regexp.MustCompile(`^[A-Z0-9_]+$`).MatchString(id) {
		t.Errorf("empty signal rule id %q is not a clean identifier", id)
	}

	// Huge fields and counts stay bounded and valid.
	huge := strings.Repeat("x", 1<<20)
	identities := make([]string, 5000)
	for i := range identities {
		identities[i] = fmt.Sprintf("user-%d-%s", i, huge[:64])
	}
	big := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{
			IdentityLabel: huge, ObjectID: huge, Expected: "denied",
			Verdict: "policy_violation", Detail: huge + canary,
		},
		Method: huge, URL: "https://api.example.test/" + huge + "?t=" + canary,
		Status: math.MaxInt,
	}}, []models.ExposureFinding{{
		Method: "GET", URL: "https://api.example.test/users",
		Operation: huge, FieldPath: huge, Kind: "sensitive_field",
		Identities: identities, Occurrences: math.MaxInt,
	}})
	data := wave53Marshal(t, big)
	wave53AssertNoLeak(t, data, canary)
	if len(data) > 128<<10 {
		t.Errorf("huge inputs produced %d bytes, want bounded", len(data))
	}
	hardeningCheckStructure(t, big)
	// Hundreds of exact duplicates collapse (lane X:
	// 500 still proves collapse to 1; 5000 only added
	// sort/scrub time, no new boundary).
	dups := make([]FlaggedVerdict, 500)
	for i := range dups {
		dups[i] = FlaggedVerdict{
			Verdict: models.AccessVerdict{IdentityLabel: "bob", ObjectID: "42",
				Expected: "denied", Verdict: "policy_violation", Detail: "d"},
			Method: "GET", URL: "https://api.example.test/posts/42", Status: 200,
		}
	}
	if got := len(BuildLog(dups, nil).Runs[0].Results); got != 1 {
		t.Errorf("500 duplicates produced %d results, want 1", got)
	}
	// Invalid UTF-8, BOM and zero-width padding never break
	// JSON validity.
	weird := BuildLog([]FlaggedVerdict{{
		Verdict: models.AccessVerdict{
			IdentityLabel: "\ufeffbo\u200bb\xff", ObjectID: "4\xff2",
			Expected: "denied", Verdict: "inconclusive", Detail: "bad \xff bytes",
		},
		Method: "GET", URL: "https://api.example.test/x", Status: -1,
	}}, nil)
	wave53Marshal(t, weird)
	hardeningCheckStructure(t, weird)
	if status := weird.Runs[0].Results[0].Properties["status"]; status != 0 {
		t.Errorf("negative status = %v, want clamped to 0", status)
	}
}

func TestWave53BoundaryLevelsAndPreservation(t *testing.T) {
	verdict := func(v, expected string, status int) Result {
		return BuildLog([]FlaggedVerdict{{
			Verdict: models.AccessVerdict{IdentityLabel: "bob", ObjectID: "42",
				Expected: expected, Verdict: v, Detail: "content returned"},
			Method: "GET", URL: "http://127.0.0.1:8888/api/posts/42", Status: status,
		}}, nil).Runs[0].Results[0]
	}
	if r := verdict(" Policy_Violation\n", " Denied ", 200); r.Level != "error" ||
		r.RuleID != RulePolicyViolation || r.Properties["verdict"] != "policy_violation" ||
		r.Properties["expected"] != "denied" {
		t.Errorf("padded/cased policy_violation not canonicalised: %+v", r)
	}
	for _, v := range []string{"inconclusive", "as_expected", "", "something-else"} {
		if r := verdict(v, "allowed", 404); r.Level != "note" || r.RuleID != RuleInconclusive {
			t.Errorf("verdict %q mapped to %s/%s, want note/inconclusive", v, r.Level, r.RuleID)
		}
	}
	if r := verdict("inconclusive", "nonsense", 0); r.Properties["expected"] != "unknown" ||
		r.Properties["status"] != 0 {
		t.Errorf("unknown expected/status not canonicalised: %+v", r.Properties)
	}
	if r := verdict("policy_violation", "denied", 599); r.Properties["status"] != 599 {
		t.Errorf("status 599 not preserved: %v", r.Properties["status"])
	}
	if r := verdict("policy_violation", "denied", 1000); r.Properties["status"] != 0 {
		t.Errorf("status 1000 = %v, want clamped to 0", r.Properties["status"])
	}

	exposure := func(kind string, occurrences int) Result {
		return BuildLog(nil, []models.ExposureFinding{{
			Method: "GET", URL: "http://127.0.0.1:8888/api/users/7",
			Operation: "GET /api/users/{id}", FieldPath: "[*].pincode",
			Kind: kind, Identities: []string{"alice"}, Occurrences: occurrences,
		}}).Runs[0].Results[0]
	}
	if r := exposure(" Sensitive_Field ", 1); r.RuleID != RuleExposureSensitive ||
		r.Level != "warning" || r.Properties["kind"] != "sensitive_field" ||
		r.Properties["occurrences"] != 1 {
		t.Errorf("sensitive kind not canonicalised: %+v", r)
	}
	if r := exposure("whatever", -5); r.RuleID != RuleExposureUndeclared ||
		r.Properties["occurrences"] != 0 {
		t.Errorf("unknown kind/negative occurrences not canonicalised: %+v", r)
	}

	// Ordinary content survives untouched.
	normal := BuildLog(flaggedFixture(), exposureFixture())
	text := string(wave53Marshal(t, normal))
	for _, want := range []string{
		"bob", "object 42", "expected denied", "[*].pincode",
		"GET /community/api/v2/community/posts/42",
		"http://127.0.0.1:8888/community/api/v2/community/posts/42",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("normal log missing %q:\n%s", want, text)
		}
	}
	hardeningCheckStructure(t, normal)
}
