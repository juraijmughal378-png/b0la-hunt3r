package negtest

import (
	"encoding/json"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

func sampleFindings() []Finding {
	return []Finding{
		{
			Method:      "GET",
			URLTemplate: "/api/v1/orders/{id}",
			ObjectID:    "ord-1001",
			Owner:       "alice",
			Attacker:    "bob",
		},
		{
			ID:               "delete-invoice",
			Method:           "delete",
			URLTemplate:      "/api/v1/invoices/{id}",
			ObjectID:         "inv_42",
			Owner:            "alice",
			Attacker:         "bob",
			EnforcedStatuses: []int{404},
			OwnerStatuses:    []int{204},
		},
	}
}

func mustGenerate(t *testing.T, findings []Finding, opts Options) Suite {
	t.Helper()
	s, err := Generate(findings, opts)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	return s
}

func TestGenerateDefaultsAndSorting(t *testing.T) {
	s := mustGenerate(t, sampleFindings(), Options{})
	if s.PackageName != DefaultPackageName || s.BaseURLEnv != DefaultBaseURLEnv {
		t.Errorf("defaults not applied: package=%q baseEnv=%q", s.PackageName, s.BaseURLEnv)
	}
	if len(s.Cases) != 2 {
		t.Fatalf("want 2 cases, got %d", len(s.Cases))
	}
	// Sorted by method with destructive DELETE last
	// (lane G 2026-12-23), regardless of input order.
	get, del := s.Cases[0], s.Cases[1]
	if del.Method != "DELETE" || get.Method != "GET" {
		t.Fatalf("cases not sorted by method: %s, %s", del.Method, get.Method)
	}
	if del.ID != "delete-invoice" || del.Path != "/api/v1/invoices/inv_42" {
		t.Errorf("delete case: id=%q path=%q", del.ID, del.Path)
	}
	if get.ID != "get-api-v1-orders-id" || get.TestName != get.ID {
		t.Errorf("derived id = %q (test name %q)", get.ID, get.TestName)
	}
	if get.Path != "/api/v1/orders/ord-1001" {
		t.Errorf("resolved path = %q", get.Path)
	}
	if get.OwnerTokenEnv != "BOLA_NEGTEST_TOKEN_ALICE" ||
		get.AttackerTokenEnv != "BOLA_NEGTEST_TOKEN_BOB" {
		t.Errorf("token envs = %q / %q", get.OwnerTokenEnv, get.AttackerTokenEnv)
	}
	if get.CanaryEnv != "BOLA_NEGTEST_CANARY_GET_API_V1_ORDERS_ID" {
		t.Errorf("canary env = %q", get.CanaryEnv)
	}
	if len(get.EnforcedStatuses) != 2 || get.EnforcedStatuses[0] != 403 || get.EnforcedStatuses[1] != 404 {
		t.Errorf("default enforced = %v, want [403 404]", get.EnforcedStatuses)
	}
	if len(get.UnauthenticatedStatuses) != 3 {
		t.Errorf("default unauthenticated = %v, want [401 403 404]", get.UnauthenticatedStatuses)
	}
	if len(get.OwnerStatuses) != 1 || get.OwnerStatuses[0] != 200 {
		t.Errorf("default owner statuses = %v, want [200]", get.OwnerStatuses)
	}
	if len(del.EnforcedStatuses) != 1 || del.EnforcedStatuses[0] != 404 ||
		len(del.OwnerStatuses) != 1 || del.OwnerStatuses[0] != 204 {
		t.Errorf("explicit statuses lost: enforced=%v owner=%v", del.EnforcedStatuses, del.OwnerStatuses)
	}
}

func TestGenerateDeterministicRegardlessOfInputOrder(t *testing.T) {
	a := mustGenerate(t, sampleFindings(), Options{})
	rev := sampleFindings()
	rev[0], rev[1] = rev[1], rev[0]
	b := mustGenerate(t, rev, Options{})
	if a.GoTest != b.GoTest || a.ShellScript != b.ShellScript || a.Manifest != b.Manifest {
		t.Error("artefacts differ when input order changes; generation must be deterministic")
	}
	// And byte-identical across repeated runs.
	c := mustGenerate(t, sampleFindings(), Options{})
	if a.GoTest != c.GoTest || a.ShellScript != c.ShellScript || a.Manifest != c.Manifest {
		t.Error("artefacts differ across identical runs")
	}
}

func TestGenerateDoesNotMutateInputs(t *testing.T) {
	findings := sampleFindings()
	findings[0].EnforcedStatuses = []int{404, 403, 404}
	mustGenerate(t, findings, Options{})
	if got := findings[0].EnforcedStatuses; len(got) != 3 || got[0] != 404 || got[1] != 403 {
		t.Errorf("input statuses mutated: %v", got)
	}
	if findings[1].Method != "delete" {
		t.Errorf("input method mutated: %q", findings[1].Method)
	}
}

func TestGoTestArtefact(t *testing.T) {
	s := mustGenerate(t, sampleFindings(), Options{PackageName: "security_test"})
	// Note: package names with a _test suffix are rejected by
	// packageRE only if malformed; "security_test" is a legal
	// identifier and must be honoured verbatim.
	if !strings.Contains(s.GoTest, "package security_test\n") {
		t.Errorf("package clause missing:\n%s", firstLines(s.GoTest, 30))
	}
	if _, err := parser.ParseFile(token.NewFileSet(), GoTestFilename, s.GoTest, parser.AllErrors); err != nil {
		t.Fatalf("generated Go test does not parse: %v", err)
	}
	for _, want := range []string{
		"func TestNegativeAuthorization(t *testing.T)",
		`id: "get-api-v1-orders-id"`,
		`path: "/api/v1/orders/ord-1001"`,
		"enforced: []int{403, 404}",
		"unauthenticated: []int{401, 403, 404}",
		"ownerOK: []int{200}",
		"ownerOK: []int{204}",
		`os.Getenv(name)`,
		"refusing to pass vacuously",
		"http.ErrUseLastResponse",
		"owner positive control",
		"cross-identity",
		"leaked the owner canary marker",
		`"Authorization", "Bearer "+token`,
	} {
		if !strings.Contains(s.GoTest, want) {
			t.Errorf("generated Go test missing %q", want)
		}
	}
	// No httptest, no embedded base URL, no token/canary values:
	// the descriptor never carried them, and the artefact must
	// only name the env vars.
	for _, banned := range []string{"httptest", `negBaseURLEnv = "http`, "Bearer alice", "Bearer bob"} {
		if strings.Contains(s.GoTest, banned) {
			t.Errorf("generated Go test contains banned %q", banned)
		}
	}
	// Owner control must be asserted before the negative checks.
	ownerAt := strings.Index(s.GoTest, "owner positive control:")
	crossAt := strings.Index(s.GoTest, "cross-identity:")
	if ownerAt < 0 || crossAt < 0 || ownerAt > crossAt {
		t.Errorf("owner control (at %d) must precede cross-identity check (at %d)", ownerAt, crossAt)
	}
}

func TestShellArtefact(t *testing.T) {
	s := mustGenerate(t, sampleFindings(), Options{})
	if !strings.HasPrefix(s.ShellScript, "#!/bin/sh\n") {
		t.Errorf("shell script must start with a POSIX sh shebang, got %q", firstLines(s.ShellScript, 1))
	}
	for _, want := range []string{
		"set -u",
		`: "${BOLA_NEGTEST_BASE_URL:?`,
		`: "${BOLA_NEGTEST_TOKEN_ALICE:?`,
		`: "${BOLA_NEGTEST_TOKEN_BOB:?`,
		`: "${BOLA_NEGTEST_CANARY_GET_API_V1_ORDERS_ID:?`,
		"curl",
		"--max-time 15",
		`grep -a -F -q -- "$3" "$NEG_BODY_FILE"`,
		"owner-positive-control",
		"cross-identity-canary",
		`neg_run_case 'delete-invoice' 'DELETE' '/api/v1/invoices/inv_42' "$BOLA_NEGTEST_TOKEN_ALICE" "$BOLA_NEGTEST_TOKEN_BOB" "$BOLA_NEGTEST_CANARY_DELETE_INVOICE" '404' '401 403 404' '204' '' ''`,
		`neg_run_case 'get-api-v1-orders-id' 'GET' '/api/v1/orders/ord-1001'`,
		"exit 1",
	} {
		if !strings.Contains(s.ShellScript, want) {
			t.Errorf("shell script missing %q", want)
		}
	}
	// Redirects must not be followed (no -L / --location).
	if strings.Contains(s.ShellScript, "--location") || strings.Contains(s.ShellScript, "curl -L") {
		t.Error("shell script follows redirects; a login redirect must not count as enforcement")
	}
}

func TestManifestArtefact(t *testing.T) {
	s := mustGenerate(t, sampleFindings(), Options{})
	var m struct {
		Version    int    `json:"version"`
		Generator  string `json:"generator"`
		BaseURLEnv string `json:"base_url_env"`
		Package    string `json:"go_package"`
		Cases      []struct {
			ID                      string   `json:"id"`
			Method                  string   `json:"method"`
			URLTemplate             string   `json:"url_template"`
			ObjectID                string   `json:"object_id"`
			Path                    string   `json:"path"`
			OwnerTokenEnv           string   `json:"owner_token_env"`
			CanaryEnv               string   `json:"canary_env"`
			EnforcedStatuses        []int    `json:"enforced_statuses"`
			UnauthenticatedStatuses []int    `json:"unauthenticated_statuses"`
			OwnerStatuses           []int    `json:"owner_statuses"`
			Checks                  []string `json:"checks"`
		} `json:"cases"`
	}
	if err := json.Unmarshal([]byte(s.Manifest), &m); err != nil {
		t.Fatalf("manifest is not valid JSON: %v", err)
	}
	if m.Version != 1 || m.Generator != "b0la-hunt3r negtest" ||
		m.BaseURLEnv != DefaultBaseURLEnv || m.Package != DefaultPackageName {
		t.Errorf("manifest header wrong: %+v", m)
	}
	if len(m.Cases) != 2 || m.Cases[0].ID != "get-api-v1-orders-id" || m.Cases[1].ID != "delete-invoice" {
		t.Fatalf("manifest cases wrong: %+v", m.Cases)
	}
	get := m.Cases[0]
	if get.URLTemplate != "/api/v1/orders/{id}" || get.ObjectID != "ord-1001" ||
		get.Path != "/api/v1/orders/ord-1001" {
		t.Errorf("manifest get case wrong: %+v", get)
	}
	if len(get.Checks) != 6 || get.Checks[0] != "owner_positive_control" ||
		get.Checks[1] != "owner_canary_present" ||
		get.Checks[5] != "cross_identity_canary_absent" {
		t.Errorf("manifest checks wrong: %v", get.Checks)
	}
	if !strings.HasSuffix(s.Manifest, "\n") {
		t.Error("manifest should end with a newline")
	}
}

func TestConfigurableUnauthenticatedStatuses(t *testing.T) {
	// Suite-level: this API answers 401 only.
	s := mustGenerate(t, sampleFindings(), Options{UnauthenticatedStatuses: []int{401}})
	for _, c := range s.Cases {
		if len(c.UnauthenticatedStatuses) != 1 || c.UnauthenticatedStatuses[0] != 401 {
			t.Errorf("case %s unauthenticated = %v, want [401]", c.ID, c.UnauthenticatedStatuses)
		}
	}
	if !strings.Contains(s.GoTest, "unauthenticated: []int{401}") {
		t.Error("generated Go test does not carry the configured unauthenticated status")
	}
	// Per-finding override beats the suite default.
	f := sampleFindings()
	f[0].UnauthenticatedStatuses = []int{404, 403}
	s = mustGenerate(t, f, Options{UnauthenticatedStatuses: []int{401}})
	for _, c := range s.Cases {
		if c.Method == "GET" {
			if len(c.UnauthenticatedStatuses) != 2 || c.UnauthenticatedStatuses[0] != 403 {
				t.Errorf("per-finding override lost or unsorted: %v", c.UnauthenticatedStatuses)
			}
		}
	}
}

func TestWriteFindingWithBody(t *testing.T) {
	f := []Finding{{
		Method:      "PUT",
		URLTemplate: "/api/v1/profile/{id}",
		ObjectID:    "user-7",
		Owner:       "alice",
		Attacker:    "bob",
		RequestBody: `{"display_name":"canary-profile"}`,
	}}
	s := mustGenerate(t, f, Options{})
	c := s.Cases[0]
	if c.ContentType != "application/json" {
		t.Errorf("content type default = %q", c.ContentType)
	}
	if !strings.Contains(s.GoTest, `body: "{\"display_name\":\"canary-profile\"}"`) {
		t.Error("generated Go test does not carry the quoted request body")
	}
	if !strings.Contains(s.ShellScript, `'{"display_name":"canary-profile"}' 'application/json'`) {
		t.Error("shell script does not carry the quoted request body and content type")
	}
	if !strings.Contains(s.Manifest, `"request_body": "{\"display_name\":\"canary-profile\"}"`) {
		t.Error("manifest does not carry the request body")
	}
}

func TestFunctionLevelFindingWithoutID(t *testing.T) {
	// BFLA shape: no {id}, no object id.
	f := []Finding{{
		Method:      "GET",
		URLTemplate: "/api/v1/admin/users",
		Owner:       "admin-1",
		Attacker:    "user-2",
	}}
	s := mustGenerate(t, f, Options{})
	c := s.Cases[0]
	if c.Path != "/api/v1/admin/users" || c.ObjectID != "" {
		t.Errorf("path=%q objectID=%q", c.Path, c.ObjectID)
	}
	if c.OwnerTokenEnv != "BOLA_NEGTEST_TOKEN_ADMIN_1" {
		t.Errorf("owner token env = %q", c.OwnerTokenEnv)
	}
	if strings.Contains(s.Manifest, `"object_id"`) {
		t.Error("manifest should omit object_id when there is none")
	}
}

func TestDerivedIDCollisionsGetStableSuffixes(t *testing.T) {
	// Same method+template, different objects/identities:
	// derived IDs collide and must be suffixed, not merged.
	f := []Finding{
		{Method: "GET", URLTemplate: "/api/orders/{id}", ObjectID: "1", Owner: "alice", Attacker: "bob"},
		{Method: "GET", URLTemplate: "/api/orders/{id}", ObjectID: "2", Owner: "alice", Attacker: "carol"},
	}
	s := mustGenerate(t, f, Options{})
	if s.Cases[0].ID != "get-api-orders-id" || s.Cases[1].ID != "get-api-orders-id-2" {
		t.Errorf("collision suffixing wrong: %q, %q", s.Cases[0].ID, s.Cases[1].ID)
	}
	if s.Cases[0].CanaryEnv == s.Cases[1].CanaryEnv {
		t.Error("colliding cases must not share a derived canary env var")
	}
}

func TestInjectionAttemptsAreRejected(t *testing.T) {
	base := Finding{
		Method: "GET", URLTemplate: "/api/orders/{id}", ObjectID: "1",
		Owner: "alice", Attacker: "bob",
	}
	cases := []struct {
		name   string
		mutate func(*Finding)
		opts   Options
	}{
		{"method shell injection", func(f *Finding) { f.Method = "GET; rm -rf /" }, Options{}},
		{"method CRLF header injection", func(f *Finding) { f.Method = "GET\r\nX-Evil: 1" }, Options{}},
		{"method go injection", func(f *Finding) { f.Method = `GET"}; func init() {` }, Options{}},
		{"path quote breakout", func(f *Finding) { f.URLTemplate = `/api/"; os.Exit(1); //{id}` }, Options{}},
		{"path backtick command", func(f *Finding) { f.URLTemplate = "/api/`id`/{id}" }, Options{}},
		{"path newline", func(f *Finding) { f.URLTemplate = "/api/orders/{id}\nrm -rf /" }, Options{}},
		{"path absolute URL", func(f *Finding) { f.URLTemplate = "https://evil.example/api/{id}" }, Options{}},
		{"path protocol-relative", func(f *Finding) { f.URLTemplate = "//evil.example/api/{id}" }, Options{}},
		{"path query token leak", func(f *Finding) { f.URLTemplate = "/api/orders/{id}?token=secret" }, Options{}},
		{"path fragment", func(f *Finding) { f.URLTemplate = "/api/orders/{id}#frag" }, Options{}},
		{"path backslash", func(f *Finding) { f.URLTemplate = `/api\orders\{id}` }, Options{}},
		{"path dot segment", func(f *Finding) { f.URLTemplate = "/api/../admin/{id}" }, Options{}},
		{"path empty segment", func(f *Finding) { f.URLTemplate = "/api//orders/{id}" }, Options{}},
		{"path other placeholder", func(f *Finding) { f.URLTemplate = "/api/{tenant}/orders/{id}" }, Options{}},
		{"path two ids", func(f *Finding) { f.URLTemplate = "/api/{id}/orders/{id}" }, Options{}},
		{"path bad percent escape", func(f *Finding) { f.URLTemplate = "/api/orders/%zz/{id}" }, Options{}},
		{"path space", func(f *Finding) { f.URLTemplate = "/api/my orders/{id}" }, Options{}},
		{"object id path traversal", func(f *Finding) { f.ObjectID = "../../admin" }, Options{}},
		{"object id query", func(f *Finding) { f.ObjectID = "1?admin=true" }, Options{}},
		{"object id encoded slash", func(f *Finding) { f.ObjectID = "1%2fadmin" }, Options{}},
		{"owner go injection", func(f *Finding) { f.Owner = `alice"}; func init() {` }, Options{}},
		{"owner shell injection", func(f *Finding) { f.Owner = "alice$(id)" }, Options{}},
		{"attacker env injection", func(f *Finding) { f.Attacker = "bob;export X=1" }, Options{}},
		{"id injection", func(f *Finding) { f.ID = "x'; rm -rf /; echo '" }, Options{}},
		{"canary env injection", func(f *Finding) { f.CanaryEnv = "X=$(id)" }, Options{}},
		{"canary env lowercase", func(f *Finding) { f.CanaryEnv = "canary_value" }, Options{}},
		{"content type CRLF", func(f *Finding) {
			f.RequestBody = "{}"
			f.ContentType = "application/json\r\nX-Evil: 1"
		}, Options{}},
		{"package injection", func(f *Finding) {}, Options{PackageName: "x; func init() {}"}},
		{"package keyword", func(f *Finding) {}, Options{PackageName: "func"}},
		{"package uppercase", func(f *Finding) {}, Options{PackageName: "NegTest"}},
		{"base env injection", func(f *Finding) {}, Options{BaseURLEnv: "X; rm -rf /"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := base
			tc.mutate(&f)
			if _, err := Generate([]Finding{f}, tc.opts); err == nil {
				t.Errorf("injection attempt was accepted: %+v opts=%+v", f, tc.opts)
			}
		})
	}
}

func TestFreeTextBodyIsQuotedInert(t *testing.T) {
	// The request body is the one free-text field; payloads
	// that would be code in Go, shell or JSON must come out
	// as inert quoted data in all three artefacts.
	body := "\"}; os.Exit(1); //\n'$(touch /tmp/pwned)' `id` ${HOME} \\"
	f := []Finding{{
		Method: "PATCH", URLTemplate: "/api/orders/{id}", ObjectID: "1",
		Owner: "alice", Attacker: "bob", RequestBody: body,
	}}
	s := mustGenerate(t, f, Options{})
	if _, err := parser.ParseFile(token.NewFileSet(), GoTestFilename, s.GoTest, parser.AllErrors); err != nil {
		t.Fatalf("generated Go with hostile body does not parse: %v", err)
	}
	if strings.Contains(s.GoTest, "\n\"}; os.Exit(1)") {
		t.Error("hostile body broke out of its Go string literal")
	}
	// Shell: the single quote must be escaped as '\'' and the
	// command substitution must sit inside single quotes.
	if !strings.Contains(s.ShellScript, `'\''$(touch /tmp/pwned)'\''`) {
		t.Errorf("shell script does not single-quote-escape the hostile body:\n%s", s.ShellScript)
	}
	// Manifest: body round-trips exactly through JSON.
	var m struct {
		Cases []struct {
			RequestBody string `json:"request_body"`
		} `json:"cases"`
	}
	if err := json.Unmarshal([]byte(s.Manifest), &m); err != nil {
		t.Fatalf("manifest with hostile body is not valid JSON: %v", err)
	}
	if len(m.Cases) != 1 || m.Cases[0].RequestBody != body {
		t.Errorf("manifest body round-trip = %q, want %q", m.Cases[0].RequestBody, body)
	}
}

func TestShellMetacharsInPathStayQuoted(t *testing.T) {
	// $ ; ( ) are legal path sub-delims; they must reach the
	// shell script only inside single quotes.
	f := []Finding{{
		Method: "GET", URLTemplate: "/api/$(touch-pwned);x/{id}", ObjectID: "1",
		Owner: "alice", Attacker: "bob",
	}}
	s := mustGenerate(t, f, Options{})
	if !strings.Contains(s.ShellScript, `'/api/$(touch-pwned);x/1'`) {
		t.Errorf("metachar path not single-quoted in shell script:\n%s", s.ShellScript)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), GoTestFilename, s.GoTest, parser.AllErrors); err != nil {
		t.Fatalf("generated Go with metachar path does not parse: %v", err)
	}
}

func TestInvalidInputsRejected(t *testing.T) {
	base := Finding{
		Method: "GET", URLTemplate: "/api/orders/{id}", ObjectID: "1",
		Owner: "alice", Attacker: "bob",
	}
	cases := []struct {
		name     string
		findings []Finding
	}{
		{"no findings", nil},
		{"empty method", []Finding{{URLTemplate: "/a/{id}", ObjectID: "1", Owner: "a", Attacker: "b"}}},
		{"unknown method", []Finding{{Method: "FETCH", URLTemplate: "/a/{id}", ObjectID: "1", Owner: "a", Attacker: "b"}}},
		{"empty template", []Finding{{Method: "GET", Owner: "a", Attacker: "b"}}},
		{"template without leading slash", []Finding{{Method: "GET", URLTemplate: "api/orders/{id}", ObjectID: "1", Owner: "a", Attacker: "b"}}},
		{"id placeholder without object id", []Finding{{Method: "GET", URLTemplate: "/a/{id}", Owner: "a", Attacker: "b"}}},
		{"object id without placeholder", []Finding{{Method: "GET", URLTemplate: "/a/b", ObjectID: "1", Owner: "a", Attacker: "b"}}},
		{"same owner and attacker", []Finding{{Method: "GET", URLTemplate: "/a/{id}", ObjectID: "1", Owner: "alice", Attacker: "alice"}}},
		{"env-colliding owner attacker", []Finding{{Method: "GET", URLTemplate: "/a/{id}", ObjectID: "1", Owner: "alice-b", Attacker: "alice_b"}}},
		{"empty owner", []Finding{{Method: "GET", URLTemplate: "/a/{id}", ObjectID: "1", Attacker: "b"}}},
		{"enforced 200", []Finding{{Method: "GET", URLTemplate: "/a/{id}", ObjectID: "1", Owner: "a", Attacker: "b", EnforcedStatuses: []int{200}}}},
		{"enforced 400 vacuous", []Finding{{Method: "GET", URLTemplate: "/a/{id}", ObjectID: "1", Owner: "a", Attacker: "b", EnforcedStatuses: []int{400}}}},
		{"enforced 500 vacuous", []Finding{{Method: "GET", URLTemplate: "/a/{id}", ObjectID: "1", Owner: "a", Attacker: "b", EnforcedStatuses: []int{500}}}},
		{"unauthenticated 302 redirect", []Finding{{Method: "GET", URLTemplate: "/a/{id}", ObjectID: "1", Owner: "a", Attacker: "b", UnauthenticatedStatuses: []int{302}}}},
		{"owner status not 2xx", []Finding{{Method: "GET", URLTemplate: "/a/{id}", ObjectID: "1", Owner: "a", Attacker: "b", OwnerStatuses: []int{404}}}},
		{"body too large", []Finding{{Method: "PUT", URLTemplate: "/a/{id}", ObjectID: "1", Owner: "a", Attacker: "b", RequestBody: strings.Repeat("x", maxBodyBytes+1)}}},
		{"body with NUL", []Finding{{Method: "PUT", URLTemplate: "/a/{id}", ObjectID: "1", Owner: "a", Attacker: "b", RequestBody: "a\x00b"}}},
		{"exact duplicate", []Finding{base, base}},
		{"duplicate explicit id", []Finding{
			{ID: "same", Method: "GET", URLTemplate: "/a/{id}", ObjectID: "1", Owner: "a", Attacker: "b"},
			{ID: "same", Method: "GET", URLTemplate: "/c/{id}", ObjectID: "2", Owner: "a", Attacker: "b"},
		}},
		{"identity env collision across cases", []Finding{
			{Method: "GET", URLTemplate: "/a/{id}", ObjectID: "1", Owner: "alice-b", Attacker: "bob"},
			{Method: "GET", URLTemplate: "/c/{id}", ObjectID: "2", Owner: "alice_b", Attacker: "bob"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Generate(tc.findings, Options{}); err == nil {
				t.Errorf("invalid input accepted: %+v", tc.findings)
			}
		})
	}
	// Options-level invalid unauthenticated set.
	if _, err := Generate([]Finding{base}, Options{UnauthenticatedStatuses: []int{200}}); err == nil {
		t.Error("options unauthenticated status 200 accepted")
	}
	// Over the finding cap.
	many := make([]Finding, maxFindings+1)
	for i := range many {
		many[i] = base
	}
	if _, err := Generate(many, Options{}); err == nil {
		t.Error("over-cap finding count accepted")
	}
}

func TestCustomEnvNames(t *testing.T) {
	f := []Finding{{
		Method: "GET", URLTemplate: "/api/orders/{id}", ObjectID: "1",
		Owner: "alice", Attacker: "bob", CanaryEnv: "ORDER_CANARY",
	}}
	s := mustGenerate(t, f, Options{BaseURLEnv: "STAGING_URL"})
	if s.Cases[0].CanaryEnv != "ORDER_CANARY" || s.BaseURLEnv != "STAGING_URL" {
		t.Errorf("custom env names lost: canary=%q base=%q", s.Cases[0].CanaryEnv, s.BaseURLEnv)
	}
	for _, artefact := range []string{s.GoTest, s.ShellScript, s.Manifest} {
		if !strings.Contains(artefact, "ORDER_CANARY") || !strings.Contains(artefact, "STAGING_URL") {
			t.Error("custom env names missing from an artefact")
		}
	}
}

func TestShellQuote(t *testing.T) {
	cases := map[string]string{
		"":            "''",
		"plain":       "'plain'",
		"it's":        `'it'\''s'`,
		"$(rm -rf /)": "'$(rm -rf /)'",
		"a'b'c":       `'a'\''b'\''c'`,
		"line\nbreak": "'line\nbreak'",
	}
	for in, want := range cases {
		if got := shellQuote(in); got != want {
			t.Errorf("shellQuote(%q) = %q, want %q", in, got, want)
		}
	}
}

func firstLines(s string, n int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}
