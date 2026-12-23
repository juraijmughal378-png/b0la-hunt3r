package negtest

import (
	"strings"
	"testing"
)

// Wave3A 2026-12-22: injection + secret-echo review.
// Fixtures are built by concatenation so no literal secret
// shape ships in source (see fake_credential_fixtures).

func wave3aFinding() Finding {
	return Finding{
		ID: "case-1", Method: "GET",
		URLTemplate: "/api/orders/{id}", ObjectID: "42",
		Owner: "alice", Attacker: "bob",
	}
}

// A secret pasted into a descriptor field must be refused
// before it is embedded in the Go/shell/manifest artefacts
// (all three are meant to be committed), and the refusal
// must not echo the value into the error (CI logs).
func TestWave3aSecretShapedDescriptorRefused(t *testing.T) {
	gh := "gh" + "p_" + strings.Repeat("aB3x", 9) // fits identity/object-id/template charsets
	aws := "AK" + "IA" + strings.Repeat("B2", 8)  // fits env-name charset
	sk := "s" + "k-" + strings.Repeat("aB3x", 8)  // fits id slug charset
	jwt := "ey" + "J" + strings.Repeat("hbGciOi", 2) + "." +
		strings.Repeat("zdWIiOi", 2) + "." + strings.Repeat("SflKxwRJ", 2)

	cases := []struct {
		name   string
		secret string
		mutate func(f *Finding, o *Options)
	}{
		{"owner identity", gh, func(f *Finding, o *Options) { f.Owner = gh }},
		{"attacker identity", gh, func(f *Finding, o *Options) { f.Attacker = gh }},
		{"object id", gh, func(f *Finding, o *Options) { f.ObjectID = gh }},
		{"url template", gh, func(f *Finding, o *Options) {
			f.URLTemplate = "/api/" + gh + "/{id}"
		}},
		{"case id", sk, func(f *Finding, o *Options) { f.ID = sk }},
		{"canary env", aws, func(f *Finding, o *Options) { f.CanaryEnv = aws }},
		{"base url env", aws, func(f *Finding, o *Options) { o.BaseURLEnv = aws }},
		{"content type", gh, func(f *Finding, o *Options) {
			f.Method = "POST"
			f.RequestBody = "{}"
			f.ContentType = "application/" + gh
		}},
		{"request body", gh, func(f *Finding, o *Options) {
			f.Method = "POST"
			f.RequestBody = `{"note":"` + gh + `"}`
		}},
		{"request body jwt", jwt, func(f *Finding, o *Options) {
			f.Method = "POST"
			f.RequestBody = `{"note":"` + jwt + `"}`
		}},
		{"package name", sk, func(f *Finding, o *Options) { o.PackageName = sk }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, o := wave3aFinding(), Options{}
			tc.mutate(&f, &o)
			suite, err := Generate([]Finding{f}, o)
			if err == nil {
				t.Fatalf("secret-shaped %s accepted; artefacts would embed it", tc.name)
			}
			if strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("error echoes the secret: %v", err)
			}
			if strings.Contains(suite.GoTest+suite.ShellScript+suite.Manifest, tc.secret) {
				t.Fatal("secret present in returned artefacts")
			}
		})
	}

	// Workflow-only fields get the same refusal, no echo.
	if _, err := GenerateWorkflow([]Finding{wave3aFinding()},
		WorkflowOptions{PackageDir: "x/" + gh}); err == nil ||
		strings.Contains(err.Error(), gh) {
		t.Errorf("secret-shaped package dir: err = %v", err)
	}
	// Ordinary descriptors and dummy test bodies stay legal.
	f := wave3aFinding()
	f.Method = "POST"
	f.RequestBody = `{"display_name":"alice","password":"changeme"}`
	if _, err := Generate([]Finding{f}, Options{}); err != nil {
		t.Errorf("ordinary descriptor refused: %v", err)
	}
}

// Encoded / matrix-param smuggling past the segment checks:
// a proxy or framework that decodes or strips ;params must
// not turn the template into a different path than the one
// reviewed in the artefact.
func TestWave3aTemplateSmugglingRefused(t *testing.T) {
	for _, tmpl := range []string{
		"/api/..;/admin", // matrix-param dot segment
		"/api/..;jsessionid=x/admin",
		"/api/.;/admin",
		"/api/orders%3fadmin",     // encoded ? smuggles a query
		"/api/orders%23frag",      // encoded # smuggles a fragment
		"/api/orders%3b..",        // encoded ; matrix params
		"/api/%252e%252e/admin",   // double-encoded ..
		"/api/%252fadmin",         // double-encoded /
		"/api/%255cadmin",         // double-encoded backslash
		"/api/%c0%ae%c0%ae/admin", // overlong UTF-8 ..
		"/api/%c0%afadmin",        // overlong UTF-8 /
		"/api/%00/admin",          // encoded NUL
		"/api/%0d%0a/admin",       // encoded CRLF
		"/api/%1b[31m/admin",      // encoded ESC
	} {
		_, err := Generate([]Finding{{
			Method: "GET", URLTemplate: tmpl,
			Owner: "alice", Attacker: "bob",
		}}, Options{})
		if err == nil {
			t.Errorf("template %q accepted (path smuggling)", tmpl)
		}
	}
	// Ordinary escapes and matrix-free segments stay legal.
	for _, tmpl := range []string{"/api/my%20orders/{id}", "/api/v1.2/orders/{id}"} {
		if _, err := Generate([]Finding{{
			Method: "GET", URLTemplate: tmpl, ObjectID: "42",
			Owner: "alice", Attacker: "bob",
		}}, Options{}); err != nil {
			t.Errorf("template %q refused: %v", tmpl, err)
		}
	}
}

// The generated suites read the base URL from a secret: a
// userinfo/query/fragment value must be refused (tokens
// would go to the userinfo host; the value can carry a
// password), and transport errors must not echo the full
// URL (url.Error / curl -S both print it) into CI logs.
func TestWave3aGeneratedBaseURLAndErrorEcho(t *testing.T) {
	suite, err := Generate([]Finding{wave3aFinding()}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"User != nil", "RawQuery", "Fragment"} {
		if !strings.Contains(suite.GoTest, want) {
			t.Errorf("generated Go suite does not validate base URL %s", want)
		}
	}
	for _, banned := range []string{
		"building request: %v", "%s %s: %v",
	} {
		if strings.Contains(suite.GoTest, banned) {
			t.Errorf("generated Go suite echoes transport error (%q): url.Error carries the full URL", banned)
		}
	}
	if strings.Contains(suite.ShellScript, "-sS") {
		t.Error("shell suite uses curl -sS: curl error messages echo the URL (host/userinfo) to CI logs")
	}
	for _, want := range []string{"userinfo", "query or fragment"} {
		if !strings.Contains(suite.ShellScript, want) {
			t.Errorf("shell suite missing base URL %s refusal", want)
		}
	}
}

// More execution-steering env names a descriptor must not
// squat on (toolchain, loader-adjacent, curl/OpenSSL, make).
func TestWave3aDangerousEnvNamesRefused(t *testing.T) {
	for _, name := range []string{
		"GOWORK", "GOEXPERIMENT", "GOTMPDIR", "GOVCS", "GOINSECURE",
		"CGO_LDFLAGS_X", "OPENSSL_CONF", "OPENSSL_MODULES",
		"SSLKEYLOGFILE", "CURL_CA_BUNDLE", "MAKEFLAGS",
		"PERL5LIB", "PYTHONBREAKPOINT", "PKG_CONFIG_PATH",
		"LESSOPEN", "INPUT_TOKEN", "NPM_CONFIG_SCRIPT_SHELL",
	} {
		f := wave3aFinding()
		f.CanaryEnv = name
		if _, err := Generate([]Finding{f}, Options{}); err == nil {
			t.Errorf("canary_env %s accepted", name)
		}
	}
}
