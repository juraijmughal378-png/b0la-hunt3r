package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Dispatch/error-path coverage (wave 3, 2026-12-10): the happy
// paths are covered per command in main_test.go; these tests pin
// the shared error contract — exit 2, a usage line naming the
// command, and a specific ERROR for unreadable/empty inputs —
// for every command family, so a refactor cannot silently turn
// a usage error into a panic or a success exit. Wave 6B
// (2026-12-22) changed one part of that contract: error lines
// no longer echo the operator-supplied path (it can carry a
// secret in its name and errors get logged), so the wants
// below pin the message prefix, not the path.

func writeDispatchTemp(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

var inventoryCommands = []string{
	"ids", "xloc", "existoracle", "grants", "secondpath",
	"actionlevel", "versiondrift", "adminpath", "fieldvis",
	"tenantid", "redirect", "enumeration", "errorleak",
	"methodmix", "chainleak", "workflow", "rebind", "graphql",
	"websocket", "recovery", "upload", "login-throttle", "ssrf",
	"debugpath", "xxe", "cors-preflight", "sensitive-file",
	"cache-deception", "oauth", "jwt-alg", "host-inject",
	"proto-pollution", "api-cost", "webhook", "signed-url",
	"header-policy", "api-key-leak", "deserial",
	"zombie-api", "business-flow", "pageable", "pii-leak",
	"search-filter", "race-guard", "amplify", "path-norm", "csrf-guard",
	"cache-poison", "hpp", "grpc-guard", "soap-guard",
	"rate-limit", "session-fix", "inject-mark",
	"method-override", "param-type", "sri", "login-form",
	"frame-guard", "referrer-leak", "cookie-prefix",
	"smuggle-guard", "csp-guard", "isolation-guard", "captcha-guard", "jsonp-guard", "dom-sink", "postmessage-guard", "js-lib", "dir-listing", "saml-guard", "otp-guard", "csv-guard", "password-policy", "mixed-content", "form-transport", "target-blank", "iframe-sandbox", "meta-refresh", "base-tag", "service-worker", "web-manifest", "autocomplete-guard", "download-guard", "content-type-guard", "charset-guard", "ping-guard", "worker-guard", "svg-guard", "event-handler", "style-guard", "import-map", "speculation-rules", "rel-guard", "font-guard", "media-guard", "storage-guard", "device-guard", "clipboard-guard", "webrtc-guard", "csp-report", "trusted-types", "document-domain", "window-open", "location-guard", "fetch-guard", "xhr-guard", "beacon-guard", "eventsource-guard", "history-guard", "notification-guard", "payment-guard", "credential-guard", "usb-guard", "serial-guard", "file-picker-guard", "wake-lock-guard", "share-guard", "battery-guard", "idle-guard", "contacts-guard", "presentation-guard", "pip-guard", "fullscreen-guard", "pointer-lock-guard", "protocol-handler-guard", "midi-guard", "hid-guard", "nfc-guard", "sensor-guard", "speech-guard", "gamepad-guard", "audio-guard", "vibrate-guard", "keyboard-guard", "web-locks-guard", "broadcast-guard", "push-guard", "background-sync-guard", "webtransport-guard", "webcodecs-guard", "webgpu-guard", "webnn-guard", "bluetooth-guard", "geolocation-guard", "motion-guard", "indexeddb-guard", "cache-storage-guard", "opfs-guard", "media-recorder-guard", "display-media-guard", "webauthn-guard",
}

func TestInventoryCommandsRequireExports(t *testing.T) {
	for _, cmd := range inventoryCommands {
		code, _, errOut := runCLI(cmd)
		if code != 2 {
			t.Errorf("%s with no exports: exit=%d, want 2", cmd, code)
		}
		if !strings.Contains(errOut, "usage: b0la-hunt3r "+cmd+" ") {
			t.Errorf("%s with no exports: stderr %q missing its usage line", cmd, errOut)
		}
	}
}

func TestInventoryCommandsRejectMissingExport(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.json")
	for _, cmd := range inventoryCommands {
		code, _, errOut := runCLI(cmd, missing)
		if code != 2 {
			t.Errorf("%s missing export: exit=%d, want 2", cmd, code)
		}
		if !strings.Contains(errOut, "ERROR: cannot read export:") {
			t.Errorf("%s missing export: stderr %q missing read error", cmd, errOut)
		}
	}
}

func TestInventoryCommandsRejectEmptyExport(t *testing.T) {
	empty := writeDispatchTemp(t, "empty.json", "[]\n")
	for _, cmd := range inventoryCommands {
		code, _, errOut := runCLI(cmd, empty)
		if code != 2 {
			t.Errorf("%s empty export: exit=%d, want 2", cmd, code)
		}
		if !strings.Contains(errOut, "ERROR: the exports contain no exchanges.") {
			t.Errorf("%s empty export: stderr %q missing empty error", cmd, errOut)
		}
	}
}

func TestSpecCommandsErrorPaths(t *testing.T) {
	sample := "../../../examples/sample-export.json"
	spec := "../../../examples/sample-spec.json"
	missing := filepath.Join(t.TempDir(), "no-spec.json")
	empty := writeDispatchTemp(t, "empty.json", "[]\n")
	// --spec plus exports.
	for _, cmd := range []string{"coverage", "exposure", "bulk", "shadow"} {
		cases := []struct {
			argv []string
			want string
		}{
			{[]string{cmd}, "usage: b0la-hunt3r " + cmd + " "},
			{[]string{cmd, sample}, "usage: b0la-hunt3r " + cmd + " "},
			{[]string{cmd, "--spec"}, "usage: b0la-hunt3r " + cmd + " "},
			{[]string{cmd, "--bogus", sample}, "usage: b0la-hunt3r " + cmd + " "},
			{[]string{cmd, "--spec", spec}, "usage: b0la-hunt3r " + cmd + " "},
			{[]string{cmd, "--spec", missing, sample}, "ERROR: cannot read spec:"},
		}
		for _, tc := range cases {
			code, _, errOut := runCLI(tc.argv...)
			if code != 2 || !strings.Contains(errOut, tc.want) {
				t.Errorf("runCLI(%v) = %d/%q, want 2 containing %q", tc.argv, code, errOut, tc.want)
			}
		}
	}
	// bulk/shadow additionally reject an empty export set.
	for _, cmd := range []string{"bulk", "shadow"} {
		code, _, errOut := runCLI(cmd, "--spec", spec, empty)
		if code != 2 || !strings.Contains(errOut, "no exchanges") {
			t.Errorf("%s empty export = %d/%q, want 2/no exchanges", cmd, code, errOut)
		}
	}
	// --spec only, no positionals allowed.
	for _, cmd := range []string{"depgraph", "spec-security", "auth-asym"} {
		cases := []struct {
			argv []string
			want string
		}{
			{[]string{cmd}, "usage: b0la-hunt3r " + cmd + " "},
			{[]string{cmd, "--spec", spec, "extra"}, "usage: b0la-hunt3r " + cmd + " "},
			{[]string{cmd, "--spec", missing}, "ERROR: cannot read spec:"},
		}
		for _, tc := range cases {
			code, _, errOut := runCLI(tc.argv...)
			if code != 2 || !strings.Contains(errOut, tc.want) {
				t.Errorf("runCLI(%v) = %d/%q, want 2 containing %q", tc.argv, code, errOut, tc.want)
			}
		}
	}
}

func TestSignalsErrorPaths(t *testing.T) {
	sample := "../../../examples/sample-export.json"
	missing := filepath.Join(t.TempDir(), "nope.json")
	empty := writeDispatchTemp(t, "empty.json", "[]\n")
	bad := writeDispatchTemp(t, "bad.json", "not json\n")
	noDir := filepath.Join(t.TempDir(), "no-dir", "report")
	truth := "../../../examples/calibrate-truth.json"
	signals := "../../../examples/calibrate-signals.json"
	html := filepath.Join(t.TempDir(), "report.html")
	cases := []struct {
		argv []string
		want string
	}{
		{[]string{"signals", "--spec"}, "usage: b0la-hunt3r signals "},
		{[]string{"signals", "--md"}, "usage: b0la-hunt3r signals "},
		{[]string{"signals", "--sarif"}, "usage: b0la-hunt3r signals "},
		{[]string{"signals", "--calibration"}, "usage: b0la-hunt3r signals "},
		{[]string{"signals", "--bogus", sample}, "usage: b0la-hunt3r signals "},
		{[]string{"signals", missing}, "ERROR: cannot read export:"},
		{[]string{"signals", empty}, "no exchanges"},
		{[]string{"signals", "--spec", missing, sample}, "ERROR: cannot read spec:"},
		{[]string{"signals", "--sarif", noDir + ".sarif", sample}, "ERROR: write SARIF report:"},
		{[]string{"signals", "--md", noDir + ".md", sample}, "ERROR: write Markdown report:"},
		{[]string{"signals", "--html", noDir + ".html", sample}, "ERROR: write HTML report:"},
		{[]string{"signals", "--html", html, "--calibration", "badspec", sample}, "usage: b0la-hunt3r signals "},
		{[]string{"signals", "--html", html, "--calibration", "lab=" + missing + ":" + signals, sample}, "ERROR: cannot read ground truth:"},
		{[]string{"signals", "--html", html, "--calibration", "lab=" + truth + ":" + missing, sample}, "ERROR: cannot read signals:"},
		{[]string{"signals", "--html", html, "--calibration", "lab=" + bad + ":" + signals, sample}, "ERROR: parse ground truth:"},
		{[]string{"signals", "--html", html, "--calibration", "lab=" + truth + ":" + bad, sample}, "ERROR: parse signals:"},
	}
	for _, tc := range cases {
		code, _, errOut := runCLI(tc.argv...)
		if code != 2 || !strings.Contains(errOut, tc.want) {
			t.Errorf("runCLI(%v) = %d/%q, want 2 containing %q", tc.argv, code, errOut, tc.want)
		}
	}
}

func TestProofContractErrorAndInvalidPaths(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.json")
	bad := writeDispatchTemp(t, "bad.json", "not json\n")
	emptyPack := writeDispatchTemp(t, "pack.json", "{}\n")
	if code, _, errOut := runCLI("proof-contract", missing); code != 2 ||
		!strings.Contains(errOut, "ERROR: cannot read proof pack:") {
		t.Errorf("missing pack = %d/%q", code, errOut)
	}
	if code, _, errOut := runCLI("proof-contract", bad); code != 2 ||
		!strings.Contains(errOut, "ERROR: proof contract:") {
		t.Errorf("unparseable pack = %d/%q", code, errOut)
	}
	if code, _, _ := runCLI("proof-contract", emptyPack, "extra"); code != 2 {
		t.Errorf("two args exit=%d, want 2", code)
	}
	// A parseable but contract-breaking pack is exit 1 (not 2):
	// the pack was read, it just does not prove anything.
	code, out, _ := runCLI("proof-contract", emptyPack)
	if code != 1 {
		t.Fatalf("invalid pack exit=%d, want 1; out:\n%s", code, out)
	}
	for _, want := range []string{"invalid:", "schema_version must be 1", "oracle.verdict must be"} {
		if !strings.Contains(out, want) {
			t.Errorf("invalid pack output missing %q:\n%s", want, out)
		}
	}
}

func TestCalibrateErrorPaths(t *testing.T) {
	truth := "../../../examples/calibrate-truth.json"
	signals := "../../../examples/calibrate-signals.json"
	missing := filepath.Join(t.TempDir(), "nope.json")
	bad := writeDispatchTemp(t, "bad.json", "not json\n")
	cases := []struct {
		argv []string
		want string
	}{
		{[]string{"calibrate", missing, signals}, "ERROR: cannot read ground truth:"},
		{[]string{"calibrate", truth, missing}, "ERROR: cannot read signals:"},
		{[]string{"calibrate", bad, signals}, "ERROR: parse ground truth:"},
		{[]string{"calibrate", truth, bad}, "ERROR: parse signals:"},
		{[]string{"calibrate", truth, signals, "extra"}, "usage: b0la-hunt3r calibrate "},
	}
	for _, tc := range cases {
		code, _, errOut := runCLI(tc.argv...)
		if code != 2 || !strings.Contains(errOut, tc.want) {
			t.Errorf("runCLI(%v) = %d/%q, want 2 containing %q", tc.argv, code, errOut, tc.want)
		}
	}
}

func TestBenchAndSafetyPolicyErrorPaths(t *testing.T) {
	sample := "../../../examples/sample-export.json"
	missing := filepath.Join(t.TempDir(), "nope.json")
	empty := writeDispatchTemp(t, "empty.json", "[]\n")
	cases := []struct {
		argv []string
		want string
	}{
		{[]string{"bench", "--spec", missing, sample}, "ERROR: cannot read spec:"},
		{[]string{"bench", empty}, "no exchanges"},
		{[]string{"safety-policy", "--allow"}, "usage: b0la-hunt3r safety-policy "},
		{[]string{"safety-policy", "--bogus", sample}, "usage: b0la-hunt3r safety-policy "},
		{[]string{"safety-policy", "--allow", "example.test"}, "usage: b0la-hunt3r safety-policy "},
		{[]string{"safety-policy", missing}, "ERROR: cannot read export:"},
		{[]string{"safety-policy", empty}, "no exchanges"},
	}
	for _, tc := range cases {
		code, _, errOut := runCLI(tc.argv...)
		if code != 2 || !strings.Contains(errOut, tc.want) {
			t.Errorf("runCLI(%v) = %d/%q, want 2 containing %q", tc.argv, code, errOut, tc.want)
		}
	}
	// --allow tolerates spaces and empty entries in the host list.
	code, out, _ := runCLI("safety-policy", "--allow", " example.test , ,other.test ",
		"../../../examples/safetypolicy-sample-export.json")
	if code != 0 || !strings.Contains(out, "exchanges scanned: 6") {
		t.Fatalf("safety-policy --allow list = %d:\n%s", code, out)
	}
}

func TestAnalyzeAndValidateConfigErrorPaths(t *testing.T) {
	empty := writeDispatchTemp(t, "empty.json", "[]\n")
	if code, _, errOut := runCLI("analyze"); code != 2 ||
		!strings.Contains(errOut, "usage: b0la-hunt3r analyze ") {
		t.Errorf("analyze no args = %d/%q", code, errOut)
	}
	if code, _, errOut := runCLI("analyze", empty); code != 2 ||
		!strings.Contains(errOut, "no exchanges") {
		t.Errorf("analyze empty = %d/%q", code, errOut)
	}
	for _, argv := range [][]string{{"validate-config"}, {"validate-config", "a", "b"}} {
		if code, _, errOut := runCLI(argv...); code != 2 ||
			!strings.Contains(errOut, "usage: b0la-hunt3r validate-config <file>") {
			t.Errorf("runCLI(%v) = %d/%q", argv, code, errOut)
		}
	}
	if code, _, errOut := runCLI("jwt-claims"); code != 2 ||
		!strings.Contains(errOut, "usage: b0la-hunt3r jwt-claims ") {
		t.Errorf("jwt-claims no args = %d/%q", code, errOut)
	}
	missing := filepath.Join(t.TempDir(), "nope.yaml")
	if code, _, errOut := runCLI("jwt-claims", missing); code != 2 ||
		!strings.Contains(errOut, "INVALID CONFIG:") {
		t.Errorf("jwt-claims missing file = %d/%q", code, errOut)
	}
}

func TestImportHarFlagErrorPaths(t *testing.T) {
	harPath := writeDispatchTemp(t, "cap.har", goodHar)
	noDirOut := filepath.Join(t.TempDir(), "no-dir", "export.json")
	cases := [][]string{
		{"import-har", harPath, "--as"},
		{"import-har", harPath, "--out"},
		{"import-har", "--bogus"},
		{"import-har", harPath, harPath, "--as", "alice", "--out", noDirOut},
	}
	for _, argv := range cases {
		code, _, errOut := runCLI(argv...)
		if code != 2 || !strings.Contains(errOut, "usage: b0la-hunt3r import-har ") {
			t.Errorf("runCLI(%v) = %d/%q, want 2/usage", argv, code, errOut)
		}
	}
	// Valid HAR but unwritable destination is a read/write error,
	// not a usage error.
	code, _, errOut := runCLI("import-har", harPath, "--as", "alice", "--out", noDirOut)
	if code != 2 || !strings.Contains(errOut, "ERROR: cannot write export:") {
		t.Errorf("import-har unwritable out = %d/%q", code, errOut)
	}
}

func TestLoginRecordFlagErrorPaths(t *testing.T) {
	cases := []struct {
		argv []string
		want string
	}{
		{[]string{"login", "--flows"}, "usage: b0la-hunt3r login "},
		{[]string{"login", "--bogus", "x"}, "usage: b0la-hunt3r login "},
		{[]string{"login", "--flows", "f.yaml", "--creds", "c.yaml"}, "usage: b0la-hunt3r login "},
		{[]string{"record", "--workers"}, "usage: b0la-hunt3r record "},
		{[]string{"record", "--workers", "0"}, "usage: b0la-hunt3r record "},
		{[]string{"record", "--workers", "abc"}, "usage: b0la-hunt3r record "},
		{[]string{"record", "--bogus"}, "usage: b0la-hunt3r record "},
		{[]string{"record", "--flows"}, "usage: b0la-hunt3r record "},
		{[]string{"record", "--flows", "f.yaml", "--creds", "c.yaml", "--out-dir", "out"}, "usage: b0la-hunt3r record "},
	}
	for _, tc := range cases {
		code, _, errOut := runCLI(tc.argv...)
		if code != 2 || !strings.Contains(errOut, tc.want) {
			t.Errorf("runCLI(%v) = %d/%q, want 2 containing %q", tc.argv, code, errOut, tc.want)
		}
	}
}

func TestLoadManagerErrorPaths(t *testing.T) {
	oneFlow := writeDispatchTemp(t, "flows.yaml", `flows:
  - label: alice
    login_url: http://127.0.0.1:8080/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
`)
	twoFlows := writeDispatchTemp(t, "flows2.yaml", `flows:
  - label: alice
    login_url: http://127.0.0.1:8080/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
  - label: bob
    login_url: http://127.0.0.1:8080/login
    token_json_path: token
    header_name: Authorization
    bearer_prefix: true
`)
	aliceCreds := writeDispatchTemp(t, "creds.yaml", `credentials:
  alice:
    email: alice@lab.local
    password: "alice-pass"
`)
	strayCreds := writeDispatchTemp(t, "creds2.yaml", `credentials:
  alice:
    email: alice@lab.local
    password: "alice-pass"
  bob:
    email: bob@lab.local
    password: "bob-pass"
  mallory:
    email: mallory@lab.local
    password: "mallory-pass"
`)
	missing := filepath.Join(t.TempDir(), "nope.yaml")
	out := filepath.Join(t.TempDir(), "identities.yaml")
	cases := []struct {
		name  string
		flows string
		creds string
		want  string
	}{
		{"missing flows", missing, aliceCreds, "ERROR: cannot load login flows:"},
		{"too few flows", oneFlow, aliceCreds, "login needs at least 2 flows"},
		{"missing creds", twoFlows, missing, "ERROR: cannot load credentials:"},
		{"missing identity creds", twoFlows, aliceCreds, "ERROR: no credentials for identity 'bob'"},
		{"stray creds refused", twoFlows, strayCreds, "credentials for 'mallory' have no login flow"},
	}
	for _, tc := range cases {
		code, _, errOut := runCLI("login", "--flows", tc.flows, "--creds", tc.creds, "--out", out)
		if code != 2 || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: login = %d/%q, want 2 containing %q", tc.name, code, errOut, tc.want)
		}
		if strings.Contains(errOut, "alice-pass") || strings.Contains(errOut, "mallory-pass") {
			t.Errorf("%s: password leaked into stderr %q", tc.name, errOut)
		}
	}
}
