package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// End-to-end CLI integration (wave 7, 2026-12-10): one
// synthetic calibration export driven through the whole
// offline operator workflow via the dispatch table —
// signals in every report format, calibrate against the
// synthetic truth, bench, header-policy and
// proof-contract — asserting exit codes and the key
// substrings an operator relies on. Dispatch (run) is
// used rather than building the binary in-test: it is
// the same code path main() exits through, without a
// compiler dependency inside the test suite.
func TestEndToEndSyntheticWorkflow(t *testing.T) {
	export := "../../../labs/calibration/synthetic/synthetic-export.json"
	truth := "../../../labs/calibration/synthetic/synthetic-truth.json"
	signalsFile := "../../../labs/calibration/synthetic/synthetic-signals.json"

	// signals (text): 25 exchanges, 17 signals, 8 loud
	// (captchaguard added 2 loud on 2026-12-13; secondpath opaque-ID tracking added 2 quiet and redirect callback_url recognition added 2 quiet on 2026-12-15; bizflow export-flow inventory added 2 quiet on 2026-12-17).
	code, out, errOut := runCLI("signals", export)
	if code != 0 {
		t.Fatalf("signals exit=%d stderr=%s out=%s", code, errOut, out)
	}
	for _, want := range []string{
		"Unified signal roll-up",
		"exchanges scanned: 25",
		"17 signal(s), 8 loud",
		"chained_disclosure_served",
		"signed_url_long_lived",
		"signals are not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("signals output missing %q:\n%s", want, out)
		}
	}

	// signals --json: schema_version 1, 17 entries,
	// loud first, byte-identical to the committed
	// synthetic snapshot the calibrate step scores.
	code, out, errOut = runCLI("signals", "--json", export)
	if code != 0 {
		t.Fatalf("signals --json exit=%d stderr=%s", code, errOut)
	}
	var decoded struct {
		SchemaVersion int `json:"schema_version"`
		Signals       []struct {
			Module  string `json:"module"`
			Verdict string `json:"verdict"`
			Loud    bool   `json:"loud"`
		} `json:"signals"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode signals JSON: %v\n%s", err, out)
	}
	if decoded.SchemaVersion != 1 || len(decoded.Signals) != 17 ||
		!decoded.Signals[0].Loud {
		t.Fatalf("signals JSON = %+v", decoded)
	}
	snapshot, err := os.ReadFile(signalsFile)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(snapshot) {
		t.Fatalf("signals --json drifted from synthetic snapshot:\n%s", out)
	}

	// signals --md/--html/--sarif in one invocation.
	dir := t.TempDir()
	mdPath := filepath.Join(dir, "report.md")
	htmlPath := filepath.Join(dir, "report.html")
	sarifPath := filepath.Join(dir, "report.sarif")
	code, _, errOut = runCLI("signals",
		"--md", mdPath, "--html", htmlPath, "--sarif", sarifPath, export)
	if code != 0 {
		t.Fatalf("signals reports exit=%d stderr=%s", code, errOut)
	}
	reports := map[string][]string{
		mdPath: {
			"# B0LA-HUNT3R access-control triage report",
			"Signals are not findings",
			"Exchanges scanned: 25",
			"Signals: 17 (8 loud)",
			"chained_disclosure_served",
		},
		htmlPath: {
			"<!DOCTYPE html>",
			"Signals are not findings",
			`<a class="skip-link" href="#main">`,
			`<main id="main" tabindex="-1">`,
			"@media print{",
			"chained_disclosure_served",
		},
		sarifPath: {
			`"version": "2.1.0"`,
			"chained_disclosure_served",
		},
	}
	for path, wants := range reports {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		for _, want := range wants {
			if !strings.Contains(string(data), want) {
				t.Fatalf("%s missing %q:\n%s", path, want, data)
			}
		}
		if strings.Contains(string(data), `"level": "error"`) {
			t.Fatalf("%s maps a signal to SARIF error:\n%s", path, data)
		}
	}

	// calibrate: synthetic truth scores perfect, with
	// the one documented unlabelled signal.
	code, out, errOut = runCLI("calibrate", truth, signalsFile)
	if code != 0 {
		t.Fatalf("calibrate exit=%d stderr=%s out=%s", code, errOut, out)
	}
	for _, want := range []string{
		"overall: TP 7, FP 0, FN 0, TN 5, precision 1.000, recall 1.000, F1 1.000",
		"unlabelled signals: 10",
		"signals are not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("calibrate output missing %q:\n%s", want, out)
		}
	}

	// bench: deterministic counts, timing lines present
	// (values are machine-local and never asserted).
	code, out, errOut = runCLI("bench", "--iterations", "3", export)
	if code != 0 {
		t.Fatalf("bench exit=%d stderr=%s out=%s", code, errOut, out)
	}
	for _, want := range []string{
		"Signals roll-up benchmark",
		"iterations: 3",
		"exchanges per iteration: 25",
		"signals per iteration: 17 (8 loud)",
		"per exchange: ",
		"Signals are not findings",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("bench output missing %q:\n%s", want, out)
		}
	}

	// header-policy over its fixture (the synthetic
	// export carries no header capture; the fixture
	// exercises the judged path).
	code, out, errOut = runCLI("header-policy",
		"../../../examples/headerpolicy-sample-export.json")
	if code != 0 {
		t.Fatalf("header-policy exit=%d stderr=%s out=%s", code, errOut, out)
	}
	for _, want := range []string{
		"Header-policy inventory",
		"header-policy signals: 5",
		"private_response_public_cache",
		"hsts_missing",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("header-policy output missing %q:\n%s", want, out)
		}
	}
	// …and over the synthetic export: unjudgeable,
	// never claimed clean or violating.
	code, out, _ = runCLI("header-policy", export)
	if code != 0 || !strings.Contains(out, "unjudgeable (no header capture): 25") ||
		!strings.Contains(out, "header-policy signals: 0") {
		t.Fatalf("header-policy synthetic exit=%d out=%s", code, out)
	}

	// proof-contract over the bundled example pack.
	code, out, errOut = runCLI("proof-contract",
		"../../../examples/proof-contract-example.json")
	if code != 0 {
		t.Fatalf("proof-contract exit=%d stderr=%s out=%s", code, errOut, out)
	}
	for _, want := range []string{
		"Proof contract validation (offline, no replay)",
		"schema_version: 1",
		"valid: pack meets the evidence-pack contract",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("proof-contract output missing %q:\n%s", want, out)
		}
	}
}

// TestSignalsJSONMatchesTextCount pins the 2026-12-11
// fix: `signals --json` deduped on the printed fields
// alone, silently dropping 7 of the 11 secondpath
// signals from the crAPI JSON (same module, verdict,
// subject and loudness — different objects in Detail)
// while the text roll-up listed all 34. Text, JSON and
// the bench count must now agree. The count grew to 54
// on 2026-12-11 (extra session): pageable and piileak
// joined the roll-up and added 20 quiet signals on
// crAPI (1 pageable, 19 piileak); loud stays 7. The
// count grew to 56 on 2026-12-12: raceguard joined the
// roll-up and added 2 quiet coupon-surface signals on
// crAPI; loud stays 7. Grew to 58 on 2026-12-15:
// secondpath opaque-ID tracking added 2. Grew to 59
// (8 loud) on 2026-12-17: adminpath now treats the
// management segment as privileged on crAPI. Grew to
// 60 (9 loud) on 2026-12-19: piileak sensitive-name
// vocabulary gained pinCode, and crAPI's vehicles
// response really serves a pincode field. The exact
// count is recording-dependent (gitignored lab state);
// since 2026-12-20 the test pins text==JSON agreement
// instead of the number.
func TestSignalsJSONMatchesTextCount(t *testing.T) {
	exports := []string{
		"../../../labs/recordings/crapi-alice.har.json",
		"../../../labs/recordings/crapi-bob.har.json",
	}
	args := append([]string{"signals"}, exports...)
	code, out, errOut := runCLI(args...)
	if code != 0 {
		t.Fatalf("signals exit=%d stderr=%s", code, errOut)
	}
	// The recordings are gitignored lab state and change
	// on every re-seed (2026-12-20 re-seed: 60 -> 36
	// signals), so the invariant pinned here is the one
	// this test exists for: text count == JSON count,
	// loud count agrees, nothing silently deduped away.
	m := regexp.MustCompile(`(\d+) signal\(s\), (\d+) loud`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("text roll-up header missing:\n%s", out)
	}
	textTotal, _ := strconv.Atoi(m[1])
	textLoud, _ := strconv.Atoi(m[2])
	if textTotal == 0 {
		t.Fatalf("roll-up found no signals on the crAPI recordings:\n%s", out)
	}
	code, jsonOut, errOut := runCLI(append([]string{"signals", "--json"}, exports...)...)
	if code != 0 {
		t.Fatalf("signals --json exit=%d stderr=%s", code, errOut)
	}
	var decoded struct {
		Signals []struct {
			Module  string `json:"module"`
			Verdict string `json:"verdict"`
			Loud    bool   `json:"loud"`
		} `json:"signals"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &decoded); err != nil {
		t.Fatalf("decode signals JSON: %v\n%s", err, jsonOut)
	}
	if len(decoded.Signals) != textTotal {
		t.Fatalf("JSON holds %d signals, text lists %d", len(decoded.Signals), textTotal)
	}
	loud := 0
	for _, s := range decoded.Signals {
		if s.Loud {
			loud++
		}
	}
	if loud != textLoud {
		t.Fatalf("JSON loud=%d, text loud=%d", loud, textLoud)
	}
}

// End-to-end for the 2026-12-12 calibration set: the
// eighteen new inventories (nine morning + nine extra
// session) through signals (text/JSON/MD/HTML/SARIF) and
// calibrate, pinned to the committed snapshot.
func TestEndToEnd20261212Workflow(t *testing.T) {
	export := "../../../labs/calibration/synthetic-20261212/export.json"
	truth := "../../../labs/calibration/synthetic-20261212/truth.json"
	signalsFile := "../../../labs/calibration/synthetic-20261212/signals.json"

	code, out, errOut := runCLI("signals", export)
	if code != 0 {
		t.Fatalf("signals exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{
		"raceguard_duplicate_success", "amplify_sensitive_alias",
		"pathnorm_variant_served_canonical_refused",
		"csrf_no_defence_observed", "cachepoison_unkeyed_cacheable",
		"hpp_security_param_duplicated", "sessionfix_no_rotation",
		"injectmark_operator_accepted", "methodoverride_mutating_tunnel",
		"paramtype_operator_object", "sri_script_no_integrity",
		"loginform_password_via_get",
		"frameguard_cross_origin_unsandboxed",
		"referrerleak_sensitive_url_cross_origin",
		"cookieprefix_host_violation",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("signals output missing %q:\n%s", want, out)
		}
	}
	code, out, errOut = runCLI("signals", "--json", export)
	if code != 0 {
		t.Fatalf("signals --json exit=%d stderr=%s", code, errOut)
	}
	snapshot, err := os.ReadFile(signalsFile)
	if err != nil {
		t.Fatal(err)
	}
	if out != string(snapshot) {
		t.Fatalf("signals --json drifted from 20261212 snapshot:\n%s", out)
	}
	dir := t.TempDir()
	mdPath := filepath.Join(dir, "report.md")
	htmlPath := filepath.Join(dir, "report.html")
	sarifPath := filepath.Join(dir, "report.sarif")
	code, _, errOut = runCLI("signals",
		"--md", mdPath, "--html", htmlPath, "--sarif", sarifPath, export)
	if code != 0 {
		t.Fatalf("signals reports exit=%d stderr=%s", code, errOut)
	}
	for _, path := range []string{mdPath, htmlPath, sarifPath} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "raceguard") {
			t.Fatalf("%s missing raceguard:\n%s", path, raw)
		}
	}
	code, out, errOut = runCLI("calibrate", truth, signalsFile)
	if code != 0 {
		t.Fatalf("calibrate exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "TP 15, FP 0, FN 0, TN 11") {
		t.Fatalf("calibrate output:\n%s", out)
	}
}
