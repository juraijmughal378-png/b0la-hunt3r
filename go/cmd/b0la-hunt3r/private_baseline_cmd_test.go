package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
)

// FP-killer wave (2026-12-16): replay must judge
// against bob's own baseline bodies so a value bob
// already legitimately sees cannot confirm, and matrix
// read checks must confirm on owner private values
// extracted from the owner baseline, canary or not.

func writePrivateIdentities(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "identities.yaml")
	err := os.WriteFile(path, []byte(
		"identities:\n  - label: alice\n    auth_headers:\n      Authorization: \"Bearer alice-token-aaa\"\n"+
			"  - label: bob\n    auth_headers:\n      Authorization: \"Bearer bob-token-bbb\"\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReplayBaselineExportDowngradesSharedValue(t *testing.T) {
	mux := http.NewServeMux()
	serve := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"unauthenticated"}`)
				return
			}
			fmt.Fprint(w, body)
		}
	}
	// Alice's vehicle: bob receives her email+coords.
	mux.HandleFunc("/vehicle/1", serve(
		`{"email":"alice@lab.local","latitude":"37.406769","longitude":"-94.705528"}`))
	// Shared directory entry: same value for everyone.
	mux.HandleFunc("/shared/1", serve(`{"email":"shared@lab.local"}`))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	ids := writePrivateIdentities(t, dir)
	alicePath := filepath.Join(dir, "alice.json")
	if err := recorder.DumpExchanges([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/vehicle/1", Status: 200,
			ResponseBody: `{"email":"alice@lab.local","latitude":"37.406769","longitude":"-94.705528"}`},
		{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/shared/1", Status: 200,
			ResponseBody: `{"email":"shared@lab.local"}`},
	}, alicePath); err != nil {
		t.Fatal(err)
	}
	bobPath := filepath.Join(dir, "bob.json")
	if err := recorder.DumpExchanges([]models.Exchange{
		{IdentityLabel: "bob", Method: "GET", URL: srv.URL + "/shared/1", Status: 200,
			ResponseBody: `{"email":"shared@lab.local","name":"bob"}`},
	}, bobPath); err != nil {
		t.Fatal(err)
	}

	runReplay := func(extra ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		argv := append([]string{"replay", "--identities", ids,
			"--owner", "alice", "--as", "bob"}, extra...)
		code := run(argv, &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}

	// Without a baseline both confirm: the shared value
	// is exactly the false positive the baseline kills.
	// The run must warn loudly that shared-object access
	// cannot be ruled out (2026-12-17).
	code, out, errOut := runReplay(alicePath)
	if code != 1 || !strings.Contains(out, "reportable findings: 2") ||
		!strings.Contains(out, "baseline bodies: 0") {
		t.Fatalf("no-baseline replay exit=%d out=%s", code, out)
	}
	if !strings.Contains(errOut, "WARNING: no baseline bodies") ||
		!strings.Contains(errOut, "--baseline-export") {
		t.Fatalf("no-baseline replay must warn about missing baseline, err=%s", errOut)
	}

	// With --baseline-export, shared downgrades to
	// INCONCLUSIVE/shared-baseline; alice's vehicle
	// still confirms. Raw private values never print.
	code, out, errOut = runReplay("--baseline-export", bobPath, alicePath)
	if strings.Contains(errOut, "no baseline bodies") {
		t.Fatalf("baseline replay must not warn about missing baseline, err=%s", errOut)
	}
	if code != 1 || !strings.Contains(out, "reportable findings: 1") ||
		!strings.Contains(out, "inconclusive: 1") ||
		!strings.Contains(out, "baseline bodies: 1") ||
		!strings.Contains(out, "also appears in bob baseline") {
		t.Fatalf("baseline replay exit=%d out=%s err=%s", code, out, errOut)
	}
	if strings.Contains(out, "alice@lab.local") || strings.Contains(out, "37.406769") {
		t.Fatalf("raw private value printed:\n%s", out)
	}

	// Bob exchanges in a positional export are picked up
	// as baseline automatically (backward compatible:
	// mixed exports already carried them, ignored).
	code, out, _ = runReplay(alicePath, bobPath)
	if code != 1 || !strings.Contains(out, "reportable findings: 1") ||
		!strings.Contains(out, "baseline bodies: 1") {
		t.Fatalf("auto-baseline replay exit=%d out=%s", code, out)
	}

	// A --baseline-export with no bob-labelled exchanges
	// refuses: judging without the requested baseline
	// would silently re-open the false positive.
	code, _, errOut = runReplay("--baseline-export", alicePath, alicePath)
	if code != 2 || !strings.Contains(errOut, "baseline") {
		t.Fatalf("empty baseline exit=%d err=%s, want 2", code, errOut)
	}
	// Missing baseline file also refuses.
	if code, _, _ := runReplay("--baseline-export",
		filepath.Join(dir, "nope.json"), alicePath); code != 2 {
		t.Fatalf("missing baseline file exit=%d, want 2", code)
	}
}

func TestDecidingProbePicksDecidingValue(t *testing.T) {
	values := []oracle.PrivateValue{
		{Field: "email", Value: "alice@lab.local"},
		{Field: "latitude", Value: "37.406769"},
	}
	body := `{"email":"alice@lab.local","latitude":"37.406769"}`
	d := oracle.Decision{Field: "latitude"}
	if got := decidingProbe(d, body, values); got != "37.406769" {
		t.Fatalf("probe = %q, want deciding latitude value", got)
	}
	// Deciding field absent from body: fall back to any
	// value present.
	d = oracle.Decision{Field: "phone"}
	if got := decidingProbe(d, body, values); got != "alice@lab.local" {
		t.Fatalf("fallback probe = %q", got)
	}
	if got := decidingProbe(d, `{}`, nil); got != "" {
		t.Fatalf("empty probe = %q", got)
	}
}

func matrixReadPlan(t *testing.T, dir, readURL string) string {
	t.Helper()
	plan := map[string]any{"checks": []map[string]any{
		{"name": "read-other", "kind": "read", "read_url": readURL},
	}}
	raw, _ := json.Marshal(plan)
	path := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAuthzMatrixReadConfirmsOnPrivateValueWithoutCanary(t *testing.T) {
	// No canary anywhere: owner baseline and bob's
	// cross-identity read both carry alice's email and
	// numeric coordinates. Private-value proof must
	// confirm (previously the check bailed at the
	// marker-less owner baseline).
	mux := http.NewServeMux()
	mux.HandleFunc("/profile/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthenticated"}`)
			return
		}
		fmt.Fprint(w, `{"email":"alice@lab.local","latitude":37.406769,"longitude":-94.705528}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	ids := writePrivateIdentities(t, dir)
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	markerFile := filepath.Join(dir, "marker.txt")
	if err := os.WriteFile(markerFile, []byte(marker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	planPath := matrixReadPlan(t, dir, srv.URL+"/profile/1")
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice",
		"--as", "bob", "--allow-writes", "--marker-file", markerFile,
		"--plan", planPath}, &stdout, &stderr)
	out := stdout.String()
	if code != 1 || !strings.Contains(out, "read-other | GET | CONFIRMED | object_read | true") {
		t.Fatalf("matrix private-value read exit=%d out=%s err=%s", code, out, stderr.String())
	}
	if !strings.Contains(out, "private value for field") {
		t.Fatalf("detail must name private-value proof:\n%s", out)
	}
	if strings.Contains(out, "alice@lab.local") || strings.Contains(out, marker) {
		t.Fatalf("raw private value or marker printed:\n%s", out)
	}
}

func TestAuthzMatrixReadPrivateValueDefendedAndNoProof(t *testing.T) {
	bobHits := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/profile/1", func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer alice-token-aaa":
			fmt.Fprint(w, `{"email":"alice@lab.local","latitude":37.406769}`)
		case "":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			bobHits++
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"forbidden"}`)
		}
	})
	mux.HandleFunc("/bare/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer alice-token-aaa" {
			bobHits++
		}
		fmt.Fprint(w, `{"id":"1","title":"hi"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	ids := writePrivateIdentities(t, dir)
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	markerFile := filepath.Join(dir, "marker.txt")
	if err := os.WriteFile(markerFile, []byte(marker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runMatrix := func(url string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice",
			"--as", "bob", "--allow-writes", "--marker-file", markerFile,
			"--plan", matrixReadPlan(t, dir, url)}, &stdout, &stderr)
		return code, stdout.String()
	}

	// Defended: bob refused, private values present in
	// owner baseline only -> NOT_CONFIRMED, exit 0.
	code, out := runMatrix(srv.URL + "/profile/1")
	if code != 0 || !strings.Contains(out, "read-other | GET | NOT_CONFIRMED") {
		t.Fatalf("defended matrix read exit=%d out=%s", code, out)
	}

	// No proof in owner baseline (no marker, no private
	// value): INCONCLUSIVE and bob is never sent cross
	// traffic for this check.
	before := bobHits
	code, out = runMatrix(srv.URL + "/bare/1")
	if code != 3 || !strings.Contains(out, "INCONCLUSIVE") ||
		!strings.Contains(out, "neither the canary marker nor any owner private value") {
		t.Fatalf("no-proof matrix read exit=%d out=%s", code, out)
	}
	if bobHits != before {
		t.Fatalf("cross traffic sent despite no-proof baseline: bobHits %d -> %d", before, bobHits)
	}
}
