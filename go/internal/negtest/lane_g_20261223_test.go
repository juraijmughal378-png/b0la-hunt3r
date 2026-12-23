package negtest

// Lane G adversarial review 2026-12-23 regression tests.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func laneGBase() Finding {
	return Finding{Method: "GET", URLTemplate: "/api/orders/{id}", ObjectID: "ord-1",
		Owner: "alice", Attacker: "bob"}
}

// A 401 on the authenticated cross-identity leg means the
// attacker credential was rejected, not that authorization
// held; accepting it as "enforced" passes vacuously with an
// expired attacker token.
func TestLaneGEnforced401Rejected(t *testing.T) {
	f := laneGBase()
	f.EnforcedStatuses = []int{401, 403}
	if _, err := Generate([]Finding{f}, Options{}); err == nil {
		t.Fatal("enforced 401 accepted for cross-identity leg")
	}
	// Unauthenticated 401 stays legal.
	f.EnforcedStatuses = []int{403}
	f.UnauthenticatedStatuses = []int{401}
	if _, err := Generate([]Finding{f}, Options{}); err != nil {
		t.Fatalf("unauthenticated 401 must stay legal: %v", err)
	}
}

// Two GraphQL operations on one endpoint differ only in body:
// distinct cases, not duplicates. An exact re-supply (even
// under a different explicit id) is still a duplicate.
func TestLaneGGraphQLDistinctBodiesNotDuplicates(t *testing.T) {
	a := laneGBase()
	a.ID, a.Method, a.URLTemplate, a.ObjectID = "gql-a", "POST", "/graphql", ""
	a.RequestBody = `{"query":"{ order(id:1) { note } }"}`
	b := a
	b.ID = "gql-b"
	b.RequestBody = `{"query":"{ invoice(id:1) { note } }"}`
	if _, err := Generate([]Finding{a, b}, Options{}); err != nil {
		t.Fatalf("distinct GraphQL bodies rejected: %v", err)
	}
	b.RequestBody = a.RequestBody
	if _, err := Generate([]Finding{a, b}, Options{}); err == nil {
		t.Fatal("exact duplicate under a second id accepted")
	}
}

// Prose first must not shield a real bearer value later in
// the same descriptor field.
func TestLaneGSecondBearerValueRefused(t *testing.T) {
	f := laneGBase()
	f.RequestBody = "Bearer authentication is required; captured: Bearer " +
		"tok3n." + strings.Repeat("aB3.", 5)
	_, err := Generate([]Finding{f}, Options{})
	if err == nil {
		t.Fatal("second bearer value in request body accepted")
	}
	if strings.Contains(err.Error(), "tok3n") {
		t.Fatalf("refusal echoed the secret: %v", err)
	}
}

func laneGRunGenerated(t *testing.T, suite Suite, baseURL string, env []string) (string, error) {
	t.Helper()
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goBin); err != nil {
		var lookErr error
		goBin, lookErr = exec.LookPath("go")
		if lookErr != nil {
			t.Skip("no go toolchain available")
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"),
		[]byte("module example.com/negtestgen\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, GoTestFilename), []byte(suite.GoTest), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, goBin, "test", "-vet=off", "-run",
		"TestNegativeAuthorization", "-count=1", "-v", ".")
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"GOPROXY=off", "GOFLAGS=-mod=mod", DefaultBaseURLEnv + "=" + baseURL}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func laneGEnv(canary string) []string {
	return []string{
		"BOLA_NEGTEST_TOKEN_ALICE=" + runOwnerToken,
		"BOLA_NEGTEST_TOKEN_BOB=" + runAttackToken,
		"BOLA_NEGTEST_CANARY_GET_API_ORDERS_ID=" + canary,
		"BOLA_NEGTEST_CANARY_DELETE_API_ORDERS_ID=" + canary,
	}
}

// Stateful DELETE: the owner leg destroys the seed. With the
// old owner-first order a vulnerable server passed (owner
// deleted, attacker then got 404). Negatives-first must fail
// the vulnerable server and pass the defended one.
func TestLaneGGeneratedDeleteOrderStateful(t *testing.T) {
	f := laneGBase()
	f.Method = "DELETE"
	f.OwnerStatuses = []int{204}
	suite := mustGenerate(t, []Finding{f}, Options{})

	server := func(vulnerable bool) *httptest.Server {
		var deleted atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if deleted.Load() {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			switch r.Header.Get("Authorization") {
			case "Bearer " + runOwnerToken:
				deleted.Store(true)
				w.WriteHeader(http.StatusNoContent)
			case "Bearer " + runAttackToken:
				if vulnerable {
					deleted.Store(true)
					w.WriteHeader(http.StatusNoContent)
				} else {
					w.WriteHeader(http.StatusNotFound)
				}
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	out, err := laneGRunGenerated(t, suite, server(false).URL, laneGEnv(runCanary))
	if err != nil {
		t.Fatalf("defended DELETE server must pass: %v\n%s", err, out)
	}
	out, err = laneGRunGenerated(t, suite, server(true).URL, laneGEnv(runCanary))
	if err == nil {
		t.Fatalf("vulnerable DELETE server PASSED (owner-first vacuous pass):\n%s", out)
	}
	if !strings.Contains(out, "cross-identity") {
		t.Errorf("vulnerable DELETE run should name cross-identity:\n%s", out)
	}
}

// Canary leak after >1 MiB of padding under an enforced
// status, owner GET without the canary, and a too-short
// canary must all fail the generated Go suite.
func TestLaneGGeneratedCanaryGuards(t *testing.T) {
	suite := mustGenerate(t, []Finding{laneGBase()}, Options{})

	padded := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer " + runOwnerToken:
			fmt.Fprintf(w, `{"note":%q}`, runCanary)
		case "Bearer " + runAttackToken:
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, strings.Repeat("x", (1<<20)+1024))
			fmt.Fprint(w, runCanary)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(padded.Close)
	out, err := laneGRunGenerated(t, suite, padded.URL, laneGEnv(runCanary))
	if err == nil || !strings.Contains(out, "leaked the owner canary") {
		t.Fatalf("padded canary leak past 1 MiB not caught: err=%v\n%s", err, out)
	}

	noCanary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer " + runOwnerToken:
			fmt.Fprint(w, `{"id":"ord-1"}`)
		case "Bearer " + runAttackToken:
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(noCanary.Close)
	out, err = laneGRunGenerated(t, suite, noCanary.URL, laneGEnv(runCanary))
	if err == nil || !strings.Contains(out, "does not contain the canary") {
		t.Fatalf("owner GET without canary not caught: err=%v\n%s", err, out)
	}

	out, err = laneGRunGenerated(t, suite, noCanary.URL, laneGEnv("short"))
	if err == nil || !strings.Contains(out, "shorter than 8 bytes") {
		t.Fatalf("short canary not refused: err=%v\n%s", err, out)
	}
}

// Shell artefact carries the same DELETE ordering and
// owner-canary guards (string-level; execution is covered by
// TestGeneratedShellScriptRuns).
func TestLaneGShellDeleteOrderAndCanaryGuards(t *testing.T) {
	f := laneGBase()
	f.Method = "DELETE"
	f.OwnerStatuses = []int{204}
	s := mustGenerate(t, []Finding{f, laneGBase()}, Options{})
	for _, want := range []string{
		`if [ "$_method" = "DELETE" ]`,
		"neg_expect_canary_present",
		`[ "${#_canary}" -lt 8 ]`,
	} {
		if !strings.Contains(s.ShellScript, want) {
			t.Errorf("shell script missing %q", want)
		}
	}
	// DELETE sorts after GET so a shared seed survives the
	// read case.
	if s.Cases[0].Method != "GET" || s.Cases[1].Method != "DELETE" {
		t.Errorf("case order = %s, %s; want GET, DELETE", s.Cases[0].Method, s.Cases[1].Method)
	}
}
