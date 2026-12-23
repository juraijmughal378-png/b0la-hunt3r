package main

// Wave 14C: reflection/public control legs fail closed
// in replay and matrix read checks. A control leg that
// errors, 5xxs or is refused before it can echo used to
// leave an empty body that Judge read as a clean
// control, so a reportable CONFIRMED could stand on
// controls that never ran.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func TestWave14CControlLegOutcome(t *testing.T) {
	mk := func(status int, transport string) *replay.Result {
		return &replay.Result{TransportErr: transport,
			Exchange: models.Exchange{Status: status, ResponseBody: "body"}}
	}
	cases := []struct {
		name       string
		res        *replay.Result
		err        error
		reflection bool
		failed     bool
	}{
		{"errored leg", nil, errors.New("scope"), true, true},
		{"nil leg", nil, nil, false, true},
		{"transport error", mk(0, "connection refused"), nil, false, true},
		{"no status", mk(0, ""), nil, false, true},
		{"server error", mk(500, ""), nil, true, true},
		{"reflection refused 403", mk(403, ""), nil, true, true},
		{"reflection refused 401", mk(401, ""), nil, true, true},
		{"unauthenticated refused is clean", mk(401, ""), nil, false, false},
		{"reflection 404 clean", mk(404, ""), nil, true, false},
		{"unauthenticated redirect clean", mk(302, ""), nil, false, false},
		{"clean 200", mk(200, ""), nil, true, false},
	}
	for _, c := range cases {
		body, failed := controlLegOutcome(c.res, c.err, c.reflection)
		if failed != c.failed {
			t.Errorf("%s: failed=%v want %v", c.name, failed, c.failed)
		}
		if c.res != nil && body != "body" {
			t.Errorf("%s: body dropped: %q", c.name, body)
		}
	}
}

// wave14cLab serves alice's marker to any authenticated
// identity (the BOLA), 401 unauthenticated, and answers
// the negative-control path with negStatus.
func wave14cLab(t *testing.T, negStatus int) (*httptest.Server, string) {
	t.Helper()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/notes/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthenticated"}`)
			return
		}
		fmt.Fprintf(w, `{"id":"note-1","body":"%s"}`, marker)
	})
	mux.HandleFunc("/b0la-negative-control", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(negStatus)
		fmt.Fprint(w, `{"error":"control"}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, marker
}

func TestWave14CReplayFailedControlDowngrades(t *testing.T) {
	for _, negStatus := range []int{500, 403} {
		srv, marker := wave14cLab(t, negStatus)
		dir := t.TempDir()
		ids := writePrivateIdentities(t, dir)
		exportPath := filepath.Join(dir, "alice.json")
		if err := recorder.DumpExchanges([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1", Status: 200,
				ResponseBody: `{"id":"note-1","body":"` + marker + `"}`},
		}, exportPath); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"replay", "--identities", ids,
			"--owner", "alice", "--as", "bob", exportPath}, &stdout, &stderr)
		out := stdout.String()
		if code != 0 || !strings.Contains(out, "INCONCLUSIVE") ||
			!strings.Contains(out, "reportable findings: 0") ||
			!strings.Contains(out, "control could not be judged") {
			t.Fatalf("negStatus %d: exit=%d out=%s err=%s", negStatus, code, out, stderr.String())
		}
		if strings.Contains(out, marker) {
			t.Fatal("raw marker printed")
		}
	}
	// Clean control (404, no echo) still reports.
	srv, marker := wave14cLab(t, 404)
	dir := t.TempDir()
	ids := writePrivateIdentities(t, dir)
	exportPath := filepath.Join(dir, "alice.json")
	if err := recorder.DumpExchanges([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1", Status: 200,
			ResponseBody: `{"id":"note-1","body":"` + marker + `"}`},
	}, exportPath); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"replay", "--identities", ids,
		"--owner", "alice", "--as", "bob", exportPath}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stdout.String(), "reportable findings: 1") {
		t.Fatalf("clean control: exit=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}
}

func TestWave14CMatrixReadFailedControlDowngrades(t *testing.T) {
	srv, marker := wave14cLab(t, 500)
	dir := t.TempDir()
	ids := writePrivateIdentities(t, dir)
	markerFile := filepath.Join(dir, "marker.txt")
	if err := os.WriteFile(markerFile, []byte(marker+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan := map[string]any{"checks": []map[string]any{
		{"name": "read-other", "kind": "read", "read_url": srv.URL + "/notes/1"},
	}}
	raw, _ := json.Marshal(plan)
	planPath := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"authz-matrix", "--identities", ids, "--owner", "alice",
		"--as", "bob", "--allow-writes", "--marker-file", markerFile, "--plan", planPath},
		&stdout, &stderr)
	out := stdout.String()
	if code != 3 || !strings.Contains(out, "INCONCLUSIVE") ||
		!strings.Contains(out, "reportable findings: 0") {
		t.Fatalf("matrix failed control: exit=%d out=%s err=%s", code, out, stderr.String())
	}
	if strings.Contains(out, marker) {
		t.Fatal("raw marker printed")
	}
}
