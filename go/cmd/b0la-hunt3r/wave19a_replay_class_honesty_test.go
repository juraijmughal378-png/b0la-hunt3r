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
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
)

// Wave 19A (2026-12-22) final hardening: the replay_cmd
// class-honesty gap noted in wave 8A. Wave 8A made
// matrix/action/write print and export a finding class
// only beside CONFIRMED (honestClass), but replay_cmd
// still cleared the class only beside NOT_CONFIRMED —
// so an INCONCLUSIVE replay exported the oracle's
// would-be class (object_read, or cache_leak after the
// cache control downgrade) in its --json-out rows,
// where a downstream reader sees a finding class
// beside a verdict that proved nothing.

func wave19aReplay(t *testing.T, srv *httptest.Server, marker string, paths ...string) (int, string, []matrixRow, string) {
	t.Helper()
	dir := t.TempDir()
	identitiesPath := filepath.Join(dir, "identities.yaml")
	if err := os.WriteFile(identitiesPath, []byte(
		"identities:\n  - label: alice\n    auth_headers:\n      Authorization: \"Bearer alice-token\"\n"+
			"  - label: bob\n    auth_headers:\n      Authorization: \"Bearer bob-token\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	exchanges := make([]models.Exchange, 0, len(paths))
	for _, p := range paths {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p, Status: 200,
			ResponseBody: `{"id":"note-1","body":"` + marker + `"}`,
		})
	}
	exportPath := filepath.Join(dir, "alice.json")
	if err := recorder.DumpExchanges(exchanges, exportPath); err != nil {
		t.Fatal(err)
	}
	jsonOut := filepath.Join(dir, "replay.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"replay", "--identities", identitiesPath,
		"--owner", "alice", "--as", "bob", "--json-out", jsonOut, exportPath},
		&stdout, &stderr)
	raw, err := os.ReadFile(jsonOut)
	if err != nil {
		t.Fatalf("json-out unreadable: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	var rows []matrixRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	return code, stdout.String(), rows, string(raw)
}

func wave19aMarker(t *testing.T) string {
	t.Helper()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	return marker
}

// Confirmed on the first replay, refused on the second
// clean run: ConfirmTwice downgrades to INCONCLUSIVE
// but keeps the would-be object_read class internally.
// The exported row must not carry it.
func TestWave19AReplayFlakyInconclusiveNoClass(t *testing.T) {
	marker := wave19aMarker(t)
	var bobHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer bob-token" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthenticated"}`)
			return
		}
		if bobHits.Add(1) > 1 {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"forbidden"}`)
			return
		}
		fmt.Fprintf(w, `{"id":"note-1","body":%q}`, marker)
	}))
	defer srv.Close()

	code, out, rows, raw := wave19aReplay(t, srv, marker, "/notes/1")
	if code != 0 || !strings.Contains(out, "INCONCLUSIVE GET") ||
		!strings.Contains(out, "reportable findings: 0  inconclusive: 1") {
		t.Fatalf("exit=%d stdout=%s", code, out)
	}
	if strings.Contains(out, "object_read") || strings.Contains(raw, "object_read") {
		t.Fatalf("inconclusive replay leaks object_read class\nstdout:\n%s\njson:\n%s", out, raw)
	}
	if len(rows) != 1 || rows[0].Verdict != "INCONCLUSIVE" || rows[0].Class != "" ||
		rows[0].Reportable || rows[0].Candidate {
		t.Fatalf("rows = %+v, want one INCONCLUSIVE row, no class/reportable/candidate", rows)
	}
}

// Both plain replays confirm and the controls are
// clean, but the cache-busted fresh leg is refused:
// ClassifyCache downgrades to INCONCLUSIVE and stamps
// class cache_leak. That label is a hypothesis about
// why the proof failed, not a finding class, and must
// not be exported beside INCONCLUSIVE either.
func TestWave19AReplayCacheLeakInconclusiveNoClass(t *testing.T) {
	marker := wave19aMarker(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != "/notes/1":
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"not found"}`)
		case r.Header.Get("Authorization") == "":
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthenticated"}`)
		case r.URL.Query().Has("b0la_cache_buster"):
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"forbidden"}`)
		default:
			fmt.Fprintf(w, `{"id":"note-1","body":%q}`, marker)
		}
	}))
	defer srv.Close()

	code, out, rows, raw := wave19aReplay(t, srv, marker, "/notes/1")
	if code != 0 || !strings.Contains(out, "INCONCLUSIVE GET") ||
		!strings.Contains(out, "reportable findings: 0  inconclusive: 1") {
		t.Fatalf("exit=%d stdout=%s", code, out)
	}
	for _, class := range []string{"object_read", "cache_leak"} {
		if strings.Contains(out, class) || strings.Contains(raw, class) {
			t.Fatalf("cache-downgraded replay leaks %s class\nstdout:\n%s\njson:\n%s", class, out, raw)
		}
	}
	if len(rows) != 1 || rows[0].Verdict != "INCONCLUSIVE" || rows[0].Class != "" ||
		rows[0].Reportable || rows[0].Candidate {
		t.Fatalf("rows = %+v, want one INCONCLUSIVE row, no class/reportable/candidate", rows)
	}
}

// Positive/negative controls: a reportable CONFIRMED
// replay keeps its object_read class, and a defended
// NOT_CONFIRMED replay exports none — the fix must
// gate on the verdict, not blanket-clear the class.
func TestWave19AReplayConfirmedKeepsClassNotConfirmedNone(t *testing.T) {
	marker := wave19aMarker(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/vuln/notes/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthenticated"}`)
			return
		}
		fmt.Fprintf(w, `{"id":"note-1","body":%q}`, marker)
	})
	mux.HandleFunc("/safe/notes/1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer alice-token" {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"forbidden"}`)
			return
		}
		fmt.Fprintf(w, `{"id":"note-1","body":%q}`, marker)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	code, out, rows, _ := wave19aReplay(t, srv, marker, "/vuln/notes/1", "/safe/notes/1")
	if code != 1 || !strings.Contains(out, "reportable findings: 1") {
		t.Fatalf("exit=%d stdout=%s", code, out)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %+v, want 2", rows)
	}
	if rows[0].Verdict != "CONFIRMED" || rows[0].Class != "object_read" ||
		!rows[0].Reportable || rows[0].Candidate {
		t.Fatalf("confirmed row = %+v, want CONFIRMED object_read reportable", rows[0])
	}
	if rows[1].Verdict != "NOT_CONFIRMED" || rows[1].Class != "" ||
		rows[1].Reportable || rows[1].Candidate {
		t.Fatalf("defended row = %+v, want NOT_CONFIRMED with no class/reportable/candidate", rows[1])
	}
}
