package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

func TestDeleteLiveCommandModes(t *testing.T) {
	// Default is the vulnerable shape: confirmed,
	// reportable, reproduced twice, cleaned up.
	code, out, _ := runCLI("delete-live")
	if code != 0 || !strings.Contains(out, "mode=vulnerable") ||
		!strings.Contains(out, "CONFIRMED") ||
		!strings.Contains(out, "class=object_delete") ||
		!strings.Contains(out, "reportable=true") ||
		!strings.Contains(out, "reproductions=2") ||
		!strings.Contains(out, "cleanup_verified=true") ||
		!strings.Contains(out, "controlled local lab") {
		t.Fatalf("vulnerable exit=%d out=%s", code, out)
	}
	// Defended shapes never earn a class or a
	// confirmation, even when the status lies (204).
	for _, mode := range []string{"defended", "defended_not_found", "lying_204_noop", "soft_200_error"} {
		code, out, _ = runCLI("delete-live", "--mode", mode)
		if code != 0 || !strings.Contains(out, "NOT_CONFIRMED") ||
			strings.Contains(out, " CONFIRMED") ||
			!strings.Contains(out, "class=-") ||
			!strings.Contains(out, "reportable=false") {
			t.Fatalf("%s exit=%d out=%s", mode, code, out)
		}
	}
	// Partial/ambiguous shapes stay inconclusive.
	for _, mode := range []string{"shared", "public", "partial_flaky",
		"partial_async_202", "partial_rate_limited", "partial_session_expired"} {
		code, out, _ = runCLI("delete-live", "--mode", mode)
		if code != 0 || !strings.Contains(out, "INCONCLUSIVE") ||
			strings.Contains(out, " CONFIRMED") ||
			!strings.Contains(out, "reportable=false") {
			t.Fatalf("%s exit=%d out=%s", mode, code, out)
		}
	}
	// Shared/public downgrades send no attacker delete.
	code, out, _ = runCLI("delete-live", "--mode", "shared")
	if code != 0 || !strings.Contains(out, "cross_delete_attempts=0") {
		t.Fatalf("shared exit=%d out=%s", code, out)
	}
}

func TestDeleteLiveListModesAndAll(t *testing.T) {
	// --list-modes is exactly the DeleteLabModes
	// enumeration, in order.
	code, out, _ := runCLI("delete-live", "--list-modes")
	if code != 0 {
		t.Fatalf("list-modes exit=%d out=%s", code, out)
	}
	lines := strings.Fields(out)
	modes := stateverify.DeleteLabModes()
	if len(lines) != len(modes) {
		t.Fatalf("list-modes lines=%d, want %d (%s)", len(lines), len(modes), out)
	}
	for i, m := range modes {
		if lines[i] != string(m) {
			t.Fatalf("list-modes[%d]=%s, want %s", i, lines[i], m)
		}
	}
	code, out, _ = runCLI("delete-live", "--list-modes", "--json")
	var names []string
	if code != 0 || json.Unmarshal([]byte(out), &names) != nil ||
		len(names) != len(modes) || names[0] != string(modes[0]) {
		t.Fatalf("list-modes json exit=%d out=%s", code, out)
	}
	// --all runs every enumerated mode once.
	code, out, _ = runCLI("delete-live", "--all", "--json")
	var views []deleteLiveView
	if code != 0 || json.Unmarshal([]byte(out), &views) != nil {
		t.Fatalf("all json exit=%d out=%s", code, out)
	}
	if len(views) != len(modes) {
		t.Fatalf("all views=%d, want %d", len(views), len(modes))
	}
	for i, v := range views {
		if v.Mode != string(modes[i]) || !v.CleanupVerified ||
			v.ObjectsRemaining != 0 || v.MarkerHash == "" {
			t.Fatalf("all[%d]=%+v, want mode %s cleaned up", i, v, modes[i])
		}
		if strings.Contains(v.Reason, "b0la-canary-") {
			t.Fatalf("all[%d] reason leaks raw marker: %s", i, v.Reason)
		}
	}
}

func TestDeleteLiveJSONAndFlagHandling(t *testing.T) {
	code, out, _ := runCLI("delete-live", "--mode", "vulnerable_gone_410", "--json")
	var view deleteLiveView
	if code != 0 || json.Unmarshal([]byte(out), &view) != nil {
		t.Fatalf("json exit=%d out=%s", code, out)
	}
	if view.Verdict != "CONFIRMED" || view.Class != "object_delete" ||
		!view.Reportable || view.Reproductions != 2 || len(view.Runs) != 2 ||
		view.Runs[0].PostStatus != 410 || !view.Controls.OwnerDeleteOK {
		t.Fatalf("json view=%+v", view)
	}
	if strings.Contains(out, "b0la-canary-") {
		t.Fatalf("json leaks raw marker: %s", out)
	}
	// Unknown mode: exit 2, valid set listed, supplied
	// value withheld.
	code, _, errOut := runCLI("delete-live", "--mode", "should-not-echo")
	if code != 2 || strings.Contains(errOut, "should-not-echo") ||
		!strings.Contains(errOut, "vulnerable") ||
		!strings.Contains(errOut, "partial_session_expired") {
		t.Fatalf("bad mode exit=%d err=%s", code, errOut)
	}
	for _, argv := range [][]string{
		{"delete-live", "--bogus=should-not-echo"},
		{"delete-live", "--mode"},
		{"delete-live", "--mode", "--json"},
		{"delete-live", "--mode", "vulnerable", "--all"},
		{"delete-live", "--list-modes", "--all"},
		{"delete-live", "--list-modes", "--mode", "vulnerable"},
		{"delete-live", "--json", "--json"},
		{"delete-live", "vulnerable"},
	} {
		code, _, errOut := runCLI(argv...)
		if code != 2 || strings.Contains(errOut, "should-not-echo") {
			t.Fatalf("runCLI(%v) exit=%d err=%s, want 2 without echo", argv, code, errOut)
		}
	}
}
