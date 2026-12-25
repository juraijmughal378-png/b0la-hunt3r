package main

// End-to-end lab proof pinning at the cmd dispatch
// layer (wave 5 lane AD, 2026-12-25). The internal
// packages already pin engine verdicts exactly
// (gqllab bound-review per-path table, stateverify
// delete-gates all-modes table), but the operator-
// visible cmd output was only substring-checked:
// gql-live partial merely had to contain "node", and
// delete-live --all never had its per-mode verdict,
// class or reportable flag asserted. A cmd-layer
// regression (verdict mis-mapping, a class printed
// beside NOT_CONFIRMED, a partial-mode path flipping)
// would have shipped green. This test drives both
// built-in loopback labs through runCLI exactly as an
// operator runs them and pins every verdict.
//
// Scope honesty: these are self-built loopback labs
// with owned fixture accounts. They prove engine
// judging of GraphQL/DELETE shapes, not any
// third-party product; real DVGA and the real
// Autorize benchmark remain unrun.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

// gqlLabPathOrder is the exact operator-visible path
// order of gql-live text output: 14 read paths, then
// the delete and update mutation legs.
var gqlLabPathOrder = []string{
	"document", "node", "viewer.documents", "nodes",
	"alias.node", "batch.node", "document.fragment",
	"document.literal", "documents.connection",
	"alias.document", "node.directive", "batch.alias.node",
	"search.documents", "search.wildcard",
	"deleteDocument", "updateDocument",
}

func gqlLabWantClass(path string) string {
	switch path {
	case "deleteDocument":
		return "object_delete"
	case "updateDocument":
		return "state_transition"
	default:
		return "object_read"
	}
}

// parseGQLLiveText extracts path -> {verdict, class,
// reportable} from gql-live text output, preserving
// the printed order. Timing fields are machine-local
// and deliberately not parsed.
func parseGQLLiveText(t *testing.T, out string) ([]string, map[string][3]string) {
	t.Helper()
	var order []string
	got := map[string][3]string{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || !strings.HasPrefix(fields[2], "class=") ||
			!strings.HasPrefix(fields[3], "reportable=") {
			continue
		}
		path := fields[0]
		if _, dup := got[path]; dup {
			t.Fatalf("gql-live printed path %q twice:\n%s", path, out)
		}
		order = append(order, path)
		got[path] = [3]string{
			fields[1],
			strings.TrimPrefix(fields[2], "class="),
			strings.TrimPrefix(fields[3], "reportable="),
		}
	}
	return order, got
}

func TestLabProofsEndToEndLaneAD20261225(t *testing.T) {
	// Partial mode: the document resolver is fixed but
	// the node-family, search and mutation legs were
	// forgotten — exactly these 9 confirm, the other 7
	// must stay NOT_CONFIRMED with no class.
	partialConfirmed := map[string]bool{
		"node": true, "alias.node": true, "batch.node": true,
		"node.directive": true, "batch.alias.node": true,
		"search.documents": true, "search.wildcard": true,
		"deleteDocument": true, "updateDocument": true,
	}
	for _, mode := range []string{"vulnerable", "defended", "partial"} {
		code, out, errOut := runCLI("gql-live", "--mode", mode)
		if code != 0 {
			t.Fatalf("gql-live %s exit=%d stderr=%s out=%s", mode, code, errOut, out)
		}
		if strings.Contains(out, "b0la-canary-") {
			t.Fatalf("gql-live %s leaks raw marker:\n%s", mode, out)
		}
		order, got := parseGQLLiveText(t, out)
		if len(order) != len(gqlLabPathOrder) {
			t.Fatalf("gql-live %s printed %d paths, want %d:\n%s",
				mode, len(order), len(gqlLabPathOrder), out)
		}
		for i, path := range gqlLabPathOrder {
			if order[i] != path {
				t.Fatalf("gql-live %s path[%d]=%q, want %q:\n%s",
					mode, i, order[i], path, out)
			}
			wantConfirmed := mode == "vulnerable" ||
				(mode == "partial" && partialConfirmed[path])
			want := [3]string{"NOT_CONFIRMED", "-", "false"}
			if wantConfirmed {
				want = [3]string{"CONFIRMED", gqlLabWantClass(path), "true"}
			}
			if got[path] != want {
				t.Errorf("gql-live %s %s = %v, want %v", mode, path, got[path], want)
			}
		}
	}

	// delete-live --all through the cmd JSON view:
	// every enumerated mode's verdict, class and
	// reportable flag pinned. Only the four vulnerable
	// removal shapes confirm; defended shapes (even the
	// lying 204) are NOT_CONFIRMED; shared/public and
	// every partial shape stay INCONCLUSIVE and
	// non-reportable. A new lab mode fails the length
	// check until its expected verdict is reviewed here.
	wantDelete := map[string]struct {
		verdict       string
		class         string
		reportable    bool
		reproductions int
		runs          int
		attempts      int
	}{
		"vulnerable":                 {"CONFIRMED", "object_delete", true, 2, 2, 2},
		"vulnerable_soft_delete":     {"CONFIRMED", "object_delete", true, 2, 2, 2},
		"vulnerable_gone_410":        {"CONFIRMED", "object_delete", true, 2, 2, 2},
		"vulnerable_async_completed": {"CONFIRMED", "object_delete", true, 2, 2, 2},
		"defended":                   {"NOT_CONFIRMED", "-", false, 0, 2, 2},
		"defended_not_found":         {"NOT_CONFIRMED", "-", false, 0, 2, 2},
		"soft_200_error":             {"NOT_CONFIRMED", "-", false, 0, 2, 2},
		"lying_204_noop":             {"NOT_CONFIRMED", "-", false, 0, 2, 2},
		"shared":                     {"INCONCLUSIVE", "-", false, 0, 1, 0},
		"public":                     {"INCONCLUSIVE", "-", false, 0, 1, 0},
		"partial_flaky":              {"INCONCLUSIVE", "-", false, 1, 2, 2},
		"partial_async_202":          {"INCONCLUSIVE", "-", false, 0, 2, 2},
		"partial_access_loss":        {"INCONCLUSIVE", "-", false, 0, 2, 2},
		"partial_strip":              {"INCONCLUSIVE", "-", false, 0, 2, 2},
		"partial_resurrected":        {"INCONCLUSIVE", "-", false, 0, 2, 2},
		"partial_delayed_async":      {"INCONCLUSIVE", "-", false, 0, 2, 2},
		"partial_rate_limited":       {"INCONCLUSIVE", "-", false, 0, 2, 2},
		"partial_session_expired":    {"INCONCLUSIVE", "-", false, 0, 2, 2},
	}
	modes := stateverify.DeleteLabModes()
	if len(wantDelete) != len(modes) {
		t.Fatalf("table has %d modes, lab has %d; review the new mode before extending",
			len(wantDelete), len(modes))
	}
	code, out, errOut := runCLI("delete-live", "--all", "--json")
	if code != 0 {
		t.Fatalf("delete-live --all exit=%d stderr=%s out=%s", code, errOut, out)
	}
	if strings.Contains(out, "b0la-canary-") {
		t.Fatalf("delete-live --all leaks raw marker:\n%s", out)
	}
	var views []deleteLiveView
	if err := json.Unmarshal([]byte(out), &views); err != nil {
		t.Fatalf("decode delete-live --all JSON: %v\n%s", err, out)
	}
	if len(views) != len(modes) {
		t.Fatalf("delete-live --all views=%d, want %d", len(views), len(modes))
	}
	for i, v := range views {
		if v.Mode != string(modes[i]) {
			t.Fatalf("delete-live --all[%d] mode=%q, want %q", i, v.Mode, modes[i])
		}
		want, ok := wantDelete[v.Mode]
		if !ok {
			t.Fatalf("delete-live --all mode %q missing from expected table", v.Mode)
		}
		if v.Verdict != want.verdict || v.Class != want.class ||
			v.Reportable != want.reportable ||
			v.Reproductions != want.reproductions ||
			len(v.Runs) != want.runs ||
			v.CrossDeleteAttempts != want.attempts {
			t.Errorf("delete-live %s = verdict=%s class=%s reportable=%v reproductions=%d runs=%d attempts=%d, want %+v (reason: %s)",
				v.Mode, v.Verdict, v.Class, v.Reportable, v.Reproductions,
				len(v.Runs), v.CrossDeleteAttempts, want, v.Reason)
		}
		if !v.CleanupVerified || v.ObjectsRemaining != 0 {
			t.Errorf("delete-live %s cleanup_verified=%v objects_remaining=%d, want true/0",
				v.Mode, v.CleanupVerified, v.ObjectsRemaining)
		}
	}
}
