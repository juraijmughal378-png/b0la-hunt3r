package sarif

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 11 fuzz target (2026-12-10): sarif had no fuzz
// target. Invariants: BuildLog over arbitrary URL text
// never panics; a planted token-shaped path segment (and
// the same token riding in the query) never appears in
// the marshalled log — artifact URI and logical location
// go through models.RedactURL/RedactPath (wave 9); the
// output is valid JSON, deterministic across builds, and
// every level is one of error/warning/note. SignalInput
// subjects are caller-normalised by contract (signals
// subjects are already redacted templates), so the canary
// is planted only where this package owns redaction: the
// verdict/finding URLs.
func FuzzBuildLogNeverLeaksTokenSegment(f *testing.F) {
	f.Add("api/things", 0, 200)
	f.Add("", 1, 401)
	f.Add("%zz", 2, 500)
	f.Add("a/b?x=1#frag", 3, 404)
	const planted = "Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789"
	methods := []string{"GET", "POST", "PUT", "DELETE"}
	f.Fuzz(func(t *testing.T, segment string, pick, status int) {
		if len(segment) > 256 {
			segment = segment[:256]
		}
		segment = strings.ReplaceAll(segment, planted, "x")
		url := "https://api.example.test/" + segment + "/" + planted +
			"/confirm?session=" + planted
		method := methods[((pick%len(methods))+len(methods))%len(methods)]
		verdict := "inconclusive"
		if pick%2 == 0 {
			verdict = "policy_violation"
		}
		flagged := []FlaggedVerdict{{
			Verdict: models.AccessVerdict{
				IdentityLabel: "alice", ObjectID: "1043",
				Expected: "denied", Verdict: verdict, Detail: "fuzz",
			},
			Method: method, URL: url, Status: status,
		}}
		declared := false
		findings := []models.ExposureFinding{{
			Method: method, Operation: "GET /api/things/{id}",
			FieldPath: "data.secret", Kind: "sensitive_field",
			Declared: &declared, Identities: []string{"alice"},
			Occurrences: 1, URL: url,
		}}
		first, err := BuildLog(flagged, findings).Marshal()
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		second, err := BuildLog(flagged, findings).Marshal()
		if err != nil {
			t.Fatalf("marshal again: %v", err)
		}
		if string(first) != string(second) {
			t.Fatal("BuildLog not deterministic")
		}
		if strings.Contains(string(first), planted) {
			t.Fatalf("planted token leaked into SARIF log:\n%s", first)
		}
		var decoded Log
		if err := json.Unmarshal(first, &decoded); err != nil {
			t.Fatalf("log is not valid JSON: %v", err)
		}
		if len(decoded.Runs) != 1 || len(decoded.Runs[0].Results) != 2 {
			t.Fatalf("runs/results = %+v, want 1 run with 2 results", decoded.Runs)
		}
		for _, result := range decoded.Runs[0].Results {
			switch result.Level {
			case "error", "warning", "note":
			default:
				t.Fatalf("level %q outside error/warning/note", result.Level)
			}
			if result.Fingerprints["b0la/v1"] == "" {
				t.Fatalf("result %s has no fingerprint", result.RuleID)
			}
		}
	})
}

// Empty inputs render an empty (non-null) results
// array. Hoisted out of the fuzz body (lane X,
// 2026-12-25): it does not depend on the fuzz input,
// and re-marshalling it per exec was a third of the
// seed-baseline cost.
func TestBuildLogEmptyResultsArray(t *testing.T) {
	empty, err := BuildLog(nil, nil).Marshal()
	if err != nil {
		t.Fatalf("marshal empty: %v", err)
	}
	if !strings.Contains(string(empty), `"results": []`) {
		t.Fatalf("empty log results not []:\n%s", empty)
	}
}
