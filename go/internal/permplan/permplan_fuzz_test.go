package permplan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzParseRequest: arbitrary JSON-ish input must never
// panic, and any plan it yields must satisfy the
// accounting invariant, canonical order, and the
// planning-only notice.
func FuzzParseRequest(f *testing.F) {
	f.Add([]byte(`{"operations":[{"method":"GET","path":"/notes/{id}"}],"identities":[{"label":"alice","privilege":10},{"label":"bob"}]}`))
	f.Add([]byte(`{"operations":[],"identities":[]}`))
	f.Add([]byte(`{"identities":[{"label":"alice","token":"x"}]}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(`{"operations":[{"method":"DELETE","path":"/a/{id}/delete"}],"identities":[{"label":"a","role":"admin"},{"label":"b","role":"anonymous"}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		plan, err := ParseAndBuild(raw)
		if err != nil {
			return
		}
		if err := plan.Verify(); err != nil {
			t.Fatalf("verify: %v", err)
		}
		if !strings.Contains(plan.Notice, "not a finding") {
			t.Fatalf("notice=%q", plan.Notice)
		}
		if _, err := json.Marshal(plan); err != nil {
			t.Fatalf("marshal: %v", err)
		}
		_ = RenderText(plan)
	})
}

// FuzzBuildShapes: arbitrary method/path/label shapes must
// never panic and must be deterministic (same input, same
// plan) whenever they build.
func FuzzBuildShapes(f *testing.F) {
	f.Add("GET", "/notes/{id}", "alice", "bob")
	f.Add("delete", "/a/:id/remove", "admin", "anonymous")
	f.Add("", "?", "Bearer x", "")
	f.Add("QUERY", "/v/{version}/search", "mystery", "alice")
	f.Fuzz(func(t *testing.T, method, path, a, b string) {
		req := Request{
			Operations: []models.Operation{{Method: method, Path: path}},
			Identities: []Identity{{Label: a, Privilege: Level(10)}, {Label: b}},
		}
		plan, err := BuildRequest(req)
		if err != nil {
			return
		}
		again, err := BuildRequest(req)
		if err != nil {
			t.Fatalf("second build errored: %v", err)
		}
		rawA, _ := json.Marshal(plan)
		rawB, _ := json.Marshal(again)
		if string(rawA) != string(rawB) {
			t.Fatal("non-deterministic plan")
		}
		if err := plan.Verify(); err != nil {
			t.Fatalf("verify: %v", err)
		}
		for _, row := range plan.Rows {
			if row.Owner == row.AccessedAs || len(row.ObjectRefs) == 0 {
				t.Fatalf("bad row %+v", row)
			}
		}
	})
}
