package permplan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 (wave AH, second pass): Verify must
// reject hand-edited plans BuildRequest could never emit,
// credential-shaped methods must not be echoed, and common
// mutating GET action verbs must not plan as reads.

func TestReview28VerifyRejectsImpossibleRowsAndOrphans(t *testing.T) {
	aliceBob := []Identity{
		{Label: "alice", Privilege: Level(10)},
		{Label: "bob", Privilege: Level(10)},
	}
	genuine := mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{id}"}},
		Identities: aliceBob,
		ObjectRefs: []ObjectRef{{Method: "GET", Path: "/ghost/{id}", Location: "query", Name: "note_id"}},
	})
	if err := genuine.Verify(); err != nil {
		t.Fatalf("positive control: genuine plan does not verify: %v", err)
	}
	if len(genuine.OrphanObjectRefs) != 1 {
		t.Fatalf("positive control: orphans = %+v", genuine.OrphanObjectRefs)
	}

	tampers := map[string]func(*Plan){
		"anonymous owner": func(p *Plan) {
			row := &p.Rows[0] // alice -> bob, canonical first
			row.Owner = "anonymous"
			row.OwnerLevel = Level(0)
			row.Relation = RelationHigher
			row.Expectation = ExpectAllowed
			row.Priority, row.Tier = 25, "P4"
			row.ID = rowID(*row)
			p.Summary.ByRelation = map[string]int{RelationEqual: 1, RelationHigher: 1}
			p.Summary.ByTier = map[string]int{"P3": 1, "P4": 1}
		},
		"priority not derived": func(p *Plan) {
			row := &p.Rows[0]
			row.Priority, row.Tier = 0, "P4"
			p.Summary.ByTier = map[string]int{"P3": 1, "P4": 1}
		},
		"path ref names no parameter": func(p *Plan) {
			row := &p.Rows[0]
			row.ObjectRefs = []Ref{{Location: LocationPath, Name: "other_id"}}
			row.ID = rowID(*row)
		},
		"inferred non-path ref": func(p *Plan) {
			row := &p.Rows[0]
			row.ObjectRefs = []Ref{{Location: LocationQuery, Name: "note_id", Inferred: true}}
			row.ID = rowID(*row)
		},
		"credential orphan ref": func(p *Plan) {
			p.OrphanObjectRefs[0].Name = "access_token"
		},
		"unknown-location orphan ref": func(p *Plan) {
			p.OrphanObjectRefs[0].Location = "vault"
		},
		"unknown untestable reason": func(p *Plan) {
			p.Untestable = append(p.Untestable, Untestable{
				Method: "GET", Path: "/x/{id}", Reason: "bogus_reason", Detail: "x",
			})
			p.Summary.Untestable++
			p.Summary.Operations++
		},
		"invalid unknown-privilege label": func(p *Plan) {
			p.UnknownPrivilege = []string{"not a label"}
			p.Summary.UnknownPrivilege = 1
		},
	}
	for name, tamper := range tampers {
		plan := genuine
		plan.Rows = append([]Row{}, genuine.Rows...)
		for i := range plan.Rows {
			plan.Rows[i].ObjectRefs = append([]Ref{}, genuine.Rows[i].ObjectRefs...)
		}
		plan.Untestable = append([]Untestable{}, genuine.Untestable...)
		plan.OrphanObjectRefs = append([]ObjectRef{}, genuine.OrphanObjectRefs...)
		plan.Summary.ByClass = map[string]int{ClassRead: 2}
		plan.Summary.ByRelation = map[string]int{RelationEqual: 2}
		plan.Summary.ByTier = map[string]int{"P3": 2}
		tamper(&plan)
		if err := plan.Verify(); err == nil {
			t.Errorf("%s: Verify accepted a plan BuildRequest could never emit", name)
		}
	}
}

func TestReview28CredentialShapedMethodAndSegmentNotEchoed(t *testing.T) {
	// Assembled at runtime so no credential-shaped string
	// sits in the repository.
	assembled := "ghp_" + strings.Repeat("x", 20)
	ids2 := []Identity{
		{Label: "alice", Privilege: Level(10)},
		{Label: "bob", Privilege: Level(10)},
	}
	plan := mustBuild(t, Request{
		Operations: []models.Operation{
			{Method: assembled, Path: "/notes/{id}"},
			{Method: "GET", Path: "/files/x" + assembled + "/{id}"},
			{Method: "PROPFIND", Path: "/notes/{id}"},
		},
		Identities: ids2,
	})
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(raw)), assembled) ||
		strings.Contains(strings.ToLower(RenderText(plan)), assembled) {
		t.Fatalf("credential-shaped value echoed into plan: %s", raw)
	}
	// Positive control: an ordinary unsupported method is
	// still stated by name as untestable.
	found := false
	for _, u := range plan.Untestable {
		if u.Method == "PROPFIND" && u.Reason == ReasonUnsupportedMethod {
			found = true
		}
	}
	if !found {
		t.Fatalf("positive control: PROPFIND not stated untestable: %+v", plan.Untestable)
	}
	// A label merely containing the provider prefix is not
	// a label either; an ordinary label still builds.
	if _, err := BuildRequest(Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{id}"}},
		Identities: []Identity{{Label: "x" + assembled}, {Label: "bob", Privilege: Level(10)}},
	}); err == nil {
		t.Errorf("credential-shaped identity label accepted")
	}
	if _, err := BuildRequest(Request{
		Operations: []models.Operation{{Method: "GET", Path: "/task-force/{id}"}},
		Identities: []Identity{{Label: "secretary", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}},
	}); err != nil {
		t.Errorf("positive control: ordinary label/path rejected: %v", err)
	}
}

func TestReview28MutatingActionVerbsPlanAsWrite(t *testing.T) {
	ids2 := []Identity{
		{Label: "alice", Privilege: Level(10)},
		{Label: "bob", Privilege: Level(10)},
	}
	for _, path := range []string{
		"/notes/{id}/import", "/notes/{id}/upload",
		"/notes/{id}/merge", "/notes/{id}/create-copy",
		"/notes/{id}/favorite", "/notes/{id}/upvote",
		"/notes/{id}/downvote", "/notes/{id}/bookmark",
	} {
		plan := mustBuild(t, Request{
			Operations: []models.Operation{{Method: "GET", Path: path}},
			Identities: ids2,
		})
		if len(plan.Rows) == 0 || plan.Rows[0].Class != ClassWrite || !plan.Rows[0].RequiresRestore {
			t.Errorf("GET %s planned as %+v, want write with restore", path, plan.Rows)
		}
	}
	// Positive controls: collections and subcollections
	// named after those verbs stay reads.
	for _, path := range []string{
		"/imports/{id}", "/favorites/{id}", "/bookmarks/{id}",
		"/merge-requests/{id}", "/notes/{id}/import-history/{hid}",
	} {
		plan := mustBuild(t, Request{
			Operations: []models.Operation{{Method: "GET", Path: path}},
			Identities: ids2,
		})
		if len(plan.Rows) == 0 || plan.Rows[0].Class != ClassRead {
			t.Errorf("positive control: GET %s planned as %+v, want read", path, plan.Rows)
		}
	}
}
