package permplan

// Adversarial review pins, 2026-12-26 (daily build wave 2).
// Each test names a hole reproduced against the planner as
// it stood after the 2026-12-25 review; fixes are in
// permplan.go/parse.go/render.go. Planning only.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Positive control: the shipped sample request still plans
// exactly 36 rows and the accounting invariant holds.
func TestReview26SampleStill36Rows(t *testing.T) {
	plan, err := ParseAndBuild([]byte(`{"identities":[{"label":"alice","role":"user"},{"label":"bob","role":"user"},{"label":"admin","role":"admin"},{"label":"anon","role":"anonymous"}],"object_refs":[{"location":"query","method":"GET","name":"userId","path":"/api/profile"}],"operations":[{"method":"GET","operation_id":"getNote","path":"/api/notes/{noteId}"},{"method":"PUT","operation_id":"updateNote","path":"/api/notes/{noteId}"},{"method":"DELETE","operation_id":"deleteNote","path":"/api/notes/{noteId}"},{"method":"GET","operation_id":"getProfile","path":"/api/profile"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Rows) != 36 || plan.Summary.Rows != 36 {
		t.Fatalf("sample rows=%d summary=%+v, want 36", len(plan.Rows), plan.Summary)
	}
	if err := plan.Verify(); err != nil {
		t.Fatal(err)
	}
	s := plan.Summary
	if s.Rows+s.SkippedPairs+s.Baselines != s.TestableOperations*s.Identities*s.Identities {
		t.Fatalf("invariant broken: %+v", s)
	}
}

// Identity misclassification: case-variant labels planned
// as two accounts (a self-pair in disguise), two distinct
// anonymous identities duplicated every unauthenticated
// row, and identities merely labelled anon/guest at user
// privilege were planned as canary owners.
func TestReview26IdentityDuplicatesAndAnonymousLabels(t *testing.T) {
	bad := [][]Identity{
		{{Label: "Alice", Privilege: Level(10)}, {Label: "alice", Privilege: Level(10)}},
		{{Label: "anon", Role: models.RoleAnonymous}, {Label: "anonymous", Role: models.RoleAnonymous}, {Label: "bob", Privilege: Level(10)}},
		{{Label: "anon", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}},
		{{Label: "guest", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}},
		{{Label: "Guest", Role: models.RoleUser}, {Label: "bob", Privilege: Level(10)}},
	}
	for i, identities := range bad {
		if _, err := BuildRequest(Request{Operations: ops()[:1], Identities: identities}); err == nil {
			t.Errorf("case %d: accepted %+v", i, identities)
		}
	}
	// A lone guest at level 0 is the anonymous identity:
	// accessed-as only, never an owner.
	plan := mustBuild(t, Request{
		Operations: ops()[:1],
		Identities: []Identity{{Label: "guest", Privilege: Level(0)}, {Label: "bob", Privilege: Level(10)}},
	})
	if len(plan.Rows) != 1 || plan.Rows[0].Owner != "bob" || plan.Rows[0].AccessedAs != "guest" {
		t.Fatalf("rows=%+v", plan.Rows)
	}
}

// Relation/priority: anonymous accessed-as against an
// unknown-privilege owner is expected-denied (pinned
// 2026-12-25) but scored as a merely-unknown relation, so
// the strongest row in the plan ranked below an ordinary
// equal-privilege read.
func TestReview26AnonymousUnknownOwnerPriority(t *testing.T) {
	plan := mustBuild(t, Request{
		Operations: ops()[:1],
		Identities: []Identity{{Label: "mystery"}, {Label: "anon", Role: models.RoleAnonymous}, {Label: "alice", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}},
	})
	byPair := map[string]Row{}
	for _, r := range plan.Rows {
		byPair[r.Owner+"->"+r.AccessedAs] = r
	}
	anonRow := byPair["mystery->anon"]
	if anonRow.Expectation != ExpectDenied {
		t.Fatalf("expectation=%s", anonRow.Expectation)
	}
	if anonRow.Priority != byPair["alice->anon"].Priority {
		t.Errorf("anon vs unknown owner priority=%d, want same as anon vs known owner %d",
			anonRow.Priority, byPair["alice->anon"].Priority)
	}
	if anonRow.Priority <= byPair["alice->bob"].Priority {
		t.Errorf("anon priority %d <= equal read %d", anonRow.Priority, byPair["alice->bob"].Priority)
	}
	// Tier boundaries are pinned for every class/relation.
	for _, tc := range []struct {
		class, relation string
		anon            bool
		refs            int
		score           int
		tier            string
	}{
		{ClassDelete, RelationLower, true, 1, 80, "P1"},
		{ClassDelete, RelationEqual, false, 1, 65, "P1"},
		{ClassWrite, RelationLower, false, 1, 60, "P2"},
		{ClassRead, RelationLower, true, 1, 60, "P2"},
		{ClassDelete, RelationUnknown, false, 1, 55, "P2"},
		{ClassRead, RelationEqual, false, 1, 45, "P3"},
		{ClassWrite, RelationHigher, false, 1, 35, "P3"},
		{ClassRead, RelationHigher, false, 1, 25, "P4"},
		{ClassRead, RelationHigher, false, 2, 27, "P4"},
	} {
		score, tier := priorityOf(tc.class, tc.relation, tc.anon, tc.refs)
		if score != tc.score || tier != tc.tier {
			t.Errorf("priorityOf(%s,%s,anon=%v,refs=%d)=%d/%s want %d/%s",
				tc.class, tc.relation, tc.anon, tc.refs, score, tier, tc.score, tc.tier)
		}
	}
}

// Classify: the first action word won, so an approve-then-
// delete chain (or an archive collection with a delete
// action under the parameter) planned as write, not
// delete; an exact action segment before the parameter
// only counted when immediately adjacent, so legacy
// /admin/delete/notes/{id} and /notes:delete/{id} planned
// as harmless reads; with no parameter only the last
// segment was examined.
func TestReview26ClassifyMostDestructiveWins(t *testing.T) {
	cases := []struct{ method, path, class string }{
		{"GET", "/notes/{id}/approve/delete", ClassDelete},
		{"GET", "/archive/{id}/delete", ClassDelete},
		{"GET", "/admin/delete/notes/{id}", ClassDelete},
		{"GET", "/delete/notes/{id}", ClassDelete},
		{"GET", "/notes:delete/{id}", ClassDelete},
		{"GET", "/admin/archive/notes/{id}", ClassWrite},
		{"GET", "/notes/{id}/delete-requests/{rid}/delete", ClassDelete},
		{"GET", "/notes/{id}/delete-requests/{rid}", ClassRead},
		{"GET", "/delete-requests/notes/{id}", ClassRead},
		{"GET", "/deleted-items/notes/{id}", ClassRead},
	}
	for _, tc := range cases {
		plan := mustBuild(t, Request{
			Operations: []models.Operation{{Method: tc.method, Path: tc.path}},
			Identities: twoUsers(),
		})
		if len(plan.Rows) == 0 || plan.Rows[0].Class != tc.class {
			t.Errorf("%s %s class=%v want %s", tc.method, tc.path, plan.Rows, tc.class)
		}
	}
	// No path parameter, explicit body ref: a destructive
	// segment anywhere in the route still reclasses.
	plan := mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/delete/notes"}},
		Identities: twoUsers(),
		ObjectRefs: []ObjectRef{{Method: "GET", Path: "/delete/notes", Location: "body", Name: "noteId"}},
	})
	if len(plan.Rows) == 0 || plan.Rows[0].Class != ClassDelete {
		t.Fatalf("no-param delete route rows=%+v", plan.Rows)
	}
	// Unscoped sharing covers read class only, and a GET
	// reclassed to write by an action segment is not a read.
	plan = mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{id}/approve"}},
		Identities: ids(),
		Options:    Options{Shared: []Sharing{{Owner: "alice", SharedWith: []string{"bob"}}}},
	})
	found := false
	for _, row := range plan.Rows {
		if row.Owner == "alice" && row.AccessedAs == "bob" {
			found = true
		}
	}
	if !found {
		t.Fatal("unscoped sharing skipped a reclassed-write pair")
	}
}

// Object-ref inference: optional/catch-all parameter
// spellings ({id?}, {*id}, *id) and unicode or long
// parameter names produced no ref, so the operation was
// stated untestable and every pair silently missing.
func TestReview26ParamSpellings(t *testing.T) {
	for _, path := range []string{"/notes/{id?}", "/files/{*id}", "/files/*id", "/notes/{ïd}", "/notes/:ïd"} {
		plan := mustBuild(t, Request{
			Operations: []models.Operation{{Method: "GET", Path: path}},
			Identities: twoUsers(),
		})
		if len(plan.Rows) != 2 || len(plan.Rows[0].ObjectRefs) != 1 {
			t.Errorf("%s: rows=%d untestable=%+v", path, len(plan.Rows), plan.Untestable)
		}
	}
	long := strings.Repeat("p", 200)
	plan := mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{" + long + "}"}},
		Identities: twoUsers(),
	})
	if len(plan.Rows) != 2 || plan.Rows[0].ObjectRefs[0].Name != long {
		t.Fatalf("long param name dropped: rows=%d untestable=%+v", len(plan.Rows), plan.Untestable)
	}
	// Optional and required spellings are distinct routes.
	plan = mustBuild(t, Request{
		Operations: []models.Operation{
			{Method: "GET", Path: "/notes/:id"},
			{Method: "GET", Path: "/notes/:id?"},
		},
		Identities: twoUsers(),
	})
	if plan.Summary.DuplicateRoutes != 0 || plan.Summary.TestableOperations != 2 {
		t.Fatalf("optional param collapsed into required: %+v", plan.Summary)
	}
	// Malformed templates are invalid operations, stated
	// and redacted, not misleading no-object-reference rows.
	plan = mustBuild(t, Request{
		Operations: []models.Operation{
			{Method: "GET", Path: "/notes/{id"},
			{Method: "GET", Path: "/notes/id}"},
			{Method: "GET", Path: "/notes/{}"},
			{Method: "GET", Path: "/notes/{{id}}"},
			{Method: "GET", Path: "/notes/{.id}"},
		},
		Identities: twoUsers(),
	})
	if plan.Summary.InvalidOperations != 5 || len(plan.Rows) != 0 {
		t.Fatalf("malformed templates summary=%+v rows=%d", plan.Summary, len(plan.Rows))
	}
}

// Explicit refs: a path-location ref naming a parameter
// the template does not carry planned an unexecutable
// swap, and a path ref declared under a renamed-parameter
// spelling kept the declared name even when the canonical
// route spelling used another, so the row's ref did not
// exist in the row's path.
func TestReview26ExplicitPathRefMatchesTemplate(t *testing.T) {
	for _, ref := range []ObjectRef{
		{Method: "GET", Path: "/notes", Location: "path", Name: "id"},
		{Method: "GET", Path: "/notes/{noteId}", Location: "path", Name: "id"},
	} {
		if _, err := BuildRequest(Request{
			Operations: []models.Operation{{Method: "GET", Path: ref.Path}},
			Identities: twoUsers(), ObjectRefs: []ObjectRef{ref},
		}); err == nil {
			t.Errorf("path ref %+v accepted against a template without that parameter", ref)
		}
	}
	plan := mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{n}"}},
		Identities: twoUsers(),
		ObjectRefs: []ObjectRef{{Method: "GET", Path: "/notes/{noteId}", Location: "path", Name: "noteId"}},
	})
	if len(plan.Rows) != 2 || len(plan.Rows[0].ObjectRefs) != 1 ||
		plan.Rows[0].ObjectRefs[0].Name != "n" || plan.Rows[0].Path != "/notes/{n}" {
		t.Fatalf("renamed path ref not canonicalised: %+v", plan.Rows)
	}
	// Malformed field-path names are rejected, real ones kept.
	for _, name := range []string{".id", "id.", "a..b", "items[", "items]", "items[x].id", "[0].id"} {
		if _, err := BuildRequest(Request{
			Operations: ops(), Identities: twoUsers(),
			ObjectRefs: []ObjectRef{{Method: "GET", Path: "/search", Location: "body", Name: name}},
		}); err == nil {
			t.Errorf("malformed ref name %q accepted", name)
		}
	}
	for _, name := range []string{"items[0].id", "items[].id", "variables.owner_id", "ïd"} {
		if _, err := BuildRequest(Request{
			Operations: ops(), Identities: twoUsers(),
			ObjectRefs: []ObjectRef{{Method: "GET", Path: "/search", Location: "body", Name: name}},
		}); err != nil {
			t.Errorf("legitimate ref name %q rejected: %v", name, err)
		}
	}
}

// Sharing: duplicate declarations produced duplicate
// skipped entries, and a scoped declaration matching only
// an untestable operation (OPTIONS / no object ref) was
// silently ineffective — the same silent-drop shape as an
// orphan ref.
func TestReview26SharingDedupeAndUntestableScope(t *testing.T) {
	plan := mustBuild(t, Request{
		Operations: ops()[:1], Identities: ids(),
		Options: Options{Shared: []Sharing{
			{Method: "GET", Path: "/typo/{id}", Owner: "alice", SharedWith: []string{"bob"}},
			{Method: "GET", Path: "/typo/{noteId}", Owner: "alice", SharedWith: []string{"bob"}},
		}},
	})
	noMatch := 0
	for _, sk := range plan.Skipped {
		if sk.Reason == ReasonSharedNoMatch {
			noMatch++
		}
	}
	if noMatch != 1 {
		t.Fatalf("duplicate sharing declarations gave %d no-match entries: %+v", noMatch, plan.Skipped)
	}
	for _, op := range []models.Operation{
		{Method: "OPTIONS", Path: "/notes/{id}"},
		{Method: "GET", Path: "/notes"},
		{Method: "TRACE", Path: "/notes/{id}"},
	} {
		plan = mustBuild(t, Request{
			Operations: []models.Operation{op}, Identities: ids(),
			Options: Options{Shared: []Sharing{{Method: op.Method, Path: op.Path, Owner: "alice", SharedWith: []string{"bob"}}}},
		})
		found := false
		for _, sk := range plan.Skipped {
			if sk.Reason == ReasonSharedNoMatch {
				found = true
			}
		}
		if !found {
			t.Errorf("sharing scoped to untestable %s %s silently ineffective: %+v", op.Method, op.Path, plan.Skipped)
		}
	}
}

// Bounds: MaxRows was checked against an upper bound
// before shared/anonymous skips, so a request whose real
// row count fitted was refused.
func TestReview26MaxRowsExactCount(t *testing.T) {
	// alice/bob/anonymous, one op: real rows = 4 (two
	// owners x two accessed-as), upper bound before
	// anonymous-owner skips = 6.
	plan, err := BuildRequest(Request{
		Operations: ops()[:1],
		Identities: []Identity{
			{Label: "alice", Privilege: Level(10)},
			{Label: "bob", Privilege: Level(10)},
			{Label: "anon", Role: models.RoleAnonymous},
		},
		Options: Options{MaxRows: 4},
	})
	if err != nil || len(plan.Rows) != 4 {
		t.Fatalf("exact-fit MaxRows refused: rows=%d err=%v", len(plan.Rows), err)
	}
	// Sharing skips count toward the fit too.
	plan, err = BuildRequest(Request{
		Operations: ops()[:1], Identities: ids(),
		Options: Options{MaxRows: 8, Shared: []Sharing{{Owner: "alice", SharedWith: []string{"bob"}}}},
	})
	if err != nil || len(plan.Rows) != 8 {
		t.Fatalf("shared-fit MaxRows refused: rows=%d err=%v", len(plan.Rows), err)
	}
	if _, err := BuildRequest(Request{
		Operations: ops()[:1], Identities: ids(), Options: Options{MaxRows: 8},
	}); err == nil || !strings.Contains(err.Error(), "9") {
		t.Fatalf("over-bound error does not state exact count: %v", err)
	}
}

// Credential-shaped inputs: token-suffixed names that are
// not in the exact list (id_token, userToken, x-token),
// bearer/otp/passcode names, and known token-prefix or
// JWT shapes pasted as a label, operation_id or path
// segment all slipped through and were copied into plans.
func TestReview26CredentialShapes(t *testing.T) {
	for _, name := range []string{"id_token", "userToken", "x-token", "bearer", "otp", "user_passcode", "session_key", "auth_code", "signing_secret_key"} {
		if _, err := BuildRequest(Request{
			Operations: ops(), Identities: twoUsers(),
			ObjectRefs: []ObjectRef{{Method: "GET", Path: "/search", Location: "query", Name: name}},
		}); err == nil {
			t.Errorf("credential ref name %q accepted", name)
		}
	}
	for _, name := range []string{"tokenId", "tokenCount", "secretaryId", "passwordless"} {
		if _, err := BuildRequest(Request{
			Operations: ops(), Identities: twoUsers(),
			ObjectRefs: []ObjectRef{{Method: "GET", Path: "/search", Location: "query", Name: name}},
		}); err != nil {
			t.Errorf("legitimate ref name %q rejected: %v", name, err)
		}
	}
	jwt := "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"
	for _, label := range []string{"sk-" + "livevalue123", "ghp_" + "value123456", jwt, "token"} {
		if _, err := BuildRequest(Request{
			Operations: ops()[:1],
			Identities: []Identity{{Label: label, Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}},
		}); err == nil {
			t.Errorf("credential-shaped label %q accepted", label)
		}
	}
	plan := mustBuild(t, Request{
		Operations: []models.Operation{
			{Method: "GET", Path: "/notes/{id}", OperationID: jwt},
			{Method: "GET", Path: "/reset/" + jwt + "/{id}"},
			{Method: "GET", Path: "/notes/my note/{id}"},
			{Method: "GET", Path: "/notes\u2028/{id}"},
		},
		Identities: twoUsers(),
	})
	raw, _ := json.Marshal(plan)
	if strings.Contains(string(raw), "signaturepart") || strings.Contains(RenderText(plan), "signaturepart") {
		t.Fatal("credential-shaped operation_id/path copied into plan")
	}
	if plan.Summary.InvalidOperations != 3 {
		t.Fatalf("summary=%+v, want the JWT-segment, space and line-separator paths invalid", plan.Summary)
	}
	// Invalid UTF-8 must not be coerced into a label/path.
	if _, err := BuildRequest(Request{
		Operations: ops()[:1],
		Identities: []Identity{{Label: "alice\xff", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}},
	}); err == nil {
		t.Error("invalid UTF-8 label accepted")
	}
	if _, err := ParseRequest([]byte("{\"operations\":[],\"identities\":[{\"label\":\"alice\xff\"}]}")); err == nil {
		t.Error("invalid UTF-8 JSON accepted")
	}
}

// JSON strictness: a single case-variant field name was
// accepted by encoding/json's fold matching despite the
// strict-names contract, and a duplicated lowercase
// secret-shaped key was echoed into the error because it
// merely looked like a field name.
func TestReview26JSONCaseVariantAndKeyEcho(t *testing.T) {
	for _, raw := range []string{
		`{"Operations":[],"identities":[{"label":"alice"}]}`,
		`{"operations":[],"identities":[{"Label":"alice"}]}`,
		`{"operations":[],"identities":[{"label":"alice","Privilege":10}]}`,
		`{"operations":[],"identities":[{"label":"alice"}],"options":{"Max_Rows":5}}`,
		`{"operations":[{"Method":"GET","path":"/notes/{id}"}],"identities":[{"label":"alice"}]}`,
	} {
		if _, err := ParseRequest([]byte(raw)); err == nil {
			t.Errorf("case-variant field accepted: %s", raw)
		}
	}
	_, err := ParseRequest([]byte(`{"operations":[],"identities":[{"label":"alice","hunter2value":1,"hunter2value":2}]}`))
	if err == nil || strings.Contains(err.Error(), "hunter2value") {
		t.Fatalf("duplicate-key error echoes secret-shaped key: %v", err)
	}
	_, err = ParseRequest([]byte(`{"operations":[],"identities":[{"label":"alice","label":"bob"}]}`))
	if err == nil || !strings.Contains(err.Error(), `"label"`) {
		t.Fatalf("duplicate known key not named: %v", err)
	}
	_, err = ParseRequest([]byte(`{"operations":[],"identities":[{"label":"alice","token":"x"}]}`))
	if err == nil || !strings.Contains(err.Error(), `"token"`) {
		t.Fatalf("unknown credential field not named: %v", err)
	}
	// A syntax error inside a nested object is an error,
	// never a hang in the exact-key walk (found by fuzz).
	if _, err := ParseRequest([]byte("{\"identities\":[{\"lab\x02\x00\":\"alice\"}]}")); err == nil {
		t.Error("control bytes in a JSON key accepted")
	}
	for _, raw := range []string{
		`{"identities":[{"label":"alice"}`,
		`{"identities":[{"label":"alice"]}`,
		`{"identities":[{"label":"alice"}}`,
		`{"operations":[{"method":"GET"}]`,
		`{"options":{"shared":[{"owner":"alice"}]`,
		`{"identities":[{]}`,
		`{"identities":[}]`,
		`{"options":{"exclude_param_names":[}]}}`,
		`{"identities":[{"label":}]}`,
	} {
		if _, err := ParseRequest([]byte(raw)); err == nil {
			t.Errorf("malformed JSON accepted: %s", raw)
		}
	}
	// Deep nesting and a BOM are errors, never a crash.
	if _, err := ParseRequest([]byte(strings.Repeat("[", 20000))); err == nil {
		t.Error("deep nesting accepted")
	}
	if _, err := ParseRequest([]byte("\xef\xbb\xbf{}")); err == nil {
		t.Error("BOM-prefixed request accepted")
	}
	// Explicit null privilege is unknown, like absent.
	plan, err := ParseAndBuild([]byte(`{"operations":[{"method":"GET","path":"/notes/{id}"}],"identities":[{"label":"alice","privilege":null},{"label":"bob","privilege":10}]}`))
	if err != nil || len(plan.UnknownPrivilege) != 1 {
		t.Fatalf("null privilege: unknown=%v err=%v", plan.UnknownPrivilege, err)
	}
}

// Verify strength, second round: negative accounting,
// invalid/duplicate sub-counts that did not recount,
// forged row IDs, class/relation/expectation/tier/kind/
// restore fields inconsistent with the row's own method,
// path and levels, duplicate or credential refs, and
// unsorted accounting lists all passed.
func TestReview26VerifyStrength(t *testing.T) {
	base := mustBuild(t, Request{Operations: ops(), Identities: ids()})
	clone := func() Plan {
		p := base
		p.Rows = append([]Row{}, base.Rows...)
		for i := range p.Rows {
			p.Rows[i].ObjectRefs = append([]Ref{}, base.Rows[i].ObjectRefs...)
		}
		p.Skipped = append([]Skipped{}, base.Skipped...)
		p.Untestable = append([]Untestable{}, base.Untestable...)
		p.UnknownPrivilege = append([]string{}, base.UnknownPrivilege...)
		p.Summary.ByClass = map[string]int{}
		for k, v := range base.Summary.ByClass {
			p.Summary.ByClass[k] = v
		}
		p.Summary.ByRelation = map[string]int{}
		for k, v := range base.Summary.ByRelation {
			p.Summary.ByRelation[k] = v
		}
		p.Summary.ByTier = map[string]int{}
		for k, v := range base.Summary.ByTier {
			p.Summary.ByTier[k] = v
		}
		return p
	}
	tampers := map[string]func(*Plan){
		"negative baselines balanced by skipped": func(p *Plan) {
			p.Summary.TestableOperations = 0
			p.Summary.Operations = p.Summary.Untestable + p.Summary.DuplicateRoutes
			p.Rows = nil
			p.Summary.Rows = 0
			p.Summary.ByClass, p.Summary.ByRelation, p.Summary.ByTier = map[string]int{}, map[string]int{}, map[string]int{}
			p.Summary.Baselines = -1
			p.Summary.SkippedPairs = 1
			p.Skipped = []Skipped{{Reason: ReasonSharedBaseline}}
		},
		"invalid sub-count inflated": func(p *Plan) { p.Summary.InvalidOperations = 99 },
		"duplicate sub-count wrong":  func(p *Plan) { p.Summary.DuplicateRoutes = 3; p.Summary.Operations += 3 },
		"forged row id":              func(p *Plan) { p.Rows[0].ID = "perm-000000000000" },
		"class inconsistent with method": func(p *Plan) {
			// Recount by-class so only the inconsistency remains.
			p.Summary.ByClass[p.Rows[0].Class]--
			p.Rows[0].Class = ClassRead
			p.Summary.ByClass[ClassRead]++
		},
		"relation inconsistent with levels": func(p *Plan) {
			for i := range p.Rows {
				if p.Rows[i].Relation == RelationEqual {
					p.Summary.ByRelation[RelationEqual]--
					p.Rows[i].Relation = RelationHigher
					p.Rows[i].Expectation = ExpectAllowed
					p.Summary.ByRelation[RelationHigher]++
					break
				}
			}
		},
		"expectation inconsistent with relation": func(p *Plan) {
			for i := range p.Rows {
				if p.Rows[i].Relation == RelationEqual {
					p.Rows[i].Expectation = ExpectAllowed
					break
				}
			}
		},
		"tier inconsistent with priority": func(p *Plan) {
			p.Summary.ByTier[p.Rows[0].Tier]--
			p.Rows[0].Tier = "P4"
			p.Summary.ByTier["P4"]++
		},
		"kind inconsistent with class": func(p *Plan) {
			for i := range p.Rows {
				if p.Rows[i].Class == ClassDelete {
					p.Rows[i].AuthzMatrixKind = "read"
					break
				}
			}
		},
		"restore flag inconsistent": func(p *Plan) {
			for i := range p.Rows {
				if p.Rows[i].Class == ClassDelete {
					p.Rows[i].RequiresRestore = false
					break
				}
			}
		},
		"duplicate ref on row": func(p *Plan) {
			p.Rows[0].ObjectRefs = append(p.Rows[0].ObjectRefs, p.Rows[0].ObjectRefs[0])
			p.Rows[0].ID = rowID(p.Rows[0])
		},
		"credential ref on row": func(p *Plan) {
			p.Rows[0].ObjectRefs = []Ref{{Location: "query", Name: "access_token"}}
			p.Rows[0].ID = rowID(p.Rows[0])
		},
		"unsorted untestable": func(p *Plan) {
			for i, j := 0, len(p.Untestable)-1; i < j; i, j = i+1, j-1 {
				p.Untestable[i], p.Untestable[j] = p.Untestable[j], p.Untestable[i]
			}
		},
		"duplicate unknown-privilege label": func(p *Plan) {
			p.UnknownPrivilege = []string{"mystery", "mystery"}
			p.Summary.UnknownPrivilege = 2
		},
	}
	for name, tamper := range tampers {
		p := clone()
		tamper(&p)
		if err := p.Verify(); err == nil {
			t.Errorf("%s: Verify accepted tampered plan", name)
		}
	}
	if err := clone().Verify(); err != nil {
		t.Fatalf("untampered clone fails Verify: %v", err)
	}
}

// Render: a hand-built plan could replace the planning-
// only notice with a finding claim, and unicode line
// separators broke rendered lines.
func TestReview26RenderNoticeAndSeparators(t *testing.T) {
	evil := Plan{Notice: "CONFIRMED FINDING", Rows: []Row{{
		ID: "perm-x", Tier: "P1", Class: ClassRead, Method: "GET",
		Path: "/a\u2028/{id}", Owner: "alice\u2029", AccessedAs: "bob",
		Relation: RelationEqual, Expectation: ExpectDenied, AuthzMatrixKind: "read",
	}}}
	text := RenderText(evil)
	if strings.Contains(text, "CONFIRMED FINDING") || !strings.Contains(text, Notice) {
		t.Fatalf("render does not stamp the canonical notice:\n%s", text)
	}
	if strings.ContainsAny(text, "\u2028\u2029") {
		t.Fatal("render emits unicode line/paragraph separators from plan fields")
	}
}

// Determinism across every input list at once, including
// sharing and explicit refs, with the invariant checked
// on both orderings.
func TestReview26FullDeterminism(t *testing.T) {
	req := Request{
		Operations: []models.Operation{
			{Method: "GET", Path: "/notes/{noteId}"},
			{Method: "DELETE", Path: "/notes/{id}"},
			{Method: "GET", Path: "/search"},
			{Method: "GET", Path: "/gone/{id}"},
		},
		Identities: ids(),
		ObjectRefs: []ObjectRef{
			{Method: "GET", Path: "/search", Location: "query", Name: "userId"},
			{Method: "GET", Path: "/notes/{noteId}", Location: "path", Name: "noteId"},
		},
		Options: Options{Shared: []Sharing{
			{Owner: "alice", SharedWith: []string{"bob"}},
			{Method: "GET", Path: "/typo/{id}", Owner: "bob", SharedWith: []string{"alice"}},
		}},
	}
	a := mustBuild(t, req)
	rev := req
	rev.Operations = []models.Operation{req.Operations[3], req.Operations[2], req.Operations[1], req.Operations[0]}
	rev.Identities = []Identity{req.Identities[3], req.Identities[2], req.Identities[1], req.Identities[0]}
	rev.ObjectRefs = []ObjectRef{req.ObjectRefs[1], req.ObjectRefs[0]}
	rev.Options.Shared = []Sharing{req.Options.Shared[1], req.Options.Shared[0]}
	b := mustBuild(t, rev)
	ra, _ := json.Marshal(a)
	rb, _ := json.Marshal(b)
	if string(ra) != string(rb) {
		t.Fatalf("input order changed plan:\nA %s\nB %s", ra, rb)
	}
	for i := 0; i < 50; i++ {
		plan := mustBuild(t, Request{
			Operations: []models.Operation{{Method: "GET", Path: fmt.Sprintf("/r%d/{id}", i)}},
			Identities: ids(),
		})
		if err := plan.Verify(); err != nil {
			t.Fatal(err)
		}
	}
}
