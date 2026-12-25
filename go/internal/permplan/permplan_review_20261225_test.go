package permplan

// Adversarial review pins, 2026-12-25 (Wave2 Lane K).
// Each test names a hole reproduced against the planner
// as first built today; fixes are in permplan.go/parse.go/
// render.go. Planning only — no traffic anywhere here.

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func twoUsers() []Identity {
	return []Identity{{Label: "alice", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}}
}

// Determinism: explicit refs that differ only in name case
// or in renamed-parameter spelling collapsed keeping the
// FIRST spelling, so permuting ObjectRefs changed the
// plan (and row IDs / orphan paths).
func TestReviewExplicitRefOrderDeterminism(t *testing.T) {
	ops := []models.Operation{{Method: "GET", Path: "/notes/{id}"}}
	refsA := []ObjectRef{
		{Method: "GET", Path: "/notes/{noteId}", Location: "query", Name: "NoteId"},
		{Method: "GET", Path: "/notes/{id}", Location: "query", Name: "noteid"},
		{Method: "GET", Path: "/gone/{noteId}", Location: "path", Name: "id"},
		{Method: "GET", Path: "/gone/{id}", Location: "path", Name: "id"},
	}
	refsB := []ObjectRef{refsA[3], refsA[2], refsA[1], refsA[0]}
	a := mustBuild(t, Request{Operations: ops, Identities: twoUsers(), ObjectRefs: refsA})
	b := mustBuild(t, Request{Operations: ops, Identities: twoUsers(), ObjectRefs: refsB})
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("object_ref order changed plan:\nA rows=%+v orphans=%+v\nB rows=%+v orphans=%+v",
			a.Rows, a.OrphanObjectRefs, b.Rows, b.OrphanObjectRefs)
	}
}

// Accounting: an explicit ref declared on an OPTIONS or
// unsupported-method operation was neither used nor listed
// as an orphan — silently dropped from the accounting.
func TestReviewRefOnUntestableMethodAccounted(t *testing.T) {
	plan := mustBuild(t, Request{
		Operations: []models.Operation{
			{Method: "OPTIONS", Path: "/notes/{id}"},
			{Method: "TRACE", Path: "/notes/{id}"},
		},
		Identities: twoUsers(),
		ObjectRefs: []ObjectRef{
			{Method: "OPTIONS", Path: "/notes/{id}", Location: "path", Name: "id"},
			{Method: "TRACE", Path: "/notes/{id}", Location: "path", Name: "id"},
		},
	})
	if len(plan.OrphanObjectRefs) != 2 || plan.Summary.OrphanObjectRefs != 2 {
		t.Fatalf("refs on untestable methods vanished: orphans=%+v summary=%+v", plan.OrphanObjectRefs, plan.Summary)
	}
}

// Accounting: Verify accepted tampered plans when
// testable/identities were zeroed, and never checked the
// operations equation, skipped-list length, by-* recounts,
// or rows carrying no object ref.
func TestReviewVerifyStrength(t *testing.T) {
	base := mustBuild(t, Request{Operations: ops(), Identities: ids()})
	tampers := map[string]func(*Plan){
		"zeroed testable+identities with rows present": func(p *Plan) {
			p.Summary.TestableOperations = 0
			p.Summary.Identities = 0
		},
		"operations count inflated": func(p *Plan) { p.Summary.Operations += 5 },
		"dropped skipped entry":     func(p *Plan) { p.Skipped = p.Skipped[:len(p.Skipped)-1] },
		"by_class recount wrong":    func(p *Plan) { p.Summary.ByClass[ClassRead]++ },
		"untestable count wrong":    func(p *Plan) { p.Summary.Untestable++ },
		"row without object refs":   func(p *Plan) { p.Rows[0].ObjectRefs = nil },
		"row with bogus class":      func(p *Plan) { p.Rows[0].Class = "execute" },
		"duplicate canonical tuple": func(p *Plan) {
			p.Rows[1].Path, p.Rows[1].Method = p.Rows[0].Path, p.Rows[0].Method
			p.Rows[1].Owner, p.Rows[1].AccessedAs = p.Rows[0].Owner, p.Rows[0].AccessedAs
			p.Rows[1].ID = "perm-000000000000"
			// keep canonical order valid for the check to reach tuples
			p.Rows[0], p.Rows[1] = p.Rows[1], p.Rows[0]
		},
	}
	for name, tamper := range tampers {
		p := base
		p.Rows = append([]Row{}, base.Rows...)
		p.Skipped = append([]Skipped{}, base.Skipped...)
		p.Summary.ByClass = map[string]int{}
		for k, v := range base.Summary.ByClass {
			p.Summary.ByClass[k] = v
		}
		tamper(&p)
		if err := p.Verify(); err == nil {
			t.Errorf("%s: Verify accepted tampered plan", name)
		}
	}
}

// Duplicate-route collapsing distinct operations: a
// constrained parameter ({id:int} vs {id:str},
// {id:[0-9]+} vs {name:[a-z]+}) matches a different set
// of objects; erasing the constraint merged two routes.
func TestReviewConstrainedParamsAreDistinctRoutes(t *testing.T) {
	plan := mustBuild(t, Request{
		Operations: []models.Operation{
			{Method: "GET", Path: "/files/{id:int}"},
			{Method: "GET", Path: "/files/{name:str}"},
			{Method: "GET", Path: "/files/{id}"},
		},
		Identities: twoUsers(),
	})
	if plan.Summary.DuplicateRoutes != 0 || plan.Summary.TestableOperations != 3 {
		t.Fatalf("constrained routes collapsed: %+v", plan.Summary)
	}
	// Renamed unconstrained parameters still dedupe, and
	// the skipped detail names the FINAL canonical spelling.
	plan = mustBuild(t, Request{
		Operations: []models.Operation{
			{Method: "GET", Path: "/notes/{noteId}"},
			{Method: "GET", Path: "/notes/{id}"},
			{Method: "GET", Path: "/notes/{n}"},
		},
		Identities: twoUsers(),
	})
	if plan.Summary.DuplicateRoutes != 2 || len(plan.Rows) != 2 {
		t.Fatalf("summary=%+v rows=%d", plan.Summary, len(plan.Rows))
	}
	for _, sk := range plan.Skipped {
		if sk.Reason == ReasonDuplicateRoute && !strings.Contains(sk.Detail, plan.Rows[0].Path) {
			t.Errorf("duplicate detail %q does not name canonical %s", sk.Detail, plan.Rows[0].Path)
		}
	}
}

// Privilege errors: contradictory anonymous declarations
// were silently resolved, and an identity merely LABELLED
// anonymous at level 0 could own canaries.
func TestReviewAnonymousContradictions(t *testing.T) {
	bad := [][]Identity{
		{{Label: "alice", Role: models.RoleAdmin, Anonymous: true}, {Label: "bob", Privilege: Level(10)}},
		{{Label: "alice", Role: models.RoleUser, Anonymous: true}, {Label: "bob", Privilege: Level(10)}},
		{{Label: "anonymous", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}},
	}
	for i, identities := range bad {
		if _, err := BuildRequest(Request{Operations: ops()[:1], Identities: identities}); err == nil {
			t.Errorf("case %d: contradictory anonymous declaration accepted", i)
		}
	}
	plan := mustBuild(t, Request{
		Operations: ops()[:1],
		Identities: []Identity{{Label: "anonymous", Privilege: Level(0)}, {Label: "bob", Privilege: Level(10)}},
	})
	for _, row := range plan.Rows {
		if row.Owner == "anonymous" {
			t.Fatalf("labelled-anonymous identity planned as canary owner: %+v", row)
		}
	}
	if len(plan.Rows) != 1 { // bob's object accessed anonymously only
		t.Fatalf("rows=%d want 1", len(plan.Rows))
	}
}

// Relation: anonymous accessed-as against an
// unknown-privilege (but authenticated) owner was
// expectation=unknown; unauthenticated access to an owned
// canary is expected-denied whatever the owner's level.
func TestReviewAnonymousAsUnknownOwnerExpectation(t *testing.T) {
	plan := mustBuild(t, Request{
		Operations: ops()[:1],
		Identities: []Identity{{Label: "mystery"}, {Label: "anonymous", Role: models.RoleAnonymous}},
	})
	if len(plan.Rows) != 1 {
		t.Fatalf("rows=%d", len(plan.Rows))
	}
	if plan.Rows[0].Expectation != ExpectDenied {
		t.Fatalf("expectation=%s want %s", plan.Rows[0].Expectation, ExpectDenied)
	}
}

// Shared-baseline skipping wrong pairs: one UNSCOPED
// sharing declaration skipped write/delete pairs too —
// a sharee who may read may not delete. Unscoped sharing
// now covers read class only; op-scoped stays explicit.
// A scoped sharing rule matching no operation was silent.
func TestReviewSharedScopeAndNoMatch(t *testing.T) {
	plan := mustBuild(t, Request{
		Operations: ops()[:3], Identities: ids(),
		Options: Options{Shared: []Sharing{{Owner: "alice", SharedWith: []string{"bob"}}}},
	})
	planned := map[string]bool{}
	for _, row := range plan.Rows {
		if row.Owner == "alice" && row.AccessedAs == "bob" {
			planned[row.Method] = true
		}
	}
	if planned["GET"] || !planned["PUT"] || !planned["DELETE"] {
		t.Fatalf("unscoped sharing planned=%v, want GET skipped, PUT/DELETE planned", planned)
	}
	// Op-scoped sharing is explicit and still skips a
	// mutating operation when declared for it.
	plan = mustBuild(t, Request{
		Operations: ops()[:3], Identities: ids(),
		Options: Options{Shared: []Sharing{{Method: "DELETE", Path: "/notes/{id}", Owner: "alice", SharedWith: []string{"bob"}}}},
	})
	for _, row := range plan.Rows {
		if row.Method == "DELETE" && row.Owner == "alice" && row.AccessedAs == "bob" {
			t.Fatal("op-scoped shared DELETE pair planned")
		}
	}
	plan = mustBuild(t, Request{
		Operations: ops()[:1], Identities: ids(),
		Options: Options{Shared: []Sharing{{Method: "GET", Path: "/typo/{id}", Owner: "alice", SharedWith: []string{"bob"}}}},
	})
	found := false
	for _, sk := range plan.Skipped {
		if sk.Reason == ReasonSharedNoMatch {
			found = true
		}
	}
	if !found {
		t.Fatalf("sharing rule matching no operation not accounted: %+v", plan.Skipped)
	}
}

// Path-param inference: embedded parameters were missed
// ({id}.json, :id.json, {id}:delete, {id...}), and
// representation params with separator/camel variants
// (api-version, language_code, pageNumber, sortBy) were
// inferred as object refs.
func TestReviewPathParamInferenceEdges(t *testing.T) {
	for _, path := range []string{"/files/{id}.json", "/files/:id.json", "/notes/{id}:delete", "/files/{id...}", "/files/{id:[0-9]+}.json"} {
		plan := mustBuild(t, Request{
			Operations: []models.Operation{{Method: "GET", Path: path}},
			Identities: twoUsers(),
		})
		if len(plan.Rows) != 2 || len(plan.Rows[0].ObjectRefs) != 1 || plan.Rows[0].ObjectRefs[0].Name != "id" {
			t.Errorf("%s: rows=%d untestable=%+v", path, len(plan.Rows), plan.Untestable)
		}
	}
	plan := mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/{api-version}/{language_code}/notes/{pageNumber}/{sortBy}"}},
		Identities: twoUsers(),
	})
	if len(plan.Rows) != 0 || len(plan.Untestable) != 1 || plan.Untestable[0].Reason != ReasonNoObjectRef {
		t.Fatalf("representation params inferred as object refs: rows=%d untestable=%+v", len(plan.Rows), plan.Untestable)
	}
	// Custom-method colon is not a parameter.
	plan = mustBuild(t, Request{
		Operations: []models.Operation{{Method: "POST", Path: "/notes/{id}:archive"}},
		Identities: twoUsers(),
	})
	if len(plan.Rows) != 2 || len(plan.Rows[0].ObjectRefs) != 1 {
		t.Fatalf("custom method refs=%+v", plan.Rows)
	}
	if plan.Rows[0].Class != ClassWrite {
		t.Fatalf("archive custom method class=%s want write", plan.Rows[0].Class)
	}
}

// Classify: destructive action BEFORE the parameter
// (GET /notes/delete/{id}) planned as harmless read;
// a subcollection named like an action after the
// parameter (/{id}/delete-requests/{rid}) planned as
// delete; common mutating verbs were missing.
func TestReviewClassifyActionZone(t *testing.T) {
	cases := []struct{ method, path, class string }{
		{"GET", "/notes/delete/{id}", ClassDelete},
		{"GET", "/delete/{id}", ClassDelete},
		{"POST", "/notes/{id}/rotate-key", ClassWrite},
		{"GET", "/notes/{id}/enable", ClassWrite},
		{"GET", "/users/{id}/impersonate", ClassWrite},
		{"GET", "/notes/{id}/delete-requests/{rid}", ClassRead},
		{"GET", "/notes/{id}/share/{shareId}", ClassWrite}, // single action word still reclasses (safe side)
		{"GET", "/archive/{id}", ClassWrite},               // exact action word before param: safe side
		{"GET", "/deleted-items/{id}", ClassRead},
	}
	for _, tc := range cases {
		plan := mustBuild(t, Request{
			Operations: []models.Operation{{Method: tc.method, Path: tc.path}},
			Identities: twoUsers(),
		})
		if len(plan.Rows) == 0 || plan.Rows[0].Class != tc.class {
			t.Errorf("%s %s class=%v want %s (untestable=%+v)", tc.method, tc.path, plan.Rows, tc.class, plan.Untestable)
		}
	}
}

// Credential material via names/labels/ids/errors/render:
// underscore/separator variants of credential names were
// accepted as object refs (access_token!), inferred from
// path params, a user:password label passed, an
// operation_id carrying "Bearer <value>" was copied into
// the plan, a duplicated bare-token label was echoed in
// the error, and matrix-param paths (;jsessionid=) and
// zero-width format characters in paths/methods slipped.
func TestReviewCredentialChannels(t *testing.T) {
	for _, name := range []string{"access_token", "api_key", "x-api-key-v2", "bearer_token", "jwt", "csrf_token", "user_password", "client_secret", "session_token", "Proxy-Authorization", "refreshToken"} {
		_, err := BuildRequest(Request{
			Operations: ops(), Identities: twoUsers(),
			ObjectRefs: []ObjectRef{{Method: "GET", Path: "/search", Location: "query", Name: name}},
		})
		if err == nil {
			t.Errorf("credential ref name %q accepted", name)
		}
	}
	// Object names merely containing a credential word as
	// a prefix stay legitimate refs.
	for _, name := range []string{"tokenId", "passwordless", "secretaryId"} {
		if _, err := BuildRequest(Request{
			Operations: ops(), Identities: twoUsers(),
			ObjectRefs: []ObjectRef{{Method: "GET", Path: "/search", Location: "query", Name: name}},
		}); err != nil {
			t.Errorf("legitimate ref name %q rejected: %v", name, err)
		}
	}
	// Inferred path param that is a credential carrier:
	// not an object ref, operation stated untestable.
	plan := mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/reset/{access_token}"}},
		Identities: twoUsers(),
	})
	if len(plan.Rows) != 0 || len(plan.Untestable) != 1 {
		t.Fatalf("credential path param planned as object swap: rows=%d", len(plan.Rows))
	}
	// user:password-shaped label.
	if _, err := BuildRequest(Request{Operations: ops(), Identities: []Identity{{Label: "alice:hunter2value"}}}); err == nil {
		t.Error("colon label accepted")
	}
	// operation_id carrying credential material is dropped, never copied.
	plan = mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{id}", OperationID: "Bearer hunter2value"}},
		Identities: twoUsers(),
	})
	raw, _ := json.Marshal(plan)
	if strings.Contains(string(raw), "hunter2value") || strings.Contains(RenderText(plan), "hunter2value") {
		t.Fatal("operation_id credential copied into plan/render")
	}
	// Duplicate-label error must not echo the label.
	_, err := BuildRequest(Request{Operations: ops(), Identities: []Identity{
		{Label: "hunter2value-token"}, {Label: "hunter2value-token"},
	}})
	if err == nil || strings.Contains(err.Error(), "hunter2value") {
		t.Fatalf("duplicate label error echoes label: %v", err)
	}
	// Matrix-param / assignment paths and format-char paths
	// are invalid operations, not copied into the plan.
	plan = mustBuild(t, Request{
		Operations: []models.Operation{
			{Method: "GET", Path: "/notes/{id};jsessionid=hunter2value"},
			{Method: "GET", Path: "/notes\u200b/{id}"},
			{Method: "GE\u200bT", Path: "/notes/{id}"},
		},
		Identities: twoUsers(),
	})
	raw, _ = json.Marshal(plan)
	if strings.Contains(string(raw), "hunter2value") || plan.Summary.InvalidOperations != 3 {
		t.Fatalf("summary=%+v raw leaks=%v", plan.Summary, strings.Contains(string(raw), "hunter2value"))
	}
	// Render of a hand-built plan must not emit terminal
	// control/format characters from field values.
	evil := Plan{Notice: Notice, Rows: []Row{{
		ID: "perm-x", Tier: "P1", Class: ClassRead, Method: "GET",
		Path: "/a\x1b[31m/{id}", Owner: "al\x1b[2Jice", AccessedAs: "bob",
		Relation: RelationEqual, Expectation: ExpectDenied, AuthzMatrixKind: "read",
	}}}
	if strings.Contains(RenderText(evil), "\x1b") {
		t.Fatal("render emits raw escape sequences from plan fields")
	}
}

// Bounds/DoS: unbounded Shared/ExcludeParamNames lists
// (isShared was O(pairs x rules)), an unbounded MaxRows
// raise, and operations carrying hundreds of refs copied
// into every row.
func TestReviewBounds(t *testing.T) {
	shared := make([]Sharing, 5000)
	for i := range shared {
		shared[i] = Sharing{Owner: "alice", SharedWith: []string{"bob"}}
	}
	if _, err := BuildRequest(Request{Operations: ops(), Identities: twoUsers(), Options: Options{Shared: shared}}); err == nil {
		t.Error("unbounded shared list accepted")
	}
	exclude := make([]string, 5000)
	for i := range exclude {
		exclude[i] = fmt.Sprintf("p%d", i)
	}
	if _, err := BuildRequest(Request{Operations: ops(), Identities: twoUsers(), Options: Options{ExcludeParamNames: exclude}}); err == nil {
		t.Error("unbounded exclude list accepted")
	}
	if _, err := BuildRequest(Request{Operations: ops(), Identities: twoUsers(), Options: Options{MaxRows: 999999999}}); err == nil {
		t.Error("unbounded max_rows accepted")
	}
	var sb strings.Builder
	sb.WriteString("/x")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&sb, "/{p%d}", i)
	}
	if _, err := BuildRequest(Request{
		Operations: []models.Operation{{Method: "GET", Path: sb.String()}},
		Identities: twoUsers(),
	}); err == nil {
		t.Error("operation with 200 object refs accepted")
	}
}
