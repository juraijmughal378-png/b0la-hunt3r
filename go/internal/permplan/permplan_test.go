package permplan

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ops() []models.Operation {
	return []models.Operation{
		{Method: "GET", Path: "/notes/{id}", OperationID: "getNote"},
		{Method: "PUT", Path: "/notes/{id}", OperationID: "putNote"},
		{Method: "DELETE", Path: "/notes/{id}", OperationID: "deleteNote"},
		{Method: "GET", Path: "/notes", OperationID: "listNotes"},
		{Method: "POST", Path: "/notes", OperationID: "createNote"},
	}
}

func ids() []Identity {
	return []Identity{
		{Label: "alice", Privilege: Level(10)},
		{Label: "bob", Privilege: Level(10)},
		{Label: "admin", Role: models.RoleAdmin},
		{Label: "anonymous", Role: models.RoleAnonymous},
	}
}

func mustBuild(t *testing.T, req Request) Plan {
	t.Helper()
	plan, err := BuildRequest(req)
	if err != nil {
		t.Fatalf("BuildRequest: %v", err)
	}
	return plan
}

func TestEveryOrderedPairPerObjectOperation(t *testing.T) {
	plan := mustBuild(t, Request{Operations: ops(), Identities: ids()})
	// 3 testable ops; owners alice/bob/admin (anonymous
	// cannot own) x 3 accessed-as each = 9 per op.
	if len(plan.Rows) != 27 {
		t.Fatalf("rows = %d, want 27", len(plan.Rows))
	}
	if plan.Summary.TestableOperations != 3 || plan.Summary.Baselines != 12 || plan.Summary.SkippedPairs != 9 {
		t.Fatalf("summary = %+v", plan.Summary)
	}
	seen := map[string]bool{}
	for _, row := range plan.Rows {
		key := row.Method + " " + row.Path + " " + row.Owner + "->" + row.AccessedAs
		if seen[key] {
			t.Fatalf("duplicate row %s", key)
		}
		seen[key] = true
		if row.Owner == row.AccessedAs || row.Owner == "anonymous" {
			t.Fatalf("bad pair %s", key)
		}
		if len(row.ObjectRefs) != 1 || row.ObjectRefs[0] != (Ref{Location: "path", Name: "id", Inferred: true}) {
			t.Fatalf("refs = %+v", row.ObjectRefs)
		}
	}
	// Collection ops are stated untestable, not hidden.
	if len(plan.Untestable) != 2 {
		t.Fatalf("untestable = %+v", plan.Untestable)
	}
	for _, u := range plan.Untestable {
		if u.Reason != ReasonNoObjectRef {
			t.Fatalf("untestable reason = %s", u.Reason)
		}
	}
	if !strings.Contains(plan.Notice, "not a finding") || !strings.Contains(plan.Notice, "no traffic") {
		t.Fatalf("notice = %q", plan.Notice)
	}
}

func TestClassesByMethod(t *testing.T) {
	cases := []struct{ method, path, class, kind string }{
		{"GET", "/a/{id}", ClassRead, "read"},
		{"HEAD", "/a/{id}", ClassRead, "read"},
		{"QUERY", "/a/{id}", ClassRead, "read"},
		{"POST", "/a/{id}/comments", ClassWrite, "write"},
		{"PUT", "/a/{id}", ClassWrite, "write"},
		{"PATCH", "/a/{id}", ClassWrite, "write"},
		{"DELETE", "/a/{id}", ClassDelete, "write"},
		// Destructive action segments reclass for safety.
		{"GET", "/a/{id}/delete", ClassDelete, "write"},
		{"POST", "/a/{id}/delete", ClassDelete, "write"},
		{"GET", "/a/{id}/approve", ClassWrite, "write"},
		{"GET", "/a/{id}/transfer", ClassWrite, "write"},
		// Whole-word only; collections are not actions.
		{"GET", "/deleted-items/{id}", ClassRead, "read"},
		{"GET", "/shareholder-report/{id}", ClassRead, "read"},
		{"GET", "/delete-requests/{id}", ClassRead, "read"},
	}
	for _, tc := range cases {
		plan := mustBuild(t, Request{
			Operations: []models.Operation{{Method: tc.method, Path: tc.path}},
			Identities: []Identity{{Label: "alice", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}},
		})
		if len(plan.Rows) != 2 {
			t.Fatalf("%s %s rows=%d untestable=%+v", tc.method, tc.path, len(plan.Rows), plan.Untestable)
		}
		row := plan.Rows[0]
		if row.Class != tc.class || row.AuthzMatrixKind != tc.kind {
			t.Errorf("%s %s class=%s kind=%s, want %s/%s", tc.method, tc.path, row.Class, row.AuthzMatrixKind, tc.class, tc.kind)
		}
		if (row.Class != ClassRead) != row.RequiresRestore {
			t.Errorf("%s %s RequiresRestore=%v class=%s", tc.method, tc.path, row.RequiresRestore, row.Class)
		}
	}
}

func TestRelationsAndExpectations(t *testing.T) {
	plan := mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{id}"}},
		Identities: ids(),
	})
	want := map[string][2]string{
		"alice->bob":       {RelationEqual, ExpectDenied},
		"alice->admin":     {RelationHigher, ExpectAllowed},
		"alice->anonymous": {RelationLower, ExpectDenied},
		"admin->alice":     {RelationLower, ExpectDenied},
		"admin->bob":       {RelationLower, ExpectDenied},
	}
	for _, row := range plan.Rows {
		key := row.Owner + "->" + row.AccessedAs
		if w, ok := want[key]; ok && (row.Relation != w[0] || row.Expectation != w[1]) {
			t.Errorf("%s = %s/%s, want %s/%s", key, row.Relation, row.Expectation, w[0], w[1])
		}
	}
	// Anonymous accessed-as outranks equal-privilege read.
	byPair := map[string]Row{}
	for _, r := range plan.Rows {
		byPair[r.Owner+"->"+r.AccessedAs] = r
	}
	if byPair["alice->anonymous"].Priority <= byPair["alice->bob"].Priority {
		t.Errorf("anonymous priority %d <= equal %d", byPair["alice->anonymous"].Priority, byPair["alice->bob"].Priority)
	}
	if byPair["alice->admin"].Tier != "P4" {
		t.Errorf("higher-privilege tier = %s, want P4", byPair["alice->admin"].Tier)
	}
}

func TestUnknownPrivilegeStatedNotHidden(t *testing.T) {
	plan := mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{id}"}},
		Identities: []Identity{
			{Label: "alice", Privilege: Level(10)},
			{Label: "mystery"},    // undeclared
			{Label: "from-model"}, // placeholder replaced below
		},
	})
	_ = plan
	plan = mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{id}"}},
		Identities: []Identity{
			{Label: "alice", Privilege: Level(10)},
			{Label: "mystery"},
			IdentityFromModel(models.Identity{Label: "carol", AuthHeaders: map[string]string{"Authorization": "Bearer should-never-appear"}}),
		},
	})
	if !reflect.DeepEqual(plan.UnknownPrivilege, []string{"carol", "mystery"}) {
		t.Fatalf("unknown = %v", plan.UnknownPrivilege)
	}
	if len(plan.Rows) != 6 {
		t.Fatalf("rows = %d, want 6 (unknown identities still planned)", len(plan.Rows))
	}
	for _, row := range plan.Rows {
		if row.Relation != RelationUnknown || row.Expectation != ExpectUnknown {
			t.Fatalf("row %s->%s relation=%s", row.Owner, row.AccessedAs, row.Relation)
		}
	}
	raw, _ := json.Marshal(plan)
	if strings.Contains(string(raw), "should-never-appear") || strings.Contains(RenderText(plan), "should-never-appear") {
		t.Fatal("credential material leaked into plan")
	}
}

func TestDeterministicRegardlessOfInputOrder(t *testing.T) {
	a := mustBuild(t, Request{Operations: ops(), Identities: ids()})
	revOps := ops()
	for i, j := 0, len(revOps)-1; i < j; i, j = i+1, j-1 {
		revOps[i], revOps[j] = revOps[j], revOps[i]
	}
	revIDs := ids()
	for i, j := 0, len(revIDs)-1; i < j; i, j = i+1, j-1 {
		revIDs[i], revIDs[j] = revIDs[j], revIDs[i]
	}
	b := mustBuild(t, Request{Operations: revOps, Identities: revIDs})
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("input order changed plan\nA=%+v\nB=%+v", a.Summary, b.Summary)
	}
	if RenderText(a) != RenderText(b) {
		t.Fatal("render differs by input order")
	}
	// Canonical row order.
	for i := 1; i < len(a.Rows); i++ {
		if rowLess(a.Rows[i], a.Rows[i-1]) {
			t.Fatalf("rows unsorted at %d", i)
		}
	}
}

func TestExplicitRefsBodyQueryHeaderGraphQL(t *testing.T) {
	plan := mustBuild(t, Request{
		Operations: []models.Operation{
			{Method: "POST", Path: "/graphql"},
			{Method: "GET", Path: "/search"},
			{Method: "GET", Path: "/things/{version}"},
		},
		Identities: []Identity{{Label: "alice", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}},
		ObjectRefs: []ObjectRef{
			{Method: "POST", Path: "/graphql", Location: "graphql_variable", Name: "noteId"},
			{Method: "POST", Path: "/graphql", Location: "body", Name: "variables.owner_id"},
			{Method: "get", Path: "search", Location: "query", Name: "user_id"},
			// Explicit ref overrides the non-object stoplist.
			{Method: "GET", Path: "/things/{version}", Location: "path", Name: "version"},
			// Orphan: spec drift, stated.
			{Method: "GET", Path: "/gone/{id}", Location: "path", Name: "id"},
			// Duplicate declaration collapses.
			{Method: "POST", Path: "/graphql", Location: "graphql_variable", Name: "noteId"},
		},
	})
	if plan.Summary.TestableOperations != 3 || len(plan.Rows) != 6 {
		t.Fatalf("summary=%+v rows=%d", plan.Summary, len(plan.Rows))
	}
	if len(plan.OrphanObjectRefs) != 1 || plan.OrphanObjectRefs[0].Path != "/gone/{id}" {
		t.Fatalf("orphans=%+v", plan.OrphanObjectRefs)
	}
	for _, row := range plan.Rows {
		if row.Path == "/graphql" && len(row.ObjectRefs) != 2 {
			t.Fatalf("graphql refs=%+v", row.ObjectRefs)
		}
	}
}

func TestNoPathInferenceAndExcludeParams(t *testing.T) {
	two := []Identity{{Label: "alice", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}}
	plan := mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/notes/{id}"}},
		Identities: two, Options: Options{NoPathInference: true},
	})
	if len(plan.Rows) != 0 || len(plan.Untestable) != 1 || !strings.Contains(plan.Untestable[0].Detail, "inference is disabled") {
		t.Fatalf("plan=%+v", plan)
	}
	plan = mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/tenants/{tenant}/notes/{id}"}},
		Identities: two, Options: Options{ExcludeParamNames: []string{"TENANT"}},
	})
	if len(plan.Rows) != 2 || len(plan.Rows[0].ObjectRefs) != 1 || plan.Rows[0].ObjectRefs[0].Name != "id" {
		t.Fatalf("rows=%+v", plan.Rows)
	}
	// Nested refs both planned, with swap-one-at-a-time note.
	plan = mustBuild(t, Request{
		Operations: []models.Operation{{Method: "GET", Path: "/tenants/{tenantId}/notes/{noteId}"}},
		Identities: two,
	})
	if len(plan.Rows[0].ObjectRefs) != 2 {
		t.Fatalf("nested refs=%+v", plan.Rows[0].ObjectRefs)
	}
}

func TestSharedBaselineSkippedWithReason(t *testing.T) {
	plan := mustBuild(t, Request{
		Operations: ops()[:1], Identities: ids(),
		Options: Options{Shared: []Sharing{{Owner: "alice", SharedWith: []string{"bob"}}}},
	})
	for _, row := range plan.Rows {
		if row.Owner == "alice" && row.AccessedAs == "bob" {
			t.Fatal("shared pair planned as row")
		}
	}
	found := false
	for _, sk := range plan.Skipped {
		if sk.Reason == ReasonSharedBaseline && sk.Owner == "alice" && sk.AccessedAs == "bob" {
			found = true
		}
	}
	if !found {
		t.Fatalf("skipped=%+v", plan.Skipped)
	}
	// Operation-scoped sharing does not leak to other ops.
	plan = mustBuild(t, Request{
		Operations: ops()[:2], Identities: ids(),
		Options: Options{Shared: []Sharing{{Method: "GET", Path: "/notes/{noteId}", Owner: "alice", SharedWith: []string{"bob"}}}},
	})
	putPlanned := false
	for _, row := range plan.Rows {
		if row.Method == "PUT" && row.Owner == "alice" && row.AccessedAs == "bob" {
			putPlanned = true
		}
		if row.Method == "GET" && row.Owner == "alice" && row.AccessedAs == "bob" {
			t.Fatal("op-scoped shared pair planned")
		}
	}
	if !putPlanned {
		t.Fatal("sharing leaked beyond its operation")
	}
}

func TestDuplicateRoutesAndInvalidOperations(t *testing.T) {
	plan := mustBuild(t, Request{
		Operations: []models.Operation{
			{Method: "GET", Path: "/notes/{noteId}"},
			{Method: "get", Path: "/notes/{id}/"},
			{Method: "GET", Path: "/notes/{id}?token=should-never-appear"},
			{Method: "", Path: "/notes/{id}"},
			{Method: "OPTIONS", Path: "/notes/{id}"},
			{Method: "TRACE", Path: "/notes/{id}"},
			{Method: "GET", Path: "/v/{version}/notes"},
		},
		Identities: []Identity{{Label: "alice", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}},
	})
	if plan.Summary.DuplicateRoutes != 1 || plan.Summary.InvalidOperations != 2 {
		t.Fatalf("summary=%+v", plan.Summary)
	}
	if len(plan.Rows) != 2 {
		t.Fatalf("rows=%d", len(plan.Rows))
	}
	reasons := map[string]int{}
	for _, u := range plan.Untestable {
		reasons[u.Reason]++
	}
	if reasons[ReasonOptions] != 1 || reasons[ReasonUnsupportedMethod] != 1 ||
		reasons[ReasonInvalidOperation] != 2 || reasons[ReasonNoObjectRef] != 1 {
		t.Fatalf("reasons=%v untestable=%+v", reasons, plan.Untestable)
	}
	raw, _ := json.Marshal(plan)
	if strings.Contains(string(raw), "should-never-appear") {
		t.Fatal("query credential copied into plan")
	}
}

func TestBoundsAreErrorsNotTruncation(t *testing.T) {
	many := make([]models.Operation, 100)
	for i := range many {
		many[i] = models.Operation{Method: "GET", Path: fmt.Sprintf("/r%d/{id}", i)}
	}
	_, err := BuildRequest(Request{Operations: many, Identities: ids(), Options: Options{MaxRows: 10}})
	if err == nil || !strings.Contains(err.Error(), "over the 10 bound") {
		t.Fatalf("err=%v", err)
	}
	tooManyIDs := make([]Identity, MaxIdentities+1)
	for i := range tooManyIDs {
		tooManyIDs[i] = Identity{Label: fmt.Sprintf("id%d", i), Privilege: Level(10)}
	}
	if _, err := BuildRequest(Request{Operations: ops(), Identities: tooManyIDs}); err == nil {
		t.Fatal("identity bound not enforced")
	}
	if _, err := BuildRequest(Request{Identities: ids()}); err != nil {
		t.Fatalf("zero operations should plan empty, got %v", err)
	}
}

func TestIdentityValidation(t *testing.T) {
	bad := [][]Identity{
		{},
		{{Label: ""}},
		{{Label: " alice"}},
		{{Label: "alice bob"}},
		{{Label: "Bearer abcdef"}},
		{{Label: "alice"}, {Label: "alice"}},
		{{Label: "alice", Role: "superuser"}},
		{{Label: "alice", Privilege: Level(-1)}},
		{{Label: "alice", Privilege: Level(10001)}},
		{{Label: "anon", Anonymous: true, Privilege: Level(10)}},
		{{Label: strings.Repeat("a", 129)}},
		{{Label: "alice\x1b[31m"}},
	}
	for i, identities := range bad {
		if _, err := BuildRequest(Request{Operations: ops(), Identities: identities}); err == nil {
			t.Errorf("case %d: expected error", i)
		} else if strings.Contains(err.Error(), "abcdef") {
			t.Errorf("case %d: error echoes credential-shaped label: %v", i, err)
		}
	}
	// Single identity: baselines only, honestly zero rows.
	plan := mustBuild(t, Request{Operations: ops()[:1], Identities: []Identity{{Label: "alice", Privilege: Level(10)}}})
	if len(plan.Rows) != 0 || plan.Summary.Baselines != 1 {
		t.Fatalf("plan=%+v", plan.Summary)
	}
}

func TestObjectRefValidation(t *testing.T) {
	two := []Identity{{Label: "alice", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}}
	bad := []ObjectRef{
		{Method: "GET", Path: "/a", Location: "header", Name: "Authorization"},
		{Method: "GET", Path: "/a", Location: "cookie", Name: "session"},
		{Method: "GET", Path: "/a", Location: "query", Name: "api-key"},
		{Method: "GET", Path: "/a", Location: "nowhere", Name: "id"},
		{Method: "GET", Path: "/a", Location: "query", Name: "id=42"},
		{Method: "GET", Path: "/a", Location: "query", Name: ""},
		{Method: "", Path: "/a", Location: "query", Name: "id"},
	}
	for i, ref := range bad {
		if _, err := BuildRequest(Request{Operations: ops(), Identities: two, ObjectRefs: []ObjectRef{ref}}); err == nil {
			t.Errorf("case %d: expected error for %+v", i, ref)
		}
	}
}

func TestParseRequestStrict(t *testing.T) {
	plan, err := ParseAndBuild([]byte(`{
		"operations":[{"method":"GET","path":"/notes/{id}","operation_id":"getNote"}],
		"identities":[{"label":"alice","privilege":10},{"label":"bob","role":"user"}]
	}`))
	if err != nil || len(plan.Rows) != 2 {
		t.Fatalf("plan=%+v err=%v", plan.Summary, err)
	}
	bad := []string{
		``,
		`{"operations":[],"identities":[{"label":"alice","token":"should-never-appear"}]}`,
		`{"operations":[],"identities":[{"label":"alice","auth_headers":{"Authorization":"x"}}]}`,
		`{"operations":[],"operations":[],"identities":[]}`,
		`{"operations":[],"identities":[]} {"extra":true}`,
		`{"operations":[],"identities":[{"label":"alice","privilege":"high"}]}`,
		`not json`,
	}
	for i, raw := range bad {
		if _, err := ParseAndBuild([]byte(raw)); err == nil {
			t.Errorf("case %d: expected error", i)
		} else if strings.Contains(err.Error(), "should-never-appear") {
			t.Errorf("case %d: error echoes secret: %v", i, err)
		}
	}
	// Privilege 0 is known, absent is unknown: distinct.
	plan, err = ParseAndBuild([]byte(`{
		"operations":[{"method":"GET","path":"/notes/{id}"}],
		"identities":[{"label":"zero","privilege":0},{"label":"alice","privilege":10}]
	}`))
	if err != nil || len(plan.UnknownPrivilege) != 0 {
		t.Fatalf("unknown=%v err=%v", plan.UnknownPrivilege, err)
	}
}

func TestRowIDStableAndByPriority(t *testing.T) {
	small := mustBuild(t, Request{Operations: ops()[:1], Identities: ids()})
	big := mustBuild(t, Request{Operations: ops(), Identities: ids()})
	idsInBig := map[string]bool{}
	for _, r := range big.Rows {
		idsInBig[r.ID] = true
	}
	for _, r := range small.Rows {
		if !idsInBig[r.ID] {
			t.Fatalf("row id %s changed when operations were added", r.ID)
		}
		if !strings.HasPrefix(r.ID, "perm-") || len(r.ID) != len("perm-")+12 {
			t.Fatalf("id=%s", r.ID)
		}
	}
	ordered := ByPriority(big.Rows)
	for i := 1; i < len(ordered); i++ {
		if ordered[i].Priority > ordered[i-1].Priority {
			t.Fatal("ByPriority not descending")
		}
	}
	if ordered[0].Class != ClassDelete {
		t.Fatalf("first by priority class=%s, want delete", ordered[0].Class)
	}
	// ByPriority must not reorder the plan itself.
	if big.Rows[0].Method != "DELETE" && false {
		t.Fatal("unreachable")
	}
	before := append([]Row{}, big.Rows...)
	_ = ByPriority(big.Rows)
	if !reflect.DeepEqual(before, big.Rows) {
		t.Fatal("ByPriority mutated input")
	}
}

func TestRenderTextSectionsAlwaysPresent(t *testing.T) {
	plan := mustBuild(t, Request{Operations: ops(), Identities: ids()})
	text := RenderText(plan)
	for _, want := range []string{"not a finding", "ROWS (27)", "UNTESTABLE BY SWAP (2)",
		"UNKNOWN PRIVILEGE (0)", "SKIPPED", ReasonSelfPair, ReasonAnonymousOwner} {
		if !strings.Contains(text, want) {
			t.Errorf("render missing %q", want)
		}
	}
	empty := mustBuild(t, Request{Identities: ids()})
	text = RenderText(empty)
	for _, want := range []string{"ROWS (0)", "(none)"} {
		if !strings.Contains(text, want) {
			t.Errorf("empty render missing %q", want)
		}
	}
}

func TestVerifyCatchesTampering(t *testing.T) {
	plan := mustBuild(t, Request{Operations: ops(), Identities: ids()})
	if err := plan.Verify(); err != nil {
		t.Fatal(err)
	}
	plan.Rows = plan.Rows[:len(plan.Rows)-1]
	if err := plan.Verify(); err == nil {
		t.Fatal("Verify accepted a dropped row")
	}
}

func BenchmarkBuild(b *testing.B) {
	operations := make([]models.Operation, 200)
	for i := range operations {
		operations[i] = models.Operation{Method: "GET", Path: fmt.Sprintf("/res%d/{id}", i)}
	}
	identities := []Identity{
		{Label: "alice", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)},
		{Label: "carol", Privilege: Level(10)}, {Label: "admin", Role: models.RoleAdmin},
		{Label: "anonymous", Role: models.RoleAnonymous}, {Label: "mystery"},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		plan, err := Build(operations, identities, nil)
		if err != nil || len(plan.Rows) != 200*5*5 {
			b.Fatalf("rows=%d err=%v", len(plan.Rows), err)
		}
	}
}

func BenchmarkParseAndBuild(b *testing.B) {
	raw := []byte(`{"operations":[{"method":"GET","path":"/notes/{id}"},{"method":"DELETE","path":"/notes/{id}"}],"identities":[{"label":"alice","privilege":10},{"label":"bob","privilege":10},{"label":"admin","role":"admin"}]}`)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := ParseAndBuild(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRequestJSONRoundTripAndParamSpellings(t *testing.T) {
	req := Request{
		Operations: []models.Operation{
			{Method: "GET", Path: "/notes/:id", OperationID: "colon"},
			{Method: "GET", Path: "/files/{fileId:[0-9]+}", OperationID: "regex"},
		},
		Identities: []Identity{{Label: "secretary", Privilege: Level(10)}, {Label: "bob", Privilege: Level(10)}},
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := ParseAndBuild(raw)
	if err != nil {
		t.Fatalf("round-trip: %v (%s)", err, raw)
	}
	if len(plan.Rows) != 4 {
		t.Fatalf("rows=%d untestable=%+v", len(plan.Rows), plan.Untestable)
	}
	names := map[string]bool{}
	for _, row := range plan.Rows {
		names[row.ObjectRefs[0].Name] = true
	}
	if !names["id"] || !names["fileId"] {
		t.Fatalf("param names=%v", names)
	}
}
