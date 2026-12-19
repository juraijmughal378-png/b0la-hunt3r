package hpp

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests (2026-12-15). Three tests encode the
// documented contract and FAIL on real bugs (reported,
// not fixed here):
//  1. TestHardeningOpaqueIDValuesNeverPrinted — opaque /
//     separator-bearing / negative ID path segments print
//     verbatim in Template and Detail.
//  2. TestHardeningMethodCaseGroupsTogether — method case
//     is not normalised, so get/GET split and a served
//     shape does not suppress its refused twin.
//  3. TestHardeningJSONTypeDifferingDuplicates — JSON
//     duplicates whose values differ only in type
//     ("1" vs 1, "true" vs true) compare equal and are
//     not flagged.

func TestHardeningStatusBoundaries(t *testing.T) {
	cases := []struct {
		status  int
		verdict string // "" = no entry
	}{
		{-1, ""}, {0, ""}, {99, ""}, {100, ""}, {199, ""},
		{200, VerdictSecurityDuplicated}, {201, VerdictSecurityDuplicated},
		{299, VerdictSecurityDuplicated},
		{300, ""}, {301, ""}, {302, ""}, {307, ""}, {399, ""},
		{400, VerdictRefusedOnly}, {401, VerdictRefusedOnly},
		{403, VerdictRefusedOnly}, {404, VerdictRefusedOnly},
		{422, VerdictRefusedOnly}, {429, VerdictRefusedOnly},
		{499, VerdictRefusedOnly},
		{500, ""}, {503, ""},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/orders?id=1&id=2", tc.status, ""),
		})
		if tc.verdict == "" {
			if len(entries) != 0 {
				t.Errorf("status %d: entries=%+v, want none", tc.status, entries)
			}
			continue
		}
		if len(entries) != 1 || entries[0].Verdict != tc.verdict {
			t.Errorf("status %d: entries=%+v, want %s", tc.status, entries, tc.verdict)
		}
	}
}

func TestHardeningDeterministicAndImmutable(t *testing.T) {
	in := []models.Exchange{
		ex("bob", "GET", "https://api.example.test/v1/b?tag=a&tag=b&tag=c", 200, ""),
		ex("alice", "POST", "https://api.example.test/v1/a?id=1", 201, "id=2"),
		ex("alice", "GET", "https://api.example.test/v1/a?id=1&id=2", 400, ""),
		ex("carol", "POST", "https://api.example.test/v1/c", 200, `{"role":"a","role":"b"}`),
		ex("bob", "GET", "https://api.example.test/v1/b?tag=x&tag=y", 200, ""),
	}
	snapshot := append([]models.Exchange{}, in...)
	base := Analyze(in)
	if len(base) == 0 {
		t.Fatal("expected entries")
	}
	for i := 0; i < 50; i++ {
		if got := Analyze(in); !reflect.DeepEqual(got, base) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, base)
		}
	}
	rev := make([]models.Exchange, len(in))
	for i, e := range in {
		rev[len(in)-1-i] = e
	}
	if got := Analyze(rev); !reflect.DeepEqual(got, base) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", got, base)
	}
	if !reflect.DeepEqual(in, snapshot) {
		t.Fatal("input mutated")
	}
	// Mutating a returned entry must not poison re-runs.
	base[0].Identities[0] = "MUTATED"
	base[0].Statuses[0] = 999
	if got := Analyze(in); got[0].Identities[0] == "MUTATED" || got[0].Statuses[0] == 999 {
		t.Fatalf("returned slices alias shared state: %+v", got[0])
	}
}

func TestHardeningSecurityNameSpellings(t *testing.T) {
	for _, name := range []string{
		"id", "ID", "user_id", "userId", "USER-ID", "account_id",
		"tenant", "role", "admin", "amount", "price", "redirect",
		"url", "token", "owner",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x?"+name+"=a&"+name+"=b", 200, ""),
		})
		if e := find(entries, VerdictSecurityDuplicated, name, SourceQuery); e == nil || !e.Loud {
			t.Errorf("%s: entries=%+v, want loud security duplicate", name, entries)
		}
	}
	// Near misses stay quiet inventory. (2026-12-19:
	// user, owner_id and redirect_url moved to the loud
	// vocabulary — identity/navigation names duplicated
	// with different values are a bypass shape; see
	// TestH19SecurityVocabulary.)
	for _, name := range []string{"identity", "roles", "tokenize"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x?"+name+"=a&"+name+"=b", 200, ""),
		})
		if e := find(entries, VerdictDuplicated, name, SourceQuery); e == nil || e.Loud {
			t.Errorf("%s: entries=%+v, want quiet duplicate", name, entries)
		}
	}
}

func TestHardeningCrossSourceShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Security cross-source, copies summed.
		ex("alice", "POST", "https://api.example.test/v1/a?id=1&id=1", 200, "id=2"),
		// Non-security cross-source folds to quiet duplicated.
		ex("alice", "POST", "https://api.example.test/v1/b?tag=a", 200, "tag=b"),
		// JSON body cross-source.
		ex("alice", "POST", "https://api.example.test/v1/c?role=viewer", 200, `{"role":"admin"}`),
		// Same everywhere: benign.
		ex("alice", "POST", "https://api.example.test/v1/d?id=1", 200, "id=1"),
		// JSON object value is not comparable cross-source.
		ex("alice", "POST", "https://api.example.test/v1/e?id=1", 200, `{"id":{"x":1}}`),
	})
	if e := find(entries, VerdictCrossSource, "id", SourceQueryBody); e == nil || !e.Loud || e.MaxCopies != 3 {
		t.Errorf("security cross: %+v", entries)
	}
	if e := find(entries, VerdictDuplicated, "tag", SourceQueryBody); e == nil || e.Loud {
		t.Errorf("plain cross: %+v", entries)
	}
	if e := find(entries, VerdictCrossSource, "role", SourceQueryBody); e == nil {
		t.Errorf("json cross: %+v", entries)
	}
	if len(entries) != 3 {
		t.Errorf("entries=%+v, want exactly 3", entries)
	}
}

func TestHardeningJSONScannerEdges(t *testing.T) {
	quiet := []string{
		`{"id":1,"id":1}`,                 // same value
		`{"a":{"id":1,"id":2}}`,           // nested not counted
		`[{"id":1,"id":2}]`,               // top-level array not scanned
		`{"id":1,"id":2`,                  // truncated
		`{"id":1,"id":2} trailing`,        // trailing data
		`{"id":01,"id":2}`,                // invalid number
		`{"id":1,}`,                       // trailing comma
		"{'id':1,'id':2}",                 // single quotes
		`{"id":1 "id":2}`,                 // missing comma
		`{"id" 1,"id":2}`,                 // missing colon
		`{"id":tru,"id":2}`,               // bad literal
		`{"id":"unterminated,"id":2}`,     // unterminated string
		"{\"id\":\"bad\\x\",\"id\":2}",    // bad escape
		`{}`,                              // empty object
		`{"id":[1,2],"id":[1, 2]}`,        // composite same modulo formatting
		`{"id":{"a":1},"id":{ "a" : 1 }}`, // composite same modulo formatting
	}
	for _, body := range quiet {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/v1/x", 200, body),
		})
		if len(entries) != 0 {
			t.Errorf("body %s: entries=%+v, want none", body, entries)
		}
	}
	loud := []string{
		`{"id":1,"id":2}`,
		`{"id":1,"i\u0064":2}`, // escaped key is same key
		`{"id":"a","id":"b"}`,
		`{"id":1,"id":1.0}`,       // numbers compare as written
		`{"id":[1,2],"id":[1,3]}`, // composite differs
		`{"id":null,"id":0}`,
		"  { \"id\" : 1 , \"id\" : 2 }  ",
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/v1/x", 200, body),
		})
		if e := find(entries, VerdictSecurityDuplicated, "id", SourceJSON); e == nil {
			t.Errorf("body %s: entries=%+v, want json security duplicate", body, entries)
		}
	}
	// Deep nesting must not crash and must not flag.
	deep := `{"a":` + strings.Repeat("[", 500) + strings.Repeat("]", 500) + `}`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/x", 200, deep),
	})
	if len(entries) != 0 {
		t.Errorf("deep body: %+v", entries)
	}
}

func TestHardeningContentTypeAndFormEdges(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exCT("alice", "POST", "https://api.example.test/v1/a", 200,
			"id=1&id=2", "application/x-www-form-urlencoded; charset=utf-8"),
		exCT("alice", "POST", "https://api.example.test/v1/b", 200,
			`{"id":1,"id":2}`, "APPLICATION/JSON; CHARSET=UTF-8"),
		exCT("alice", "POST", "https://api.example.test/v1/c", 200,
			"id=1&id=2", "multipart/form-data; boundary=x"),
		// Inferred form with encoded names/values.
		ex("alice", "POST", "https://api.example.test/v1/d", 200, "user%5Fid=1&user_id=2"),
		// Inferred form, same decoded value: quiet.
		ex("alice", "POST", "https://api.example.test/v1/e", 200, "tag=a+b&tag=a%20b"),
	})
	if find(entries, VerdictSecurityDuplicated, "id", SourceBody) == nil {
		t.Errorf("form CT: %+v", entries)
	}
	if find(entries, VerdictSecurityDuplicated, "id", SourceJSON) == nil {
		t.Errorf("json CT case: %+v", entries)
	}
	if find(entries, VerdictSecurityDuplicated, "user_id", SourceBody) == nil {
		t.Errorf("inferred form encoded: %+v", entries)
	}
	if len(entries) != 3 {
		t.Errorf("entries=%+v, want exactly 3", entries)
	}
}

func TestHardeningTemplateAndValueHygiene(t *testing.T) {
	secret := "s3cr3t-value-12345"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://user:"+secret+"@api.example.test/v1/users/12345678-1234-1234-1234-123456789abc/orders?id="+secret+"&id=other#frag",
			200, ""),
		ex("alice", "GET",
			"https://api.example.test/v1/reset/0123456789abcdef0123456789abcdef?id=1&id=2",
			200, ""),
		ex("alice", "GET",
			"https://api.example.test/v1/users/42/orders?id=1&id=2",
			200, ""),
	})
	for _, e := range entries {
		if strings.Contains(e.Template, secret) || strings.Contains(e.Detail(), secret) ||
			strings.Contains(e.Template, "user:") || strings.Contains(e.Template, "frag") {
			t.Errorf("entry leaks: %+v detail=%s", e, e.Detail())
		}
	}
	templates := map[string]bool{}
	for _, e := range entries {
		templates[e.Template] = true
	}
	if !templates["/v1/users/{id}/orders"] {
		t.Errorf("uuid/numeric templates not collapsed: %v", templates)
	}
	if !templates["/v1/reset/{redacted}"] {
		t.Errorf("token segment not folded: %v", templates)
	}
}

func TestHardeningAggregationAndRefusedSuppressionOrder(t *testing.T) {
	// Served after refused, and refused after served:
	// either way no refused-only twin survives.
	for _, order := range [][]int{{400, 200}, {200, 400}} {
		var in []models.Exchange
		for _, st := range order {
			in = append(in, ex("alice", "GET", "https://api.example.test/v1/x?id=1&id=2", st, ""))
		}
		entries := Analyze(in)
		if len(entries) != 1 || entries[0].Verdict != VerdictSecurityDuplicated || entries[0].Hits != 1 {
			t.Errorf("order %v: %+v", order, entries)
		}
	}
	// Many hits aggregate; identities/statuses sorted+deduped.
	var in []models.Exchange
	for i := 0; i < 100; i++ {
		in = append(in, ex(fmt.Sprintf("user%d", i%3), "GET",
			"https://api.example.test/v1/x?tag=a&tag=b&tag=c", 200+i%2, ""))
	}
	entries := Analyze(in)
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictDuplicatedMany || !e.Loud || e.Hits != 100 || e.MaxCopies != 3 ||
		strings.Join(e.Identities, ",") != "user0,user1,user2" ||
		len(e.Statuses) != 2 || e.Statuses[0] != 200 || e.Statuses[1] != 201 {
		t.Fatalf("aggregate wrong: %+v", e)
	}
}

// BUG 1: identifier values in the path print verbatim
// when the segment is opaque/separator-bearing/negative,
// violating the value-free contract (same class fixed in
// chainleak/shadow on 2026-12-15).
func TestHardeningOpaqueIDValuesNeverPrinted(t *testing.T) {
	for _, seg := range []string{
		"wallet-abcdef-123", "wallet_abcdef_123", "wallet.abcdef.123",
		"a1b2c3d4e5", "-123456",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/wallets/"+seg+"?id=1&id=2", 200, ""),
		})
		if len(entries) != 1 {
			t.Fatalf("seg %s: entries=%+v", seg, entries)
		}
		if strings.Contains(entries[0].Template, seg) || strings.Contains(entries[0].Detail(), seg) {
			t.Errorf("seg %s printed verbatim: template=%q", seg, entries[0].Template)
		}
	}
}

// BUG 2: method case is not normalised. get/GET are the
// same method; splitting them also breaks refused-only
// suppression (served GET + refused get leaves both).
func TestHardeningMethodCaseGroupsTogether(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "get", "https://api.example.test/v1/x?id=1&id=2", 200, ""),
		ex("bob", "GET", "https://api.example.test/v1/x?id=3&id=4", 200, ""),
		ex("alice", "Get", "https://api.example.test/v1/x?id=1&id=2", 400, ""),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v, want one grouped entry", entries)
	}
	if entries[0].Method != "GET" || entries[0].Hits != 2 ||
		entries[0].Verdict != VerdictSecurityDuplicated {
		t.Fatalf("grouped entry wrong: %+v", entries[0])
	}
}

// BUG 3: JSON duplicates differing only in value type
// compare equal ("1" vs 1) because strings decode bare
// and numbers keep raw token text. Different JSON values
// are different copies — layers may read either type.
func TestHardeningJSONTypeDifferingDuplicates(t *testing.T) {
	for _, body := range []string{
		`{"id":"1","id":1}`,
		`{"admin":"true","admin":true}`,
		`{"id":"null","id":null}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/v1/x", 200, body),
		})
		if len(entries) != 1 || entries[0].Source != SourceJSON {
			t.Errorf("body %s: entries=%+v, want one json duplicate", body, entries)
		}
	}
}
