package apicost

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 12 (2026-12-16): adversarial FP/TP shapes.

func hardPOST(body string) []models.Exchange {
	return []models.Exchange{ex("alice", "POST", "http://h.test/graphql", 200, body, `{}`)}
}

func TestHardeningGraphQLArgumentsAreNotAliases(t *testing.T) {
	var args strings.Builder
	for i := 0; i < 25; i++ {
		fmt.Fprintf(&args, "arg%d: %d, ", i, i)
	}
	q := `{"query":"query($id: ID, $n: Int) { user(id: $id, filter: {status: ACTIVE, kind: FULL}, ` +
		args.String() + `) { id name } }"}`
	if e := find(Analyze(hardPOST(q)), VerdictExpensiveGraphQLServe); e != nil {
		t.Fatalf("argument names counted as aliases: %+v", e)
	}
	var sel strings.Builder
	for i := 0; i < GraphQLAliasThreshold; i++ {
		fmt.Fprintf(&sel, "a%d: field(arg: %d) ", i, i)
	}
	q = `{"query":"{ ` + sel.String() + `}"}`
	e := find(Analyze(hardPOST(q)), VerdictExpensiveGraphQLServe)
	if e == nil || e.Kind != KindGraphQLAliases || e.MaxObserved != GraphQLAliasThreshold {
		t.Fatalf("true aliases missed: %+v", e)
	}
	deep := strings.Repeat("{", 15)
	gql := "{ f(arg: \"\"\"" + deep + "\\\"\"\"" + deep + "\"\"\") { id } } # " + deep
	q = `{"query":` + strconv.Quote(gql) + `}`
	if e := find(Analyze(hardPOST(q)), VerdictExpensiveGraphQLServe); e != nil {
		t.Fatalf("string/comment braces counted: %+v", e)
	}
}

func TestHardeningPaginationShapes(t *testing.T) {
	for _, url := range []string{
		"http://h.test/api?pagination[limit]=5000",
		"http://h.test/api?limit[]=5000",
		"http://h.test/api?a=1;limit=5000",
		"http://h.test/api?limit=5000;page=2",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", url, 200, "", `[]`)})
		if find(entries, VerdictLargePageServed) == nil {
			t.Fatalf("%s: large page missed: %+v", url, entries)
		}
	}
	for _, body := range []string{
		`{"limit":5000,"limit":10}`,
		`{"limit":10,"limit":5000}`,
		`{"pagination":{"limit":5000,"limit":10}}`,
	} {
		if find(Analyze(hardPOST(body)), VerdictLargePageServed) == nil {
			t.Fatalf("%s: duplicate-key large page missed", body)
		}
	}
	for _, v := range []string{"Inf", "%2BInf", "-Inf", "Infinity", "1000abc", "1_000", "0x3e8"} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "http://h.test/api?limit="+v, 200, "", `[]`)})
		if len(entries) != 0 {
			t.Fatalf("limit=%s flagged: %+v", v, entries)
		}
	}
	entries := Analyze([]models.Exchange{ex("alice", "POST", "http://h.test/api", 200, "a=1;limit=5000", `{}`)})
	if find(entries, VerdictLargePageServed) == nil {
		t.Fatalf("form semicolon limit missed: %+v", entries)
	}
}

func TestHardeningUnpaginatedListShapes(t *testing.T) {
	big := "[" + strings.Repeat("1,", 149) + "2]"
	for _, resp := range []string{
		`{"data":{"items":` + big + `}}`,
		`{"data":{"data":` + big + `}}`,
		`{"items":[1],"items":` + big + `}`,
		`{"items":` + big + `,"items":[1]}`,
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "http://h.test/api", 200, "", resp)})
		if find(entries, VerdictUnpaginatedListServed) == nil {
			t.Fatalf("nested/duplicate list missed: %.40s %+v", resp, entries)
		}
	}
	for _, url := range []string{
		"http://h.test/api?limit=",
		"http://h.test/api?limit=abc",
		"http://h.test/api?cursor=",
		"http://h.test/api?page=xyz",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", url, 200, "", big)})
		if find(entries, VerdictUnpaginatedListServed) == nil {
			t.Fatalf("%s suppressed unpaginated list: %+v", url, entries)
		}
	}
	entries := Analyze([]models.Exchange{ex("alice", "GET", "http://h.test/api?limit=10", 200, "", big)})
	if find(entries, VerdictUnpaginatedListServed) != nil {
		t.Fatalf("paginated list flagged: %+v", entries)
	}
}

func TestHardeningHugeAndBoundary(t *testing.T) {
	if e := Analyze([]models.Exchange{ex("alice", "GET", "http://h.test/a?limit=999", 200, "", `[]`)}); len(e) != 0 {
		t.Fatalf("999 flagged: %+v", e)
	}
	huge := strings.Repeat("9", 5000)
	entries := Analyze([]models.Exchange{ex("alice", "GET", "http://h.test/a?limit="+huge, 200, "", `[]`)})
	if find(entries, VerdictLargePageServed) == nil {
		t.Fatalf("huge limit missed: %+v", entries)
	}
	deep := strings.Repeat(`{"a":`, 500) + `{"limit":5000}` + strings.Repeat("}", 500)
	_ = Analyze(hardPOST(deep))
	entries = Analyze([]models.Exchange{ex("alice", "GET", "http://h.test/a?ｌｉｍｉｔ=5000", 200, "", `[]`)})
	if len(entries) != 0 {
		t.Fatalf("fullwidth limit flagged: %+v", entries)
	}
}
