package graphql

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were the sort's operation/root
// field/endpoint tiebreaks, parseExchange's GET query
// variables and empty-operation skip, parseDocument's
// non-operation and brace-less forms and its inline
// fragment "on" branch, and collectIDVariables'
// array-of-objects walk.
func TestParseDocumentEdges(t *testing.T) {
	if typ, roots, _ := parseDocument("garbage text, no operation"); typ != "" || len(roots) != 0 {
		t.Fatalf("non-operation = %q, %v", typ, roots)
	}
	if typ, roots, _ := parseDocument("query Foo"); typ != "" || len(roots) != 0 {
		t.Fatalf("brace-less operation = %q, %v", typ, roots)
	}
	// Inline fragment: "... on Admin" is a type
	// condition, not a field; "user" stays the root.
	typ, roots, selected := parseDocument(`query { user { id ... on Admin { role } } }`)
	if typ != "query" || len(roots) != 1 || roots[0] != "user" {
		t.Fatalf("inline fragment = %q, %v", typ, roots)
	}
	for _, name := range selected {
		if name == "on" {
			t.Fatalf("selected must not contain 'on': %v", selected)
		}
	}
}

func TestAnalyzeEmptyOperationSkipped(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", URL: "https://api.example.test/graphql", Status: 200,
			RequestBody: `{"query": "mutation"}`, ResponseBody: `{}`},
	})
	if len(entries) != 0 {
		t.Fatalf("brace-less operation must be skipped: %+v", entries)
	}
}

func TestGetQueryWithVariables(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL:    "https://api.example.test/graphql?query=%7Buser%7Bid%7D%7D&variables=%7B%22userId%22%3A%22u-123%22%7D",
			Status: 200, ResponseBody: `{"data":{"user":{"id":"u-123"}}}`},
	})
	if len(entries) != 1 || entries[0].RootField != "user" {
		t.Fatalf("GET query entries = %+v", entries)
	}
	if len(entries[0].IDVariables) != 1 || entries[0].IDVariables[0] != "userId" {
		t.Fatalf("ID variables = %v", entries[0].IDVariables)
	}
}

func TestCollectIDVariablesArrayOfObjects(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", URL: "https://api.example.test/graphql", Status: 200,
			RequestBody:  `{"query": "mutation { updateUsers(input: $input) { ok } }", "variables": {"input": [{"userId": "u-1"}, {"orderId": "o-2"}]}}`,
			ResponseBody: `{"data":{"updateUsers":{"ok":true}}}`},
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if len(entries[0].IDVariables) != 2 {
		t.Fatalf("ID variables = %v, want userId and orderId", entries[0].IDVariables)
	}
}

func TestAnalyzeSortTiebreaks(t *testing.T) {
	body := func(q string) string { return `{"query": "` + q + `"}` }
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", URL: "https://api.example.test/z/graphql", Status: 200,
			RequestBody: body(`query { user { id } }`), ResponseBody: `{"data":{"user":{"id":"1"}}}`},
		{IdentityLabel: "alice", Method: "POST", URL: "https://api.example.test/a/graphql", Status: 200,
			RequestBody: body(`mutation { updateUser { ok } }`), ResponseBody: `{"data":{"updateUser":{"ok":true}}}`},
		{IdentityLabel: "alice", Method: "POST", URL: "https://api.example.test/a/graphql", Status: 200,
			RequestBody: body(`query { admin { id } }`), ResponseBody: `{"data":{"admin":{"id":"1"}}}`},
		{IdentityLabel: "alice", Method: "POST", URL: "https://api.example.test/a/graphql", Status: 200,
			RequestBody: body(`query { user { id } }`), ResponseBody: `{"data":{"user":{"id":"1"}}}`},
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %d, want 4: %+v", len(entries), entries)
	}
	// Same verdict rank for plain served entries:
	// operation, then root field, then endpoint.
	if entries[0].Operation != "mutation" || entries[0].RootField != "updateUser" {
		t.Fatalf("first = %s %s", entries[0].Operation, entries[0].RootField)
	}
	if entries[1].Operation != "query" || entries[1].RootField != "admin" {
		t.Fatalf("second = %s %s", entries[1].Operation, entries[1].RootField)
	}
	if entries[2].Operation != "query" || entries[2].RootField != "user" || entries[2].Endpoint != "/a/graphql" {
		t.Fatalf("third = %s %s %s", entries[2].Operation, entries[2].RootField, entries[2].Endpoint)
	}
	if entries[3].Endpoint != "/z/graphql" {
		t.Fatalf("fourth = %s", entries[3].Endpoint)
	}
}
