package main

import (
	"strings"
	"testing"
)

func TestGQLLiveCommandModes(t *testing.T) {
	code, out, _ := runCLI("gql-live")
	if code != 0 || !strings.Contains(out, "deleteDocument") ||
		!strings.Contains(out, "CONFIRMED") || !strings.Contains(out, "controlled local lab") {
		t.Fatalf("vulnerable exit=%d out=%s", code, out)
	}
	code, out, _ = runCLI("gql-live", "--mode", "defended")
	if code != 0 || strings.Contains(out, " CONFIRMED") || !strings.Contains(out, "NOT_CONFIRMED") {
		t.Fatalf("defended exit=%d out=%s", code, out)
	}
	code, out, _ = runCLI("gql-live", "--mode", "partial")
	if code != 0 || !strings.Contains(out, "node") {
		t.Fatalf("partial exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("gql-live", "--mode", "nope"); code != 2 {
		t.Fatalf("bad mode exit=%d, want 2", code)
	}
	if code, _, _ := runCLI("gql-live", "--bogus"); code != 2 {
		t.Fatalf("bad flag exit=%d, want 2", code)
	}
}
