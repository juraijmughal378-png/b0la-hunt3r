package main

import (
	"strings"
	"testing"
)

func TestGQLPathsCommand(t *testing.T) {
	code, out, _ := runCLI("gql-paths", "../../../examples/graphql-sample-export.json")
	if code != 0 || !strings.Contains(out, "multi-path probe plan") ||
		!strings.Contains(out, "proof required") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "mutation updateProfile") &&
		strings.Contains(out, "p_updateProfile") {
		t.Fatalf("mutation rendered into read query:\n%s", out)
	}
	if code, _, _ := runCLI("gql-paths"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
}

func TestBenchManifestCommand(t *testing.T) {
	code, out, _ := runCLI("bench-manifest", "../../../examples/bench-manifest-sample.json")
	if code != 0 || !strings.Contains(out, "seal hash") ||
		!strings.Contains(out, "no result claimed") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("bench-manifest"); code != 2 {
		t.Fatalf("usage exit=%d", code)
	}
	if code, _, _ := runCLI("bench-manifest", "../../../examples/nope.json"); code != 2 {
		t.Fatalf("missing file exit=%d", code)
	}
}
