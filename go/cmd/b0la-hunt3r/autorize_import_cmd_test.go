package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutorizeImportCommand(t *testing.T) {
	code, out, _ := runCLI("autorize-import", "../../../examples/autorize-verdicts-sample.csv")
	if code != 0 || !strings.Contains(out, "indeterminate") || !strings.Contains(out, "sample-read-1") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	code, out, _ = runCLI("autorize-import", "--json", "../../../examples/autorize-verdicts-sample.csv")
	if code != 0 || !strings.Contains(out, `"sample-delete-1": "indeterminate"`) {
		t.Fatalf("json exit=%d out=%s", code, out)
	}
	if code, _, _ := runCLI("autorize-import"); code != 2 {
		t.Fatalf("no file exit=%d", code)
	}
	if code, _, _ := runCLI("autorize-import", "--json", "--csv", "x.csv"); code != 2 {
		t.Fatalf("both formats exit=%d", code)
	}
	// Credential-carrying export refused whole, secret not echoed.
	dir := t.TempDir()
	p := filepath.Join(dir, "v.csv")
	if err := os.WriteFile(p, []byte("case_id,authorization,verdict\nc1,Bearer SECRETVALUE,Bypassed!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("autorize-import", p)
	if code != 2 || strings.Contains(out+errOut, "SECRETVALUE") {
		t.Fatalf("credential export exit=%d out=%s err=%s", code, out, errOut)
	}
}
