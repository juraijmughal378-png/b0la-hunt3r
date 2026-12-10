package recorder

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadExchangesRejectsMalformed(t *testing.T) {
	cases := map[string]string{
		"not json":      `{`,
		"object":        `{"identity_label":"alice"}`,
		"null":          `null`,
		"missing field": `[{"identity_label":"alice","method":"GET","url":"http://lab/","status":200,"request_body":""}]`,
		"bad label":     `[{"identity_label":1,"method":"GET","url":"http://lab/","status":200,"request_body":"","response_body":""}]`,
		"bad method":    `[{"identity_label":"a","method":1,"url":"http://lab/","status":200,"request_body":"","response_body":""}]`,
		"bad url":       `[{"identity_label":"a","method":"GET","url":1,"status":200,"request_body":"","response_body":""}]`,
		"float status":  `[{"identity_label":"a","method":"GET","url":"http://lab/","status":200.5,"request_body":"","response_body":""}]`,
		"string status": `[{"identity_label":"a","method":"GET","url":"http://lab/","status":"200","request_body":"","response_body":""}]`,
		"bad req body":  `[{"identity_label":"a","method":"GET","url":"http://lab/","status":200,"request_body":1,"response_body":""}]`,
		"bad resp body": `[{"identity_label":"a","method":"GET","url":"http://lab/","status":200,"request_body":"","response_body":1}]`,
	}
	for name, content := range cases {
		path := filepath.Join(t.TempDir(), "export.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadExchanges(path); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := LoadExchanges(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing file must error")
	}
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte(`[]`), 0o600); err != nil {
		t.Fatal(err)
	}
	exchanges, err := LoadExchanges(empty)
	if err != nil || len(exchanges) != 0 {
		t.Fatalf("empty export = %v, %v", exchanges, err)
	}
}
