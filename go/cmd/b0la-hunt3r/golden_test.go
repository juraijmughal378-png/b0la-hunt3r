package main

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Golden-file tests for the four signals report surfaces
// (JSON, Markdown, HTML, SARIF) over one small fixed
// fixture: examples/adminpath-sample-export.json (4
// exchanges, 3 signals, 2 loud). The goldens in
// testdata/golden/ were generated from verified output and
// reviewed by hand before being committed: schema_version
// present, loud signals first, SARIF loud=warning /
// lesser=note and never error, "signals are not findings"
// on the face of both client reports.
//
// Regenerate only after reviewing the diff by hand:
//
//	go test ./cmd/b0la-hunt3r/ -run Golden -update-golden
//
// then inspect testdata/golden/ before keeping the change.
var updateGolden = flag.Bool("update-golden", false,
	"rewrite testdata/golden files from current output (review the diff by hand)")

const goldenFixture = "../../../examples/adminpath-sample-export.json"

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (regenerate with -update-golden after review)", path, err)
	}
	if got != string(want) {
		t.Fatalf("%s differs from golden %s\n--- got ---\n%s\n--- want ---\n%s",
			name, path, got, want)
	}
}

func TestSignalsJSONGolden(t *testing.T) {
	code, out, _ := runCLI("signals", "--json", goldenFixture)
	if code != 0 {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	checkGolden(t, "signals.json", out)
}

// TestSignalsJSONSchemaVersionField: the schema version is
// present, is calibrate.SchemaVersion (1), and the signals
// array is never null. (Already covered in part by
// TestSignalsJSONCommandMatchesCalibrateSchema; this pins
// the decoded shape, not just substrings.)
func TestSignalsJSONSchemaVersionField(t *testing.T) {
	code, out, _ := runCLI("signals", "--json", goldenFixture)
	if code != 0 {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	var decoded struct {
		SchemaVersion int `json:"schema_version"`
		Signals       []struct {
			Module  string `json:"module"`
			Verdict string `json:"verdict"`
			Subject string `json:"subject"`
			Loud    bool   `json:"loud"`
		} `json:"signals"`
	}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decode signals JSON: %v\n%s", err, out)
	}
	if decoded.SchemaVersion != 1 {
		t.Fatalf("schema_version = %d, want 1", decoded.SchemaVersion)
	}
	// 4 entries since wave 55 added the quiet bizflow
	// registration-flow inventory signal.
	if decoded.Signals == nil || len(decoded.Signals) != 4 {
		t.Fatalf("signals = %+v, want 4 entries", decoded.Signals)
	}
	if !decoded.Signals[0].Loud || decoded.Signals[3].Loud {
		t.Fatalf("loud-first order broken: %+v", decoded.Signals)
	}
}

func goldenReportFile(t *testing.T, flagName, goldenName string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), goldenName)
	code, out, errOut := runCLI("signals", flagName, path, goldenFixture)
	if code != 0 {
		t.Fatalf("exit=%d out=%s err=%s", code, out, errOut)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, goldenName, string(data))
}

func TestSignalsMarkdownGolden(t *testing.T) {
	goldenReportFile(t, "--md", "report.md")
}

func TestSignalsHTMLGolden(t *testing.T) {
	goldenReportFile(t, "--html", "report.html")
}

func TestSignalsSARIFGolden(t *testing.T) {
	goldenReportFile(t, "--sarif", "report.sarif")
	// Belt-and-braces on top of the byte comparison: signals
	// must never map to SARIF "error".
	data, err := os.ReadFile(filepath.Join("testdata", "golden", "report.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"level": "error"`) {
		t.Fatal("golden SARIF contains an error-level result; signals are not findings")
	}
}
