package evidenceindex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// validPack mirrors proofcontract's own valid fixture:
// a confirmed cross-identity read that passes Validate.
func validPack() proofcontract.Pack {
	hash := strings.Repeat("a", 64)
	ex := func(role, identity string) proofcontract.Exchange {
		return proofcontract.Exchange{
			Role: role, Identity: identity, Method: "GET",
			URL: "https://api.example.test/items/42", Status: 200,
			RequestSHA256: hash, ResponseSHA256: hash, Redacted: true,
		}
	}
	return proofcontract.Pack{
		SchemaVersion: 1,
		Tool:          proofcontract.Tool{Name: "B0LA-HUNT3R", Version: "0.1.0"},
		Finding: proofcontract.Finding{
			Title: "Cross-identity read", Severity: "high",
			OWASP: "API1:2023", CWE: "CWE-359",
		},
		Identities: proofcontract.Identities{Owner: "alice", AccessedAs: "bob"},
		Canary:     proofcontract.Canary{MarkerSHA256: hash},
		Exchanges: []proofcontract.Exchange{
			ex(proofcontract.RoleOwnerBaseline, "alice"),
			ex(proofcontract.RoleAccessed, "bob"),
			ex(proofcontract.RoleReproduction, "bob"),
		},
		Oracle: proofcontract.Oracle{
			Verdict: proofcontract.VerdictConfirmed,
			Rule:    "canary hash in accessed response",
		},
		Reproduction: proofcontract.Reproduction{Runs: 2, SecondRunConfirmed: true},
		Safety: proofcontract.Safety{
			ScopeHosts: []string{"api.example.test"}, Methods: []string{"GET"},
			RedirectsFollowed: false, WritesExcluded: true,
		},
		Redaction:   proofcontract.Redaction{Attested: true, Fields: []string{"authorization", "cookie"}},
		Remediation: "Scope lookups by caller identity.",
	}
}

// writePack marshals pack as dir/evidence-pack.json,
// creating dir first.
func writePack(t *testing.T, dir string, pack proofcontract.Pack) {
	t.Helper()
	data, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	writeRaw(t, dir, data)
}

func writeRaw(t *testing.T, dir string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, PackFile), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func entryFor(t *testing.T, entries []Entry, dir string) Entry {
	t.Helper()
	for _, e := range entries {
		if e.Dir == dir {
			return e
		}
	}
	t.Fatalf("no entry for %s in %+v", dir, entries)
	return Entry{}
}

func problemsContain(t *testing.T, e Entry, want string) {
	t.Helper()
	for _, p := range e.Problems {
		if strings.Contains(p, want) {
			return
		}
	}
	t.Fatalf("entry %s problems %v missing %q", e.Dir, e.Problems, want)
}

func TestScanValidInvalidAndMissing(t *testing.T) {
	root := t.TempDir()

	validDir := filepath.Join(root, "b-valid")
	writePack(t, validDir, validPack())

	invalid := validPack()
	invalid.Finding.Title = "Same identity, no proof"
	invalid.Identities.AccessedAs = "alice"
	invalid.Remediation = ""
	invalidDir := filepath.Join(root, "a-invalid")
	writePack(t, invalidDir, invalid)

	missingDir := filepath.Join(root, "c-missing")
	if err := os.MkdirAll(missingDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// A plain file in root is not a pack and is ignored.
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("want 3 entries, got %d: %+v", len(entries), entries)
	}
	// Sorted by dir, regardless of creation order.
	for i := 1; i < len(entries); i++ {
		if entries[i-1].Dir >= entries[i].Dir {
			t.Fatalf("entries not sorted by dir: %+v", entries)
		}
	}

	got := entryFor(t, entries, validDir)
	if !got.Valid || len(got.Problems) != 0 {
		t.Fatalf("valid pack indexed as invalid: %+v", got)
	}
	if got.Title != "Cross-identity read" || got.Severity != "high" ||
		got.OWASP != "API1:2023" || got.CWE != "CWE-359" ||
		got.Owner != "alice" || got.AccessedAs != "bob" ||
		got.MarkerSHA256 != strings.Repeat("a", 64) ||
		got.Verdict != proofcontract.VerdictConfirmed ||
		got.Rule != "canary hash in accessed response" {
		t.Fatalf("valid entry fields wrong: %+v", got)
	}

	got = entryFor(t, entries, invalidDir)
	if got.Valid {
		t.Fatalf("invalid pack indexed as valid: %+v", got)
	}
	// Summary fields are still filled in from the parsed pack.
	if got.Title != "Same identity, no proof" || got.Owner != "alice" {
		t.Fatalf("invalid entry should keep summary fields: %+v", got)
	}
	problemsContain(t, got, "must differ")
	problemsContain(t, got, "remediation is required")

	got = entryFor(t, entries, missingDir)
	if got.Valid {
		t.Fatalf("missing pack indexed as valid: %+v", got)
	}
	problemsContain(t, got, "missing "+PackFile)
	if got.Title != "" || got.Verdict != "" {
		t.Fatalf("missing entry should have no summary fields: %+v", got)
	}
}

func TestScanRootItselfIsAPack(t *testing.T) {
	root := t.TempDir()
	writePack(t, root, validPack())

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("want 1 entry for root pack, got %d: %+v", len(entries), entries)
	}
	if entries[0].Dir != root || !entries[0].Valid {
		t.Fatalf("root pack entry wrong: %+v", entries[0])
	}
}

func TestScanContainerRootIsNotAnEntry(t *testing.T) {
	root := t.TempDir()
	writePack(t, filepath.Join(root, "only-pack"), validPack())

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Dir != filepath.Join(root, "only-pack") {
		t.Fatalf("container root must not be an entry: %+v", entries)
	}
}

func TestScanIgnoresDeeperNesting(t *testing.T) {
	root := t.TempDir()
	packDir := filepath.Join(root, "pack")
	writePack(t, packDir, validPack())
	// A pack nested inside a pack is below the one level
	// Scan walks and must not appear.
	writePack(t, filepath.Join(packDir, "nested"), validPack())

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Dir != packDir {
		t.Fatalf("nested pack must be ignored: %+v", entries)
	}
}

func TestScanUnparseablePack(t *testing.T) {
	root := t.TempDir()
	brokenDir := filepath.Join(root, "broken")
	writeRaw(t, brokenDir, []byte(`{"schema_version":1,"surprise":true}`))

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	got := entryFor(t, entries, brokenDir)
	if got.Valid {
		t.Fatalf("unparseable pack indexed as valid: %+v", got)
	}
	problemsContain(t, got, "cannot parse "+PackFile)
	if got.Title != "" {
		t.Fatalf("unparseable entry should have no summary fields: %+v", got)
	}
}

func TestScanEmptyRoot(t *testing.T) {
	entries, err := Scan(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("empty root must give no entries: %+v", entries)
	}
}

func TestScanBadRoot(t *testing.T) {
	if _, err := Scan(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("missing root must be an error")
	}

	file := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Scan(file); err == nil {
		t.Fatal("file root must be an error")
	}
}

func TestMarkdownCountsAndTable(t *testing.T) {
	root := t.TempDir()
	writePack(t, filepath.Join(root, "good"), validPack())
	if err := os.MkdirAll(filepath.Join(root, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	md := Markdown(entries)

	for _, want := range []string{
		"# Evidence pack index",
		"- Total: 2",
		"- Valid: 1",
		"- Invalid: 1",
		"| Dir | Title |",
		"Cross-identity read",
		"API1:2023",
		"CWE-359",
		"alice",
		"bob",
		"confirmed",
		"missing " + PackFile,
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestMarkdownEmpty(t *testing.T) {
	md := Markdown(nil)
	for _, want := range []string{"- Total: 0", "- Valid: 0", "- Invalid: 0", "No evidence packs found."} {
		if !strings.Contains(md, want) {
			t.Errorf("empty markdown missing %q:\n%s", want, md)
		}
	}
}

func TestMarkdownEscapesCells(t *testing.T) {
	entries := []Entry{{
		Dir:      "/packs/a",
		Title:    "Pipe | and\nnewline",
		Severity: "high",
		Valid:    false,
		Problems: []string{"one", "two"},
	}}
	md := Markdown(entries)
	if !strings.Contains(md, `Pipe \| and newline`) {
		t.Fatalf("cell not escaped:\n%s", md)
	}
	if !strings.Contains(md, "one; two") {
		t.Fatalf("problems not joined:\n%s", md)
	}
	// Empty fields render as "-", and the row stays one line.
	if !strings.Contains(md, "| - |") {
		t.Fatalf("empty cell should render as -:\n%s", md)
	}
	for _, line := range strings.Split(strings.TrimSpace(md), "\n") {
		if strings.HasPrefix(line, "| /packs/a") && !strings.HasSuffix(line, "|") {
			t.Fatalf("table row broken across lines: %q", line)
		}
	}
}

func TestScanIndexesReplayFindingSubdirs(t *testing.T) {
	// Replay out-dir layout: parent/finding-1-*/pack,
	// parent/finding-2-*/pack. Indexing the grandparent
	// must find both packs, not report parent invalid.
	root := t.TempDir()
	for _, name := range []string{"finding-1-get-a", "finding-2-get-b"} {
		dir := filepath.Join(root, "crapi-evidence", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, PackFile),
			[]byte(`{"title":"t","severity":"high"}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries=%d, want 2: %+v", len(entries), entries)
	}
	for _, e := range entries {
		if !strings.Contains(e.Dir, "finding-") {
			t.Fatalf("entry dir not a finding subdir: %s", e.Dir)
		}
	}
}
