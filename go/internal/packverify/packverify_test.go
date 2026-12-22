package packverify

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

const testHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func validPackJSON(t *testing.T) []byte {
	t.Helper()
	ex := func(role, identity string) proofcontract.Exchange {
		return proofcontract.Exchange{
			Role: role, Identity: identity, Method: "GET",
			URL: "http://127.0.0.1:8888/notes/42", Status: 200,
			RequestSHA256: testHash, ResponseSHA256: testHash,
			Redacted: true,
		}
	}
	pack := proofcontract.Pack{
		SchemaVersion: proofcontract.SchemaVersion,
		Tool:          proofcontract.Tool{Name: "b0la-hunt3r", Version: "0.1.0"},
		Finding: proofcontract.Finding{
			Title:    "BOLA: bob accessed alice's private object",
			Severity: "high", OWASP: "API1:2023", CWE: "CWE-639",
		},
		Identities: proofcontract.Identities{Owner: "alice", AccessedAs: "bob"},
		Canary:     proofcontract.Canary{MarkerSHA256: testHash},
		Exchanges: []proofcontract.Exchange{
			ex(proofcontract.RoleOwnerBaseline, "alice"),
			ex(proofcontract.RoleAccessed, "bob"),
			ex(proofcontract.RoleReproduction, "bob"),
		},
		Oracle:       proofcontract.Oracle{Verdict: proofcontract.VerdictConfirmed, Rule: "canary_marker_match"},
		Reproduction: proofcontract.Reproduction{Runs: 2, SecondRunConfirmed: true},
		Safety: proofcontract.Safety{
			ScopeHosts: []string{"127.0.0.1:8888"}, Methods: []string{"GET"},
			WritesExcluded: true,
		},
		Redaction:   proofcontract.Redaction{Attested: true, Fields: []string{"authorization", "cookie", "canary_marker"}},
		Remediation: "Scope the object lookup by owner.",
	}
	if res := proofcontract.Validate(pack); !res.Valid {
		t.Fatalf("fixture pack must be valid: %v", res.Problems)
	}
	raw, err := json.MarshalIndent(pack, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func packFiles(t *testing.T) map[string][]byte {
	t.Helper()
	return map[string][]byte{
		PackFile:      validPackJSON(t),
		ReportFile:    []byte("# BOLA finding\n"),
		ReplayFile:    []byte("#!/bin/sh\ncurl -sS http://127.0.0.1:8888/notes/42\n"),
		"report.html": []byte("<html></html>\n"),
	}
}

func writePackDir(t *testing.T, files map[string][]byte, withManifest bool) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if withManifest {
		m, err := BuildFromDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := m.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ManifestFile), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestBuildAndVerifyFilesRoundTrip(t *testing.T) {
	files := packFiles(t)
	m, err := BuildManifest(files)
	if err != nil {
		t.Fatal(err)
	}
	if res := VerifyFiles(m, files); !res.Valid {
		t.Fatalf("round trip must verify: %v", res.Problems)
	}
	// Deterministic: same input, same manifest bytes.
	m2, err := BuildManifest(packFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := m.Marshal()
	b, _ := m2.Marshal()
	if string(a) != string(b) {
		t.Fatalf("manifest not deterministic:\n%s\n%s", a, b)
	}
	parsed, err := ParseManifest(a)
	if err != nil {
		t.Fatal(err)
	}
	if res := VerifyFiles(parsed, files); !res.Valid {
		t.Fatalf("parsed manifest must verify: %v", res.Problems)
	}
}

func TestVerifyFilesDetectsTampering(t *testing.T) {
	files := packFiles(t)
	m, err := BuildManifest(files)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(map[string][]byte){
		"edited replay script": func(f map[string][]byte) {
			f[ReplayFile] = []byte("#!/bin/sh\ncurl http://127.0.0.1:8888/notes/43\n")
		},
		"same-size edit": func(f map[string][]byte) {
			f[ReportFile] = []byte("# BOLA finding!\n")
		},
		"missing file": func(f map[string][]byte) { delete(f, ReplayFile) },
		"extra file":   func(f map[string][]byte) { f["notes.txt"] = []byte("x") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			tampered := packFiles(t)
			mutate(tampered)
			if res := VerifyFiles(m, tampered); res.Valid {
				t.Fatalf("%s must not verify", name)
			}
		})
	}
}

func TestVerifyFilesDetectsManifestEdits(t *testing.T) {
	files := packFiles(t)
	m, err := BuildManifest(files)
	if err != nil {
		t.Fatal(err)
	}
	// Editing an entry to match a tampered file still
	// breaks the chain unless the chain is rebuilt too.
	edited := m
	edited.Files = append([]FileEntry(nil), m.Files...)
	edited.Files[0].SHA256 = testHash
	if res := VerifyFiles(edited, files); res.Valid {
		t.Fatal("edited manifest entry must not verify")
	}
	// Reordering entries breaks canonical order + chain.
	reordered := m
	reordered.Files = append([]FileEntry(nil), m.Files...)
	reordered.Files[0], reordered.Files[1] = reordered.Files[1], reordered.Files[0]
	if res := VerifyFiles(reordered, files); res.Valid {
		t.Fatal("reordered manifest must not verify")
	}
	// Duplicate entry.
	dup := m
	dup.Files = append(append([]FileEntry(nil), m.Files...), m.Files[0])
	if res := VerifyFiles(dup, files); res.Valid {
		t.Fatal("duplicate manifest entry must not verify")
	}
	// Wrong algorithm / schema.
	bad := m
	bad.Algorithm = "md5"
	if res := VerifyFiles(bad, files); res.Valid {
		t.Fatal("unknown algorithm must not verify")
	}
}

func TestBuildManifestRejectsBadNames(t *testing.T) {
	for _, name := range []string{"", ManifestFile, "../escape", "sub/file", `a\b`, "..", "bad\x01name"} {
		if _, err := BuildManifest(map[string][]byte{name: []byte("x")}); err == nil {
			t.Fatalf("name %q must be rejected", name)
		}
	}
	if _, err := BuildManifest(nil); err == nil {
		t.Fatal("empty file set must be rejected")
	}
}

func TestParseManifestStrict(t *testing.T) {
	for _, raw := range []string{
		``, `[]`, `{"schema_version":1,"surprise":true}`, `{} {}`,
	} {
		if _, err := ParseManifest([]byte(raw)); err == nil {
			t.Fatalf("manifest %q must be rejected", raw)
		}
	}
}

func TestVerifyDirEndToEnd(t *testing.T) {
	dir := writePackDir(t, packFiles(t), true)
	res := VerifyDir(dir)
	if !res.Valid {
		t.Fatalf("fresh pack must verify: %v", res.Problems)
	}
	if res.Files != 4 || res.ChainSHA256 == "" {
		t.Fatalf("result must report coverage and chain: %+v", res)
	}
	// Tamper after the fact: replay.sh pointed elsewhere.
	if err := os.WriteFile(filepath.Join(dir, ReplayFile),
		[]byte("#!/bin/sh\ncurl http://evil.example/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := VerifyDir(dir); res.Valid {
		t.Fatal("tampered pack directory must not verify")
	}
}

func TestVerifyDirNoManifestFailsPlainly(t *testing.T) {
	dir := writePackDir(t, packFiles(t), false)
	res := VerifyDir(dir)
	if res.Valid {
		t.Fatal("pack without manifest must not verify")
	}
	joined := strings.Join(res.Problems, "\n")
	if !strings.Contains(joined, "no integrity manifest") {
		t.Fatalf("problem must name the missing manifest: %v", res.Problems)
	}
}

func TestVerifyDirContractBarStillRuns(t *testing.T) {
	files := packFiles(t)
	// Internally invalid pack (one reproduction run),
	// but manifest built over exactly these bytes:
	// integrity passes, contract must still fail it.
	files[PackFile] = []byte(strings.Replace(string(files[PackFile]),
		`"runs": 2`, `"runs": 1`, 1))
	dir := writePackDir(t, files, true)
	res := VerifyDir(dir)
	if res.Valid {
		t.Fatal("contract-invalid pack must not verify even with a matching manifest")
	}
	if !strings.Contains(strings.Join(res.Problems, "\n"), "reproduction.runs") {
		t.Fatalf("problems must carry the contract failure: %v", res.Problems)
	}
}

func TestVerifyDirRejectsSymlinkAndSubdir(t *testing.T) {
	dir := writePackDir(t, packFiles(t), true)
	outside := filepath.Join(t.TempDir(), "outside.sh")
	if err := os.WriteFile(outside, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, ReplayFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, ReplayFile)); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if res := VerifyDir(dir); res.Valid {
		t.Fatal("symlinked pack file must not verify")
	}

	dir2 := writePackDir(t, packFiles(t), true)
	if err := os.Mkdir(filepath.Join(dir2, "extra"), 0o700); err != nil {
		t.Fatal(err)
	}
	if res := VerifyDir(dir2); res.Valid {
		t.Fatal("pack directory with a subdirectory must not verify")
	}
}

func TestVerifyDirMissingRequiredArtefact(t *testing.T) {
	files := packFiles(t)
	delete(files, ReplayFile)
	dir := writePackDir(t, files, true)
	res := VerifyDir(dir)
	if res.Valid {
		t.Fatal("pack without replay.sh must not verify")
	}
	if !strings.Contains(strings.Join(res.Problems, "\n"), ReplayFile) {
		t.Fatalf("problems must name the missing artefact: %v", res.Problems)
	}
}
