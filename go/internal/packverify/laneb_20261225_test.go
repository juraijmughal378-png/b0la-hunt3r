package packverify

// Lane B (2026-12-25) adversarial review. Holes found:
// (1) manifest.sig.json could be manifest-covered —
// BuildManifest sealed it and VerifyFiles verified it,
// presenting a covered "signature" no key could have
// produced for that chain (the signature signs the
// chain folded over its own bytes). (2) A sealed pack
// with empty/whitespace replay.sh and report.md
// verified clean. (3) key-/signature-/auth-/sig-
// <value> file names echoed the value raw in problems
// (the dash-secret pattern had not learned those names).
// Held probes: truncated/extended entry lists under the
// original chain, and same-size content swaps.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLaneBSignatureFileCannotBeCovered(t *testing.T) {
	for _, name := range []string{
		"manifest.sig.json", "MANIFEST.SIG.JSON", "Manifest.Sig.Json",
	} {
		files := packFiles(t)
		files[name] = []byte(`{"fake":true}`)
		if _, err := BuildManifest(files); err == nil {
			t.Errorf("BuildManifest sealed covered signature file %q", name)
		}
		// A crafted manifest covering it must not verify
		// either, even with a correctly folded chain.
		m := Manifest{
			SchemaVersion: SchemaVersion,
			Algorithm:     Algorithm,
			Files: []FileEntry{{
				Name:   name,
				Size:   int64(len(files[name])),
				SHA256: hashOf(files[name]),
			}},
		}
		m.ChainSHA256 = chainOf(m.Files)
		if res := VerifyFiles(m, map[string][]byte{name: files[name]}); res.Valid {
			t.Errorf("VerifyFiles verified covered signature file %q", name)
		}
	}
	// Inside a sealed pack directory it is an uncovered
	// extra, exactly as evidenceindex assumes.
	dir := writePackDir(t, packFiles(t), true)
	if err := os.WriteFile(filepath.Join(dir, signatureFile),
		[]byte(`{"fake":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := VerifyDir(dir); res.Valid {
		t.Fatalf("VerifyDir verified pack with inside signature file: %+v", res)
	}
}

func TestLaneBEmptyRequiredArtefactsRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		empty string
	}{
		{"empty replay", ReplayFile},
		{"empty report", ReportFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := packFiles(t)
			files[tc.empty] = []byte("  \n\t\n")
			dir := writePackDir(t, files, true)
			res := VerifyDir(dir)
			if res.Valid {
				t.Fatalf("VerifyDir verified pack with empty %s", tc.empty)
			}
			found := false
			for _, p := range res.Problems {
				if strings.Contains(p, tc.empty+" is empty") {
					found = true
				}
			}
			if !found {
				t.Fatalf("empty %s not named in problems: %v", tc.empty, res.Problems)
			}
		})
	}
	// A real pack still verifies.
	dir := writePackDir(t, packFiles(t), true)
	if res := VerifyDir(dir); !res.Valid {
		t.Fatalf("real pack refused: %+v", res)
	}
}

func TestLaneBDashSecretNamesNeverEchoed(t *testing.T) {
	secret := "fake" + strings.Repeat("x", 20)
	m, err := BuildManifest(packFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"key-" + secret + ".txt",
		"signature-" + secret + ".txt",
		"auth-" + secret + ".txt",
		"sig-" + secret + ".txt",
	} {
		res := VerifyFiles(m, map[string][]byte{name: []byte("x")})
		if strings.Contains(strings.Join(res.Problems, "\n"), secret) {
			t.Errorf("problems echoed dash-secret name %q: %v", name, res.Problems)
		}
	}
	// Prose compounds stay readable.
	for _, name := range []string{
		"key-rotation.txt", "signature-verification.txt", "auth-header.txt",
	} {
		res := VerifyFiles(m, map[string][]byte{name: []byte("x")})
		if !strings.Contains(strings.Join(res.Problems, "\n"), name) {
			t.Errorf("prose name %q redacted away: %v", name, res.Problems)
		}
	}
}

// Held probes: chain truncation/extension and swaps
// already failed closed before lane B.
func TestLaneBHeldProbes(t *testing.T) {
	files := packFiles(t)
	m, err := BuildManifest(files)
	if err != nil {
		t.Fatal(err)
	}
	trunc := m
	trunc.Files = m.Files[:len(m.Files)-1]
	if res := VerifyFiles(trunc, files); res.Valid {
		t.Error("truncated entry list verified under original chain")
	}
	ext := m
	ext.Files = append(append([]FileEntry{}, m.Files...),
		FileEntry{Name: "zzz.txt", Size: 1, SHA256: hashOf([]byte("x"))})
	files2 := packFiles(t)
	files2["zzz.txt"] = []byte("x")
	if res := VerifyFiles(ext, files2); res.Valid {
		t.Error("extended entry list verified under original chain")
	}
	a, b := []byte("aaaa"), []byte("bbbb")
	m2, err := BuildManifest(map[string][]byte{"a.txt": a, "b.txt": b})
	if err != nil {
		t.Fatal(err)
	}
	if res := VerifyFiles(m2, map[string][]byte{"a.txt": b, "b.txt": a}); res.Valid {
		t.Error("same-size content swap verified")
	}
}
