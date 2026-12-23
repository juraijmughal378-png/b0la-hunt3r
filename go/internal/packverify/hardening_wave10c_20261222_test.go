package packverify

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Wave10C (2026-12-22) tamper hardening. Each test pins
// a gap found by probing the sealed-pack verifier the
// way a tamperer (or a hostile pack directory) would.

// encoding/json matches struct fields case-insensitively,
// so a case-variant key overrode the exact one (last
// wins) despite DisallowUnknownFields: the manifest's
// meaning depended on the reader, the exact ambiguity
// duplicate-key rejection exists to prevent.
func TestWave10CParseManifestRejectsCaseVariantKeys(t *testing.T) {
	hash := strings.Repeat("0", 64)
	entry := fmt.Sprintf(`{"name":"a.txt","size":1,"sha256":%q}`, hash)
	for _, raw := range []string{
		// Case-variant duplicate overriding schema_version.
		fmt.Sprintf(`{"schema_version":1,"SCHEMA_VERSION":999,"algorithm":%q,"files":[%s],"chain_sha256":%q}`,
			Algorithm, entry, hash),
		// Lone case-variant key accepted as "strict".
		fmt.Sprintf(`{"Schema_Version":1,"algorithm":%q,"files":[%s],"chain_sha256":%q}`,
			Algorithm, entry, hash),
		fmt.Sprintf(`{"schema_version":1,"ALGORITHM":%q,"files":[%s],"chain_sha256":%q}`,
			Algorithm, entry, hash),
		// Entry-level variants, incl. an overriding duplicate.
		fmt.Sprintf(`{"schema_version":1,"algorithm":%q,"files":[{"name":"a.txt","Name":"b.txt","size":1,"sha256":%q}],"chain_sha256":%q}`,
			Algorithm, hash, hash),
		fmt.Sprintf(`{"schema_version":1,"algorithm":%q,"files":[{"NAME":"a.txt","size":1,"sha256":%q}],"chain_sha256":%q}`,
			Algorithm, hash, hash),
		// Unicode-escaped spelling of a duplicate key.
		fmt.Sprintf(`{"schema_version":1,"schema_\u0076ersion":1,"algorithm":%q,"files":[%s],"chain_sha256":%q}`,
			Algorithm, entry, hash),
	} {
		if _, err := ParseManifest([]byte(raw)); err == nil {
			t.Errorf("ParseManifest accepted case-variant/escaped keys: %s", raw)
		}
	}
	// Exact spelling still parses (no over-rejection).
	good := fmt.Sprintf(`{"schema_version":1,"algorithm":%q,"files":[%s],"chain_sha256":%q}`,
		Algorithm, entry, hash)
	if _, err := ParseManifest([]byte(good)); err != nil {
		t.Errorf("ParseManifest rejected exact keys: %v", err)
	}
}

// Names that collide with the manifest itself or hide
// inside another file on the filesystem the pack is
// extracted to must not seal or verify.
func TestWave10CUnportableNamesRefused(t *testing.T) {
	for _, name := range []string{
		"MANIFEST.JSON", "Manifest.json", "manifest.JSON",
		"report.md:hidden", // NTFS alternate data stream
		"a<b>.txt", "a>b.txt", `a"b.txt`, "a|b.txt",
		"a?b.txt", "a*b.txt",
		"cafe\u0301.md", // NFD: collides with NFC twin
	} {
		if _, err := BuildManifest(map[string][]byte{name: []byte("x")}); err == nil {
			t.Errorf("BuildManifest accepted unportable name %q", name)
		}
	}
	// The composed (NFC) spelling remains allowed.
	if _, err := BuildManifest(map[string][]byte{"caf\u00e9.md": []byte("x")}); err != nil {
		t.Errorf("BuildManifest rejected NFC name: %v", err)
	}
	// Verifier side: a hand-built manifest covering a
	// case-variant manifest name, chain recomputed so
	// only the collision is wrong, must not verify.
	files := map[string][]byte{"MANIFEST.JSON": []byte("x")}
	m := Manifest{SchemaVersion: SchemaVersion, Algorithm: Algorithm,
		Files: []FileEntry{{Name: "MANIFEST.JSON", Size: 1, SHA256: hashOf(files["MANIFEST.JSON"])}}}
	m.ChainSHA256 = chainOf(m.Files)
	if res := VerifyFiles(m, files); res.Valid {
		t.Fatal("case-variant manifest name verified")
	}
}

// A raw canary marker or credential riding in a file
// name was echoed verbatim in problems and errors: the
// standalone verifier leaked what evidenceindex already
// redacted.
func TestWave10CMarkerAndSecretNamesNeverEchoed(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	secret := "hunter2secretvalue"

	dir := writePackDir(t, packFiles(t), true)
	for _, name := range []string{marker + ".txt", "password=" + secret + ".txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res := VerifyDir(dir)
	if res.Valid {
		t.Fatal("pack with uncovered extra files verified")
	}
	joined := strings.Join(res.Problems, "\n")
	if strings.Contains(joined, marker) || strings.Contains(joined, secret) {
		t.Fatalf("raw marker/secret echoed in problems: %q", joined)
	}
	if !slices.IsSorted(res.Problems) {
		t.Fatalf("problems not sorted after redaction: %v", res.Problems)
	}

	// VerifyFiles (pure core) redacts the same way, and
	// two spellings of one marker deduplicate to a
	// single problem rather than two raw echoes.
	m, err := BuildManifest(packFiles(t))
	if err != nil {
		t.Fatal(err)
	}
	tampered := packFiles(t)
	tampered[marker+".txt"] = []byte("x")
	tampered["b0la_canary_0123456789abcdef0123456789abcdef.txt"] = []byte("x")
	res = VerifyFiles(m, tampered)
	joined = strings.Join(res.Problems, "\n")
	if strings.Contains(joined, "0123456789abcdef0123456789abcdef") {
		t.Fatalf("raw marker hex echoed by VerifyFiles: %q", joined)
	}
	for i := 1; i < len(res.Problems); i++ {
		if res.Problems[i] == res.Problems[i-1] {
			t.Fatalf("duplicate problem after redaction: %v", res.Problems)
		}
	}

	// Error paths: an invalid name carrying a marker,
	// and a manifest whose unknown field is a marker.
	if _, err := BuildManifest(map[string][]byte{marker + ":x": []byte("x")}); err == nil ||
		strings.Contains(err.Error(), marker) {
		t.Errorf("BuildManifest error = %v, want redacted-name error", err)
	}
	raw := fmt.Sprintf(`{"schema_version":1,%q:true}`, marker)
	if _, err := ParseManifest([]byte(raw)); err == nil ||
		strings.Contains(err.Error(), marker) {
		t.Errorf("ParseManifest error = %v, want redacted-field error", err)
	}
	if _, err := BuildFromDir(dir); err != nil &&
		(strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), secret)) {
		t.Errorf("BuildFromDir error echoes marker/secret: %v", err)
	}
}

// Tamper matrix at directory level: every post-seal
// mutation shape must fail VerifyDir, naming a reason.
func TestWave10CVerifyDirTamperMatrix(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"swap report and replay contents": func(t *testing.T, dir string) {
			report, _ := os.ReadFile(filepath.Join(dir, ReportFile))
			replay, _ := os.ReadFile(filepath.Join(dir, ReplayFile))
			if err := os.WriteFile(filepath.Join(dir, ReportFile), replay, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, ReplayFile), report, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"delete required report": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, ReportFile)); err != nil {
				t.Fatal(err)
			}
		},
		"rename replay": func(t *testing.T, dir string) {
			if err := os.Rename(filepath.Join(dir, ReplayFile),
				filepath.Join(dir, "replay2.sh")); err != nil {
				t.Fatal(err)
			}
		},
		"truncate report": func(t *testing.T, dir string) {
			if err := os.Truncate(filepath.Join(dir, ReportFile), 0); err != nil {
				t.Fatal(err)
			}
		},
		"append to pack json": func(t *testing.T, dir string) {
			f, err := os.OpenFile(filepath.Join(dir, PackFile), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteString("\n"); err != nil {
				t.Fatal(err)
			}
		},
		"manifest replaced by directory": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, ManifestFile)); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, ManifestFile), 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"manifest replaced by symlink": func(t *testing.T, dir string) {
			raw, err := os.ReadFile(filepath.Join(dir, ManifestFile))
			if err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(t.TempDir(), "manifest.json")
			if err := os.WriteFile(outside, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(dir, ManifestFile)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(dir, ManifestFile)); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
		},
		"required file replaced by directory": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, ReplayFile)); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, ReplayFile), 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"chain hash edited only": func(t *testing.T, dir string) {
			raw, err := os.ReadFile(filepath.Join(dir, ManifestFile))
			if err != nil {
				t.Fatal(err)
			}
			m, err := ParseManifest(raw)
			if err != nil {
				t.Fatal(err)
			}
			m.ChainSHA256 = strings.Repeat("0", 64)
			out, err := m.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, ManifestFile), out, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"oversized manifest": func(t *testing.T, dir string) {
			raw, err := os.ReadFile(filepath.Join(dir, ManifestFile))
			if err != nil {
				t.Fatal(err)
			}
			padded := append([]byte(strings.Repeat(" ", MaxManifestBytes)), raw...)
			if err := os.WriteFile(filepath.Join(dir, ManifestFile), padded, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dir := writePackDir(t, packFiles(t), true)
			if res := VerifyDir(dir); !res.Valid {
				t.Fatalf("fresh pack must verify before tamper: %v", res.Problems)
			}
			mutate(t, dir)
			res := VerifyDir(dir)
			if res.Valid {
				t.Fatalf("%s verified as valid", name)
			}
			if len(res.Problems) == 0 {
				t.Fatalf("%s invalid with no problem named", name)
			}
		})
	}
}
