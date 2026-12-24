package evidenceindex

// Lane I (2026-12-24): a signed and an unsigned pack
// must not present the same in the index. The index
// records generated_at / reproduction counts and
// detached-signature-file presence only — it holds no
// key, never reads the signature file, and renders
// presence as explicitly not verified.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packsign"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

const signaturePresentCell = "signature file present (not verified — verify-pack --signature with out-of-band key)"

func signedV2Pack() proofcontract.Pack {
	pack := validPack()
	pack.SchemaVersion = proofcontract.SchemaVersion
	pack.GeneratedAt = "2026-12-24T10:05:00Z"
	pack.Reproduction.Runs = 3
	pack.Reproduction.RunTimestamps = []string{
		"2026-12-24T10:00:00Z",
		"2026-12-24T10:02:00Z",
		"2026-12-24T10:04:00Z",
	}
	return pack
}

func writeSignatureFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(`{"not":"read by the index"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSignedIndexPopulatesPackMetadata(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "pack")
	writePack(t, dir, signedV2Pack())

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	e := entryFor(t, entries, dir)
	if !e.Valid {
		t.Fatalf("v2 pack indexed invalid: %+v", e)
	}
	if e.GeneratedAt != "2026-12-24T10:05:00Z" ||
		e.ReproductionRuns != 3 || e.RunTimestamps != 3 {
		t.Fatalf("metadata not populated: %+v", e)
	}
	if e.SignedFilePresent {
		t.Fatalf("unsigned pack marked signed-file-present: %+v", e)
	}
	md := Markdown(entries)
	for _, want := range []string{
		"2026-12-24T10:05:00Z", "| 3 | 3 |",
		"no signature file present",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("index missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, signaturePresentCell) {
		t.Fatalf("unsigned pack rendered as signed:\n%s", md)
	}
}

func TestSignedIndexLegacyPackMetadata(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "pack")
	writePack(t, dir, validPack()) // v1: no generated_at/stamps

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	e := entryFor(t, entries, dir)
	if !e.Valid || e.GeneratedAt != "" ||
		e.ReproductionRuns != 2 || e.RunTimestamps != 0 {
		t.Fatalf("legacy metadata wrong: %+v", e)
	}
}

func TestSignedIndexSignatureBesidePackDir(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "pack")
	writePack(t, dir, signedV2Pack())
	// Detached signature beside the pack directory.
	writeSignatureFile(t, filepath.Join(root, packsign.SignatureFile))

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	e := entryFor(t, entries, dir)
	if !e.SignedFilePresent {
		t.Fatalf("beside signature not recorded: %+v", e)
	}
	// Presence alone neither validates nor invalidates.
	if !e.Valid {
		t.Fatalf("signature presence changed validity: %+v", e)
	}
	md := Markdown(entries)
	if !strings.Contains(md, signaturePresentCell) {
		t.Fatalf("index does not render unverified presence:\n%s", md)
	}
	if strings.Contains(md, "no signature file present") {
		t.Fatalf("signed-file pack also rendered unsigned:\n%s", md)
	}
}

func TestSignedIndexSignatureInsidePackDir(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "pack")
	writePack(t, dir, signedV2Pack())
	writeSignatureFile(t, filepath.Join(dir, packsign.SignatureFile))

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if e := entryFor(t, entries, dir); !e.SignedFilePresent {
		t.Fatalf("inside signature not recorded: %+v", e)
	}
	if md := Markdown(entries); !strings.Contains(md, signaturePresentCell) {
		t.Fatalf("index does not render unverified presence:\n%s", md)
	}
}

func TestSignedIndexNonRegularSignatureFileIgnored(t *testing.T) {
	for _, kind := range []string{"directory", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "pack")
			writePack(t, dir, signedV2Pack())
			sig := filepath.Join(dir, packsign.SignatureFile)
			if kind == "directory" {
				if err := os.Mkdir(sig, 0o755); err != nil {
					t.Fatal(err)
				}
			} else {
				target := filepath.Join(root, "elsewhere.json")
				writeSignatureFile(t, target)
				if err := os.Symlink(target, sig); err != nil {
					t.Fatal(err)
				}
			}
			entries, err := Scan(root)
			if err != nil {
				t.Fatal(err)
			}
			if e := entryFor(t, entries, dir); e.SignedFilePresent {
				t.Fatalf("%s named %s counted as signature file: %+v",
					kind, packsign.SignatureFile, e)
			}
		})
	}
}

func TestSignedIndexGeneratedAtRedacted(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "pack")
	pack := signedV2Pack()
	marker := "b0la-canary-" + strings.Repeat("0123456789abcdef", 2)
	pack.GeneratedAt = marker
	writePack(t, dir, pack)

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	e := entryFor(t, entries, dir)
	if e.Valid {
		t.Fatalf("marker-bearing generated_at indexed valid: %+v", e)
	}
	if strings.Contains(e.GeneratedAt, marker) ||
		strings.Contains(Markdown(entries), marker) {
		t.Fatalf("raw marker leaked via generated_at: %+v", e)
	}
	problemsContain(t, e, "generated_at contained a raw canary marker or secret")
}

func TestSignedIndexUnparseablePackStillRecordsPresence(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "pack")
	writeRaw(t, dir, []byte("{not json"))
	writeSignatureFile(t, filepath.Join(root, packsign.SignatureFile))

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	e := entryFor(t, entries, dir)
	if e.Valid || e.GeneratedAt != "" ||
		e.ReproductionRuns != 0 || e.RunTimestamps != 0 {
		t.Fatalf("unparseable pack contributed metadata: %+v", e)
	}
	if !e.SignedFilePresent {
		t.Fatalf("signature presence lost for unparseable pack: %+v", e)
	}
}

func TestSignedIndexManualEntryRendering(t *testing.T) {
	marker := "b0la-canary-" + strings.Repeat("fedcba9876543210", 2)
	md := Markdown([]Entry{
		{Dir: "/packs/a", Valid: true, SignedFilePresent: true,
			GeneratedAt:      "2026-12-24T10:05:00Z",
			ReproductionRuns: 3, RunTimestamps: 3},
		{Dir: "/packs/b", Valid: true},
		{Dir: "/packs/c", Valid: true, GeneratedAt: marker},
	})
	if !strings.Contains(md, signaturePresentCell) ||
		!strings.Contains(md, "no signature file present") {
		t.Fatalf("signed/unsigned manual entries render the same:\n%s", md)
	}
	if strings.Contains(md, marker) {
		t.Fatalf("raw marker leaked via manual generated_at:\n%s", md)
	}
	// The marker-bearing entry must not count as valid.
	if !strings.Contains(md, "- Valid: 2") ||
		!strings.Contains(md, "- Invalid: 1") {
		t.Fatalf("manual generated_at secret not invalidated:\n%s", md)
	}
}
