package main

// Lane R (2026-12-24): client-report must establish each
// pack's integrity labelling itself — sibling
// manifest.json verified via packverify, signature file
// presence recorded as present-but-not-verified, never
// an authenticity claim (no key reaches this command).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/clientreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packsign"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// cleanPackJSON is a contract-valid confirmed pack
// (legacy schema, hash-only, no raw marker or credential
// parameter) — unlike writePackFixture, whose pack is
// deliberately leaky for redaction tests and therefore
// fails packverify's contract bar.
const cleanPackJSON = `{
  "schema_version": 1,
  "tool": {"name": "b0la-hunt3r", "version": "0.1.0"},
  "finding": {"title": "BOLA: bob accessed alice's private object",
    "severity": "high", "owasp": "API1:2023", "cwe": "CWE-639"},
  "identities": {"owner": "alice", "accessed_as": "bob"},
  "canary": {"marker_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
  "exchanges": [
    {"role": "owner_baseline", "identity": "alice", "method": "GET",
     "url": "http://127.0.0.1:8888/api/vehicle/123", "status": 200,
     "request_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "response_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "redacted": true},
    {"role": "accessed", "identity": "bob", "method": "GET",
     "url": "http://127.0.0.1:8888/api/vehicle/123", "status": 200,
     "request_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "response_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "redacted": true},
    {"role": "reproduction", "identity": "bob", "method": "GET",
     "url": "http://127.0.0.1:8888/api/vehicle/123", "status": 200,
     "request_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "response_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
     "redacted": true}
  ],
  "oracle": {"verdict": "confirmed", "rule": "canary_marker",
    "detail": "marker hash present in accessed response"},
  "reproduction": {"runs": 2, "second_run_confirmed": true},
  "safety": {"scope_hosts": ["127.0.0.1:8888"], "methods": ["GET"],
    "writes_excluded": true},
  "redaction": {"attested": true, "fields": ["authorization"]},
  "remediation": "Scope the lookup by owner; return 404; add a two-user test."
}`

// writeSealedPackDir writes a contract-valid pack plus
// replay.sh/report.md into dir and seals it with a real
// manifest.json. Returns the pack file path.
func writeSealedPackDir(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	pack := filepath.Join(dir, packverify.PackFile)
	if err := os.WriteFile(pack, []byte(cleanPackJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		packverify.ReplayFile: "#!/bin/sh\n# replay\n",
		packverify.ReportFile: "# finding\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name),
			[]byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	manifest, err := packverify.BuildFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := manifest.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, packverify.ManifestFile),
		raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if res := packverify.VerifyDir(dir); !res.Valid {
		t.Fatalf("fixture pack dir does not verify: %v", res.Problems)
	}
	return pack
}

func TestClientReportPackIntegrityFor(t *testing.T) {
	root := t.TempDir()

	// Sealed pack, no signature anywhere: verified
	// manifest, signature absent.
	sealed := writeSealedPackDir(t, filepath.Join(root, "sealed"))
	if got := packIntegrityFor(sealed); got != (clientreport.PackIntegrity{
		Manifest:  clientreport.ManifestVerified,
		Signature: clientreport.SignatureAbsent,
	}) {
		t.Errorf("sealed pack integrity = %+v, want verified/absent", got)
	}

	// Tampered after sealing: manifest invalid.
	tampered := writeSealedPackDir(t, filepath.Join(root, "tampered"))
	if err := os.WriteFile(filepath.Join(root, "tampered",
		packverify.ReportFile), []byte("# edited\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := packIntegrityFor(tampered); got.Manifest !=
		clientreport.ManifestInvalid {
		t.Errorf("tampered pack manifest = %q, want invalid", got.Manifest)
	}

	// Bare pack file, no manifest: absent, not assumed.
	bareDir := filepath.Join(root, "bare")
	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bare := writePackFixture(t, bareDir, "pack.json")
	if got := packIntegrityFor(bare); got != (clientreport.PackIntegrity{
		Manifest:  clientreport.ManifestAbsent,
		Signature: clientreport.SignatureAbsent,
	}) {
		t.Errorf("bare pack integrity = %+v, want absent/absent", got)
	}

	// Manifest present but not a sealed pack dir (pack
	// file under another name, required artefacts
	// missing): invalid, never verified.
	halfDir := filepath.Join(root, "half")
	if err := os.MkdirAll(halfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	half := writePackFixture(t, halfDir, "pack.json")
	if err := os.WriteFile(filepath.Join(halfDir, packverify.ManifestFile),
		[]byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := packIntegrityFor(half); got.Manifest !=
		clientreport.ManifestInvalid {
		t.Errorf("half-sealed pack manifest = %q, want invalid", got.Manifest)
	}
}

func TestClientReportPackIntegritySignaturePresence(t *testing.T) {
	// Signature beside the pack directory (the intended
	// detached location): present-unverified, and the
	// sealed manifest still verifies.
	root := t.TempDir()
	sealed := writeSealedPackDir(t, filepath.Join(root, "pack"))
	if err := os.WriteFile(filepath.Join(root, packsign.SignatureFile),
		[]byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := packIntegrityFor(sealed); got != (clientreport.PackIntegrity{
		Manifest:  clientreport.ManifestVerified,
		Signature: clientreport.SignaturePresentUnverified,
	}) {
		t.Errorf("beside-signature integrity = %+v, want verified/present_unverified", got)
	}

	// Signature inside the sealed pack directory: both
	// facts — present-unverified, and manifest invalid
	// because the file is uncovered.
	root2 := t.TempDir()
	inside := writeSealedPackDir(t, filepath.Join(root2, "pack"))
	if err := os.WriteFile(filepath.Join(root2, "pack",
		packsign.SignatureFile), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := packIntegrityFor(inside); got != (clientreport.PackIntegrity{
		Manifest:  clientreport.ManifestInvalid,
		Signature: clientreport.SignaturePresentUnverified,
	}) {
		t.Errorf("inside-signature integrity = %+v, want invalid/present_unverified", got)
	}

	// A directory wearing the signature name is not a
	// signature file; neither is a symlink.
	root3 := t.TempDir()
	bare := writePackFixture(t, root3, "pack.json")
	if err := os.Mkdir(filepath.Join(root3, packsign.SignatureFile),
		0o755); err != nil {
		t.Fatal(err)
	}
	if got := packIntegrityFor(bare); got.Signature !=
		clientreport.SignatureAbsent {
		t.Errorf("directory signature = %q, want absent", got.Signature)
	}
	if err := os.Remove(filepath.Join(root3, packsign.SignatureFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bare,
		filepath.Join(root3, packsign.SignatureFile)); err != nil {
		t.Fatal(err)
	}
	if got := packIntegrityFor(bare); got.Signature !=
		clientreport.SignatureAbsent {
		t.Errorf("symlink signature = %q, want absent", got.Signature)
	}
}

func TestClientReportCommandIntegrityLabels(t *testing.T) {
	// End to end: a sealed, signed-beside pack renders
	// verified-manifest + present-but-NOT-verified in
	// both formats, with no authenticity claim.
	root := t.TempDir()
	sealed := writeSealedPackDir(t, filepath.Join(root, "pack"))
	if err := os.WriteFile(filepath.Join(root, packsign.SignatureFile),
		[]byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, out, _ := runCLI("client-report", "--format", format, sealed)
		if code != 0 {
			t.Fatalf("%s exit=%d out=%s", format, code, out)
		}
		for _, want := range []string{
			"manifest verified by the caller",
			"signature file present but NOT verified",
			"pack authenticity is not verified by this report",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s report missing %q", format, want)
			}
		}
		for _, banned := range []string{
			"signature verified by",
			"authenticity is verified",
			"status not supplied",
		} {
			if strings.Contains(out, banned) {
				t.Errorf("%s report must not contain %q", format, banned)
			}
		}
	}

	// Bare pack: absent labels on the face of the
	// report, still no authenticity claim.
	bareRoot := t.TempDir()
	bare := writePackFixture(t, bareRoot, "pack.json")
	code, out, _ := runCLI("client-report", bare)
	if code != 0 {
		t.Fatalf("bare exit=%d out=%s", code, out)
	}
	for _, want := range []string{
		"no manifest.json supplied with the pack",
		"no signature file",
		"pack authenticity is not verified by this report",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("bare report missing %q", want)
		}
	}

	// Tampered sealed pack: FAILED label, finding still
	// rendered (labelling, not suppression).
	tamperRoot := t.TempDir()
	tampered := writeSealedPackDir(t, filepath.Join(tamperRoot, "pack"))
	if err := os.WriteFile(filepath.Join(tamperRoot, "pack",
		packverify.ReportFile), []byte("# edited\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCLI("client-report", tampered)
	if code != 0 {
		t.Fatalf("tampered exit=%d out=%s", code, out)
	}
	if !strings.Contains(out, "FAILED verification") {
		t.Errorf("tampered report missing FAILED label:\n%s", out)
	}
}
