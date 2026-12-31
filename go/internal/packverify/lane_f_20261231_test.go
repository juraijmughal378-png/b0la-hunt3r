package packverify

// Lane F 2026-12-31: artefact credential content,
// echo exact-name parity, stray/hash controls.
//
//   - ArtefactContentProblem judged only raw canary
//     markers and HTML/SARIF shape, so a resealed
//     pack whose report.md / replay.sh / report.html
//     / report.sarif carried a live credential
//     (password=…, Authorization: Bearer …,
//     Cookie: session=…) verified clean — the
//     evidence-pack.json contract bar never sees
//     the other artefacts' bytes.
//   - The echo sanitiser knew password/token/key
//     assignments in file names but not the other
//     exact credential names (passphrase, totp,
//     cvv, recovery_code, assertion, dsn, hmac,
//     saml_response, …), so a manifest naming
//     passphrase=<value>.txt echoed the value into
//     problem lines.
//
// All credential values are runtime-constructed
// fakes, never static secret-shaped literals.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func laneFFake() string {
	return strings.Join([]string{"fake", "value", "0123456789"}, "-")
}

func TestLaneF20261231ArtefactCredentialContent(t *testing.T) {
	fake := laneFFake()
	bodies := []string{
		"password=" + fake,
		"passphrase=" + fake,
		"totp=" + fake,
		"signature=" + fake,
		"key=" + fake,
		"cvv=" + fake,
		"recovery_code=" + fake,
		"assertion=" + fake,
		"Authorization: Bearer " + fake,
		"Cookie: session=" + fake,
		"https://lab.example.com/x?token=" + fake,
	}
	for _, name := range []string{ReportFile, ReplayFile, "report.html", "report.sarif"} {
		for _, body := range bodies {
			data := []byte(body + "\n")
			switch name {
			case "report.html":
				data = []byte("<html><body>" + body + "</body></html>")
			case "report.sarif":
				data = []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"` + body + `"}}}]}`)
			}
			problem := ArtefactContentProblem(name, data)
			if problem == "" {
				t.Errorf("%s carrying %q cleared", name, body)
			}
			if strings.Contains(problem, fake) {
				t.Errorf("%s problem echoes the credential: %q", name, problem)
			}
		}
	}
	// Positive controls: placeholders, env-var
	// references and metadata prose are the real
	// artefacts' shape and stay clean.
	for name, data := range map[string][]byte{
		ReportFile:     []byte("# BOLA finding\nRedacted fields: authorization, cookie.\npassword: required on every route.\n"),
		ReplayFile:     []byte("#!/bin/sh\ncurl -H \"Authorization: $B0LA_ACCESSED_AS_AUTH\" https://lab.example.com/notes/1?view=full\n"),
		"report.html":  []byte("<html><body>token_type=bearer scheme; key_type=rsa</body></html>"),
		"report.sarif": []byte(`{"version":"2.1.0","runs":[]}`),
	} {
		if problem := ArtefactContentProblem(name, data); problem != "" {
			t.Errorf("%s positive control flagged: %s", name, problem)
		}
	}
	// End to end: a resealed pack with a credential
	// in report.md must not verify.
	files := packFiles(t)
	files[ReportFile] = []byte("# BOLA finding\npassword=" + fake + "\n")
	dir := writePackDir(t, files, true)
	if res := VerifyDir(dir); res.Valid {
		t.Error("sealed pack with credential-bearing report.md verified")
	} else {
		for _, problem := range res.Problems {
			if strings.Contains(problem, fake) {
				t.Errorf("VerifyDir problem echoes the credential: %q", problem)
			}
		}
	}
}

func TestLaneF20261231EchoExactNameParity(t *testing.T) {
	fake := laneFFake()
	for _, n := range []string{
		"passphrase", "totp", "cvv", "cvc", "recovery_code",
		"backup_code", "assertion", "client_assertion",
		"saml_response", "refresh", "dsn", "database_url",
		"connection_string", "hmac",
	} {
		name := n + "=" + fake + ".txt"
		m, err := BuildManifest(map[string][]byte{name: []byte("x")})
		if err != nil {
			if strings.Contains(err.Error(), fake) {
				t.Errorf("%s: BuildManifest error echoes the credential: %v", n, err)
			}
			continue
		}
		res := VerifyFiles(m, map[string][]byte{})
		for _, problem := range res.Problems {
			if strings.Contains(problem, fake) {
				t.Errorf("%s: problem echoes the credential: %q", n, problem)
			}
		}
	}
}

func TestLaneF20261231StrayAndHashBindingControls(t *testing.T) {
	// Stray covered files refuse verification even
	// when the manifest was resealed over them.
	for _, stray := range []string{"notes.txt", "report.html.bak", "extra.json"} {
		files := packFiles(t)
		files[stray] = []byte("hello\n")
		dir := t.TempDir()
		for n, d := range files {
			if err := os.WriteFile(filepath.Join(dir, n), d, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		m, err := BuildFromDir(dir)
		if err != nil {
			t.Fatalf("%s: %v", stray, err)
		}
		raw, err := m.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ManifestFile), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if res := VerifyDir(dir); res.Valid {
			t.Errorf("pack with stray %s verified", stray)
		}
	}
	// Hash binding: swapping two artefacts' bytes
	// breaks both entries; the untouched pack is
	// the positive control.
	files := packFiles(t)
	m, err := BuildManifest(files)
	if err != nil {
		t.Fatal(err)
	}
	if res := VerifyFiles(m, files); !res.Valid {
		t.Fatalf("untouched pack rejected: %v", res.Problems)
	}
	swapped := map[string][]byte{}
	for k, v := range files {
		swapped[k] = v
	}
	swapped[ReportFile], swapped[ReplayFile] = files[ReplayFile], files[ReportFile]
	if res := VerifyFiles(m, swapped); res.Valid {
		t.Error("byte-swapped artefacts verified against the manifest")
	}
	// Editing one entry's hash without the chain,
	// and the chain without the entries, both break.
	edited := m
	edited.Files = append([]FileEntry(nil), m.Files...)
	edited.Files[0].SHA256 = strings.Repeat("b", 64)
	if res := VerifyFiles(edited, files); res.Valid {
		t.Error("manifest with edited entry hash verified")
	}
	edited = m
	edited.ChainSHA256 = strings.Repeat("c", 64)
	if res := VerifyFiles(edited, files); res.Valid {
		t.Error("manifest with edited chain hash verified")
	}
}

func TestLaneF20261231StraySignatureAndRenamedRequired(t *testing.T) {
	// A detached signature inside the pack directory
	// is a stray artefact, not a covered file: the
	// manifest cannot cover the file that signs it.
	files := packFiles(t)
	dir := writePackDir(t, files, true)
	if err := os.WriteFile(filepath.Join(dir, "manifest.sig.json"),
		[]byte(`{"signature":"placeholder"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := VerifyDir(dir); res.Valid {
		t.Error("pack carrying an inside signature file verified")
	}
	// Renaming a required artefact and resealing
	// over the new name still fails: required files
	// bind by exact name.
	renamed := packFiles(t)
	renamed["renamed.md"] = renamed[ReportFile]
	delete(renamed, ReportFile)
	dir2 := t.TempDir()
	for n, d := range renamed {
		if err := os.WriteFile(filepath.Join(dir2, n), d, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := BuildFromDir(dir2)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, ManifestFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if res := VerifyDir(dir2); res.Valid {
		t.Error("pack with renamed report.md verified")
	}
	// Disguised separator in an artefact still
	// carries the credential to a decoding reader.
	fake := laneFFake()
	for _, body := range []string{
		"password%3D" + fake, "password&#61;" + fake,
	} {
		if problem := ArtefactContentProblem(ReportFile, []byte(body+"\n")); problem == "" {
			t.Errorf("artefact carrying %q cleared", body)
		}
	}
}

func TestLaneF20261231EchoDisguisedParityNames(t *testing.T) {
	fake := laneFFake()
	for name, filename := range map[string]string{
		"percent separator": "passphrase%3D" + fake + ".txt",
		"query form":        "x.txt?assertion=" + fake,
		"dash form":         "passphrase-" + fake + ".txt",
		"camel form":        "myPassphrase=" + fake + ".txt",
		"fullwidth":         "ｐａｓｓｐｈｒａｓｅ＝" + fake + ".txt",
		"entity separator":  "totp&#61;" + fake + ".txt",
	} {
		m, err := BuildManifest(map[string][]byte{filename: []byte("x")})
		if err != nil {
			if strings.Contains(err.Error(), fake) {
				t.Errorf("%s: BuildManifest error echoes the credential: %v", name, err)
			}
			continue
		}
		res := VerifyFiles(m, map[string][]byte{})
		for _, problem := range res.Problems {
			if strings.Contains(problem, fake) {
				t.Errorf("%s: problem echoes the credential: %q", name, problem)
			}
		}
	}
}

func TestLaneF20261231ArtefactXMLAndHeaderCredentials(t *testing.T) {
	fake := laneFFake()
	for name, body := range map[string]string{
		"xml passphrase":  "<passphrase>" + fake + "</passphrase>",
		"xml assertion":   "<assertion>" + fake + "</assertion>",
		"xml recovery":    "<recovery_code>" + fake + "</recovery_code>",
		"x-signature hdr": "X-Signature: " + fake,
		"x-hmac hdr":      "X-HMAC: " + fake,
		"set-cookie hdr":  "Set-Cookie: session=" + fake + "; Path=/",
		"proxy auth hdr":  "Proxy-Authorization: Bearer " + fake,
	} {
		problem := ArtefactContentProblem(ReportFile, []byte(body+"\n"))
		if problem == "" {
			t.Errorf("%s: artefact carrying the credential cleared", name)
		}
		if strings.Contains(problem, fake) {
			t.Errorf("%s: problem echoes the credential", name)
		}
	}
	// Positive control: redacted XML stays clean.
	if problem := ArtefactContentProblem(ReportFile,
		[]byte("<passphrase>REDACTED</passphrase>\n")); problem != "" {
		t.Errorf("redacted XML flagged: %s", problem)
	}
}

func TestLaneF20261231ArtefactScanManyPlaceholders(t *testing.T) {
	fake := laneFFake()
	var b strings.Builder
	for i := 0; i < 2000; i++ {
		b.WriteString("password=REDACTED token_type=bearer\n")
	}
	if problem := ArtefactContentProblem(ReportFile, []byte(b.String())); problem != "" {
		t.Errorf("placeholder-dense artefact flagged: %s", problem)
	}
	b.WriteString("passphrase=" + fake + "\n")
	if problem := ArtefactContentProblem(ReportFile, []byte(b.String())); problem == "" {
		t.Error("credential after 2000 placeholders cleared")
	}
}

func TestLaneF20261231ArtefactShellExpansionControl(t *testing.T) {
	// replay.sh env-var guards are placeholders, not
	// credentials.
	script := "#!/bin/sh\n: \"${B0LA_ACCESSED_AS_AUTH:?set B0LA_ACCESSED_AS_AUTH}\"\n" +
		"curl -H \"Authorization: $B0LA_ACCESSED_AS_AUTH\" https://lab.example.com/notes/1\n"
	if problem := ArtefactContentProblem(ReplayFile, []byte(script)); problem != "" {
		t.Errorf("replay env-var guard flagged: %s", problem)
	}
}
