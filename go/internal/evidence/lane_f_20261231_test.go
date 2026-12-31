package evidence

// Lane F 2026-12-31: exact credential-name parity.
// Names other surfaces already bind as credential
// carriers — passphrase/totp/jsessionid/signature/key
// (proofcontract URL + free-text), cvv/recovery_code/
// backup_code/database_url/connection_string/dsn
// (findingstore), assertion/refresh (this package's
// own URL scrubber) — rode verbatim through
// scrubCredentialText in assign/JSON/XML spellings,
// and totp/cvv/database_url/connection_string/dsn/
// hmac/saml_response rode through scrubEvidenceURL
// query and matrix parameters on control legs.
// A trace quoting any of them shipped the live value
// in every artefact while the same name in a URL or
// a proof pack was treated as a credential.
//
// All credential values are runtime-constructed
// fakes, never static secret-shaped literals.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

func writeLaneFFile(dir, name, body string) error {
	return os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600)
}

func laneFFake() string {
	return strings.Join([]string{"fake", "value", "0123456789"}, "-")
}

func TestLaneF20261231ScrubExactNameParity(t *testing.T) {
	fake := laneFFake()
	names := []string{
		"passphrase", "totp", "jsessionid", "signature",
		"key", "cvv", "cvc", "recovery_code", "backup_code",
		"database_url", "connection_string", "dsn",
		"assertion", "client_assertion", "saml_response",
		"refresh", "hmac",
	}
	for _, n := range names {
		for shape, text := range map[string]string{
			"assign": "saw " + n + "=" + fake + " end",
			"colon":  "saw " + n + ": " + fake + " end",
			"json":   `saw {"` + n + `":"` + fake + `"} end`,
			"xml":    "saw <" + n + ">" + fake + "</" + n + "> end",
		} {
			if got := scrubCredentialText(text); strings.Contains(got, fake) {
				t.Errorf("%s %s: scrubber left the credential in %q", n, shape, got)
			}
		}
	}
	// Compound spellings of the same names bind too.
	for _, text := range []string{
		"saw db_connection_string=" + fake + " end",
		"saw aws_recovery_code=" + fake + " end",
	} {
		if got := scrubCredentialText(text); strings.Contains(got, fake) {
			t.Errorf("compound %q: scrubber left the credential in %q", text, got)
		}
	}
	// Positive controls: metadata compounds and
	// ordinary assignments stay readable.
	for name, text := range map[string]string{
		"totp enabled":     "saw totp_enabled=true-everywhere end",
		"key type":         "saw key_type=rsa-4096-bit-key end",
		"monkey":           "saw monkey=banana-example end",
		"keyboard":         "saw keyboard=qwerty-layout end",
		"refresh interval": "saw refresh_interval=thirty-seconds end",
		"database host":    "saw database_host=db.example.test end",
		"ordinary assign":  "saw view=full-detail-page end",
	} {
		if got := scrubCredentialText(text); got != text {
			t.Errorf("%s: scrubber rewrote ordinary text %q -> %q", name, text, got)
		}
	}
}

func TestLaneF20261231URLExactNameParity(t *testing.T) {
	fake := laneFFake()
	for _, n := range []string{
		"totp", "cvv", "cvc", "database_url",
		"connection_string", "dsn", "hmac", "saml_response",
		"passphrase", "jsessionid", "signature", "key",
		"recovery_code", "backup_code", "assertion",
		"client_assertion", "refresh",
	} {
		for shape, raw := range map[string]string{
			"query":  "https://lab.example.com/x?" + n + "=" + fake,
			"matrix": "https://lab.example.com/x;" + n + "=" + fake,
		} {
			if got := scrubEvidenceURL(raw); strings.Contains(got, fake) {
				t.Errorf("%s %s: URL scrubber left the credential in %q", n, shape, got)
			}
		}
	}
	// Positive controls stay readable in URLs
	// (query order may canonicalise).
	got := scrubEvidenceURL("https://lab.example.com/x?monkey=banana&author=alice&view=full")
	for _, want := range []string{"monkey=banana", "author=alice", "view=full"} {
		if !strings.Contains(got, want) {
			t.Errorf("URL scrubber dropped ordinary parameter %q from %q", want, got)
		}
	}
}

func TestLaneF20261231BuildDoesNotShipParitySecrets(t *testing.T) {
	fake := laneFFake()
	in, _ := confirmedInput(t)
	in.Decision.Reason = "cross-identity replay carried passphrase=" + fake +
		" and recovery_code=" + fake
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	for name, artefact := range map[string]string{
		"json": string(pack.ContractJSON), "md": pack.Markdown,
		"html": pack.HTML, "script": pack.ReplayScript,
	} {
		if strings.Contains(artefact, fake) {
			t.Errorf("credential leaked into %s artefact", name)
		}
	}
}

func TestLaneF20261231DisguisedExactNamesAndSealing(t *testing.T) {
	fake := laneFFake()
	for name, text := range map[string]string{
		"percent separator": "saw passphrase%3D" + fake + " end",
		"entity separator":  "saw totp&#61;" + fake + " end",
		"fullwidth name":    "saw ｐａｓｓｐｈｒａｓｅ＝" + fake + " end",
		"zero-width split":  "saw recov\u200bery_code=" + fake + " end",
		"json escaped name": `saw {"passphras\u0065":"` + fake + `"} end`,
	} {
		if got := scrubCredentialText(text); strings.Contains(got, fake) {
			t.Errorf("%s: scrubber left the credential in %q", name, got)
		}
	}
	// Sealing refuses a credential-bearing report:
	// the artefact content bar now judges credentials,
	// not only raw markers and shape.
	dir := t.TempDir()
	files := map[string]string{
		"evidence-pack.json": "{}\n",
		"report.md":          "# finding\npassword=" + fake + "\n",
		"replay.sh":          "#!/bin/sh\ntrue\n",
	}
	for name, body := range files {
		if err := writeLaneFFile(dir, name, body); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := SealManifest(dir, false); err == nil {
		t.Error("SealManifest sealed a credential-bearing report.md")
	} else if strings.Contains(err.Error(), fake) {
		t.Errorf("sealing error echoes the credential: %v", err)
	}
	// Positive control: the same pack redacted seals.
	if err := writeLaneFFile(dir, "report.md", "# finding\npassword=REDACTED\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := SealManifest(dir, false); err != nil {
		t.Errorf("SealManifest refused a redacted pack: %v", err)
	}
}

func TestLaneF20261231WritePackVerifyRoundtrip(t *testing.T) {
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "pack")
	if err := WritePack(dir, pack); err != nil {
		t.Fatalf("WritePack refused a real generated pack: %v", err)
	}
	if res := packverify.VerifyDir(dir); !res.Valid {
		t.Errorf("real generated pack failed verification: %v", res.Problems)
	}
	// A hand-edited credential in the written report
	// breaks verification (hash and content bars).
	report := filepath.Join(dir, "report.md")
	raw, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(report,
		append(raw, []byte("\npassphrase="+laneFFake()+"\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := packverify.VerifyDir(dir); res.Valid {
		t.Error("pack with edited credential-bearing report verified")
	}
}

func TestLaneF20261231ScrubDisguisedParitySpellings(t *testing.T) {
	fake := laneFFake()
	for name, text := range map[string]string{
		"uppercase":        "saw PASSPHRASE=" + fake + " end",
		"long s":           "saw pa\u017f\u017fphrase=" + fake + " end",
		"kelvin key":       "saw \u212aey=" + fake + " end",
		"cyrillic totp":    "saw t\u043etp=" + fake + " end",
		"entity name":      "saw passphras&#101;=" + fake + " end",
		"percent name":     "saw passphras%65=" + fake + " end",
		"double percent":   "saw passphrase%253D" + fake + " end",
		"json escaped":     `saw {"recov\u0065ry_code":"` + fake + `"} end`,
		"xml disguised":    "saw <passphras&#101;>" + fake + "</passphrase> end",
		"header signature": "X-Signature: " + fake,
		"header hmac":      "X-HMAC: " + fake,
	} {
		if got := scrubCredentialText(text); strings.Contains(got, fake) {
			t.Errorf("%s: scrubber left the credential in %q", name, got)
		}
	}
}

func TestLaneF20261231ControlIdentityFolding(t *testing.T) {
	// Control legs labelled with a folded spelling of
	// the identity they are filed as are that
	// identity (the proof contract folds labels the
	// same way); a folded spelling of the *other*
	// identity still refuses.
	in, _ := confirmedInput(t)
	baseline := in.Baseline
	baseline.IdentityLabel = "ｂｏｂ" // fullwidth bob
	in.AccessedBaseline = &baseline
	if _, err := Build(in); err != nil {
		t.Errorf("fullwidth accessed-as baseline label refused: %v", err)
	}
	in2, _ := confirmedInput(t)
	ownerLeg := in2.Baseline
	ownerLeg.IdentityLabel = "ａｌｉｃｅ" // fullwidth alice
	in2.AccessedBaseline = &ownerLeg
	if _, err := Build(in2); err == nil {
		t.Error("owner leg filed as accessed-as baseline under folded spelling accepted")
	}
}
