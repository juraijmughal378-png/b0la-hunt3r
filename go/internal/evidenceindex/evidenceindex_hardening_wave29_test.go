package evidenceindex

import (
	"encoding/base32"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Reviewer second pass (extra wave29): prefixed credential
// names, auth scheme words, invisible-filler and separator
// marker spellings, base32 markers, Dir-carried secrets,
// and the JSON depth bound.
func TestWave29PrefixedCredentialNamesRedacted(t *testing.T) {
	const secret = "s3cr3tvalue98765"
	titles := []string{
		"see https://h/x?oauth_token=" + secret + " end",
		"see https://h/x?csrf_token=" + secret + " end",
		"see https://h/x%26token%3d" + secret + " end",
		"oauth_token=" + secret,
		"webhook_secret=" + secret,
		"encryption_key=" + secret,
		"Authorization: Token " + secret,
		"Authorization: ApiKey " + secret,
		`Authorization: Digest username="u", response="` + secret + `"`,
	}
	for _, title := range titles {
		md := Markdown([]Entry{{Dir: "d", Title: title, Valid: true}})
		if strings.Contains(md, secret) {
			t.Errorf("secret leaked for %q:\n%s", title, md)
		}
		if !strings.Contains(md, "- Valid: 0") {
			t.Errorf("secret-bearing entry counted valid for %q:\n%s", title, md)
		}
	}
	// A credential word as a mere prefix stays readable.
	md := Markdown([]Entry{{Dir: "d", Valid: true,
		Title: "token_count=5 monkey=banana keyboard=us"}})
	if !strings.Contains(md, "token_count=5") || !strings.Contains(md, "- Valid: 1") {
		t.Errorf("benign title mangled:\n%s", md)
	}
}

func TestWave29MarkerSpellingsRedacted(t *testing.T) {
	const hexBody = "0123456789abcdef0123456789abcdef"
	marker := "b0la-canary-" + hexBody
	titles := []string{
		"b0la\u3164-canary-" + hexBody, // Hangul filler split
		"b0la\u2800-canary-" + hexBody, // Braille blank split
		`b0la\/canary-` + hexBody,
		"b0la|canary|" + hexBody,
		"marker " + base32.StdEncoding.EncodeToString([]byte(marker)),
		"marker " + strings.TrimRight(
			base32.StdEncoding.EncodeToString([]byte(marker)), "="),
	}
	for _, title := range titles {
		md := Markdown([]Entry{{Dir: "d", Title: title, Valid: true}})
		if strings.Contains(md, hexBody) || strings.Contains(md, "MIYGYYJN") {
			t.Errorf("marker leaked for %q:\n%s", title, md)
		}
		if !strings.Contains(md, "- Valid: 0") {
			t.Errorf("marker-bearing entry counted valid for %q:\n%s", title, md)
		}
	}
}

func TestWave29DirSecretInvalidates(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	md := Markdown([]Entry{{Dir: "/packs/" + marker, Title: "t", Valid: true}})
	if strings.Contains(md, "0123456789abcdef0123456789abcdef") {
		t.Errorf("marker in Dir leaked:\n%s", md)
	}
	if !strings.Contains(md, "- Valid: 0") {
		t.Errorf("Dir-marker entry counted valid:\n%s", md)
	}
	// Same through Scan: a pack under a marker-named directory.
	root := t.TempDir()
	packDir := filepath.Join(root, marker)
	if err := os.Mkdir(packDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packDir, PackFile),
		[]byte(`{"not":"a pack"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Valid ||
		strings.Contains(entries[0].Dir, "0123456789abcdef") {
		t.Errorf("scan entry not invalid/redacted: %+v", entries)
	}
	found := false
	for _, p := range entries[0].Problems {
		if strings.Contains(p, "directory contained") {
			found = true
		}
	}
	if !found {
		t.Errorf("no directory-secret problem: %v", entries[0].Problems)
	}
}

func TestWave29JSONDepthLeadingClosersDoNotBuyHeadroom(t *testing.T) {
	data := []byte(strings.Repeat("]", 100) +
		strings.Repeat("[", 100) + strings.Repeat("]", 100))
	if !jsonDepthExceeded(data, maxJSONDepth) {
		t.Error("leading closers bypassed the depth bound")
	}
	shallow := []byte(`{"a":[{"b":1}]}`)
	if jsonDepthExceeded(shallow, maxJSONDepth) {
		t.Error("shallow JSON flagged as too deep")
	}
}
