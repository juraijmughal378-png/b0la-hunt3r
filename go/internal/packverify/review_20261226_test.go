package packverify

import (
	"strings"
	"testing"
)

// Review 2026-12-26 probes.

func TestReview20261226InvisibleAndSpaceLikeNamesRefused(t *testing.T) {
	for _, name := range []string{
		"report\u3164.md", // Hangul filler: renders blank
		"report\u115f.md",
		"report\u2800.md", // Braille blank
		"report\u00a0.md", // NBSP
		"report\u2003.md", // em space
		"report\u3000.md", // ideographic space
		" report.md",      // leading space
		".hidden.txt",     // dotfile hides from listings
		"-rf.txt",         // option-shaped
	} {
		if _, err := BuildManifest(map[string][]byte{name: []byte("x")}); err == nil {
			t.Errorf("BuildManifest accepted spoofing name %q", name)
		}
	}
	// Positive control: ordinary names still seal.
	if _, err := BuildManifest(map[string][]byte{
		"report.md": []byte("x"), "my report.html": []byte("y"),
	}); err != nil {
		t.Fatalf("ordinary names refused: %v", err)
	}
}

func TestReview20261226SecretNameShapesNeverEchoed(t *testing.T) {
	secret := "hunter2value"
	names := []string{
		"password2=" + secret + ".txt",
		"myPassword=" + secret + ".txt",
		"dbPassword=" + secret + ".txt",
		"oauthToken=" + secret + ".txt",
		"password." + secret + ".txt",
		"password+" + secret + ".txt",
		"password is " + secret + ".txt",
		"ASIA" + "1234567890ABCDEF" + ".txt",
		"hf_" + secret + secret + ".txt",
		"GOCSPX-" + secret + secret + ".txt",
		"ya29." + secret + secret + ".txt",
	}
	for _, name := range names {
		m, err := BuildManifest(map[string][]byte{"report.md": []byte("x")})
		if err != nil {
			t.Fatal(err)
		}
		res := VerifyFiles(m, map[string][]byte{
			"report.md": []byte("x"), name: []byte("y"),
		})
		joined := strings.Join(res.Problems, "\n")
		if res.Valid {
			t.Errorf("extra file %q verified", name)
		}
		if strings.Contains(joined, secret) ||
			strings.Contains(joined, "1234567890ABCDEF") {
			t.Errorf("name %q echoed secret in problems: %s", name, joined)
		}
	}
	// Prose controls stay readable.
	m, _ := BuildManifest(map[string][]byte{"report.md": []byte("x")})
	res := VerifyFiles(m, map[string][]byte{
		"report.md": []byte("x"), "token_count=5.txt": []byte("y"),
		"monkey=banana.txt": []byte("y"),
	})
	if !strings.Contains(strings.Join(res.Problems, "\n"), "token_count") {
		t.Fatalf("prose name over-redacted: %v", res.Problems)
	}
}

func TestReview20261226MoreNameAndEchoShapes(t *testing.T) {
	for _, name := range []string{"COM0.txt", "LPT0.txt", "com0", "lpt0.md"} {
		if _, err := BuildManifest(map[string][]byte{name: []byte("x")}); err == nil {
			t.Errorf("BuildManifest accepted reserved name %q", name)
		}
	}
	// Fold collisions beyond ASCII case stay refused.
	for _, pair := range [][2]string{
		{"\u212aey.txt", "key.txt"},       // Kelvin sign vs k
		{"\u017fecret.txt", "secret.txt"}, // long s vs s
	} {
		if _, err := BuildManifest(map[string][]byte{
			pair[0]: []byte("x"), pair[1]: []byte("y"),
		}); err == nil {
			t.Errorf("fold collision %q/%q accepted", pair[0], pair[1])
		}
	}
	hexBody := "0123456789abcdef0123456789abcdef"
	secret := "hunter2value"
	names := []string{
		"b0Ia-canary-" + hexBody + ".txt",
		"b0la-\u03f2anary-" + hexBody + ".txt",
		"\u042c0la-canary-" + hexBody + ".txt",
		"-----BEGIN PRIVATE KEY----- " + secret + secret + ".txt",
	}
	m, err := BuildManifest(map[string][]byte{"report.md": []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		res := VerifyFiles(m, map[string][]byte{
			"report.md": []byte("x"), name: []byte("y"),
		})
		joined := strings.Join(res.Problems, "\n")
		if strings.Contains(joined, hexBody) ||
			strings.Contains(joined, secret) {
			t.Errorf("name %q echoed marker/secret: %s", name, joined)
		}
	}
}
