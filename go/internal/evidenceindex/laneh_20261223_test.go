package evidenceindex

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lane H (2026-12-23) adversarial review. Bugs found:
// marker spellings with + # @ = ; ~ separators or a
// Cyrillic confusable letter indexed raw and counted
// valid; separator-chunked hex (62_30_6c…, 62.30.6c…,
// 0x62,0x30,…) and hyphen/underscore/dot-chunked base64
// of a marker indexed raw; a bearer credential carrying
// a colon leaked past the colon; password-<value>
// fields and directory names echoed raw.

func TestLaneHMarkerSpellingsNeverIndexed(t *testing.T) {
	hexBody := "0123456789abcdef0123456789abcdef"
	marker := "b0la-canary-" + hexBody
	hexEnc := hex.EncodeToString([]byte(marker))
	var pairs []string
	for i := 0; i+2 <= len(hexEnc); i += 2 {
		pairs = append(pairs, hexEnc[i:i+2])
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(marker))
	fields := []string{
		"b0la+canary-" + hexBody,
		"b0la#canary-" + hexBody,
		"b0la@canary-" + hexBody,
		"b0la=canary-" + hexBody,
		"b0la;canary-" + hexBody,
		"b0la~canary-" + hexBody,
		"b0la-canary+" + hexBody,
		"b0la-cаnary-" + hexBody, // Cyrillic а
		strings.Join(pairs, "_"),
		strings.Join(pairs, "."),
		strings.Join(pairs, "/"),
		"0x" + strings.Join(pairs, ",0x"),
		b64[:20] + "-" + b64[20:40] + "-" + b64[40:],
		b64[:20] + "_" + b64[20:40] + "_" + b64[40:],
		b64[:16] + "." + b64[16:32] + "." + b64[32:48] + "." + b64[48:],
	}
	for _, field := range fields {
		md := Markdown([]Entry{{Dir: "/tmp/pack", Title: field, Valid: true}})
		if strings.Contains(md, hexBody) || strings.Contains(md, field) {
			t.Errorf("marker spelling indexed raw: %q\n%s", field, md)
		}
		if !strings.Contains(md, "| no |") {
			t.Errorf("marker spelling counted valid: %q\n%s", field, md)
		}
	}
	// A pack directory named with such a spelling is
	// redacted and invalid through Scan, not just render.
	root := t.TempDir()
	dir := filepath.Join(root, "b0la+canary-"+hexBody)
	writePack(t, dir, validPack())
	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Valid ||
		strings.Contains(entries[0].Dir, hexBody) {
		t.Fatalf("marker-named pack indexed as %+v", entries)
	}
}

func TestLaneHSecretShapesNeverIndexed(t *testing.T) {
	secret := "laneh-fake-value-99"
	fields := []string{
		"Bearer abc:" + secret,
		"password-" + secret,
		"token_" + secret,
		"csrf_token=" + secret,
		"sessionid=" + secret,
	}
	for _, field := range fields {
		md := Markdown([]Entry{{Dir: "/tmp/pack", Title: field, Valid: true}})
		if strings.Contains(md, secret) {
			t.Errorf("secret shape indexed raw: %q\n%s", field, md)
		}
		if !strings.Contains(md, "| no |") {
			t.Errorf("secret shape counted valid: %q\n%s", field, md)
		}
	}
	// Prose compounds stay readable and valid.
	md := Markdown([]Entry{{
		Dir: "/tmp/pack", Title: "password-reset token-count flow", Valid: true,
	}})
	if !strings.Contains(md, "password-reset") || !strings.Contains(md, "| yes |") {
		t.Fatalf("prose compound redacted or invalidated:\n%s", md)
	}
	// A secret-named pack directory is redacted/invalid.
	root := t.TempDir()
	dir := filepath.Join(root, "password-"+secret)
	writePack(t, dir, validPack())
	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Valid ||
		strings.Contains(entries[0].Dir, secret) {
		t.Fatalf("secret-named pack indexed as %+v", entries)
	}
}

func TestLaneHSymlinkedSubdirPackNotFollowed(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside-pack")
	writePack(t, outside, validPack())
	link := filepath.Join(root, "linked-pack")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Valid {
			t.Fatalf("symlinked subdir pack indexed valid: %+v", entries)
		}
	}
	if md := Markdown(entries); strings.Contains(md, "Cross-identity read") {
		t.Fatalf("index followed symlink to outside pack:\n%s", md)
	}
}
