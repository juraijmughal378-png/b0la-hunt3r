package evidenceindex

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// Hardening 2026-12-19: adversarial spellings of the raw
// marker (separator variants, fullwidth, mixed/double/
// triple encoding, chunked encodings), a full PEM block,
// duplicate packs, symlink/path traversal, Markdown cell
// escaping, and fail-closed Markdown validity for manually
// built entries. All secrets below are fake fixtures.

func h19Fullwidth(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '!' && r <= '~' {
			r = r - '!' + '！'
		}
		b.WriteRune(r)
	}
	return b.String()
}

func h19Chunked(s string, n int, sep string) string {
	var parts []string
	for i := 0; i < len(s); i += n {
		end := i + n
		if end > len(s) {
			end = len(s)
		}
		parts = append(parts, s[i:end])
	}
	return strings.Join(parts, sep)
}

func h19EntityNoSemicolon(s string) string {
	var b strings.Builder
	for _, r := range s {
		fmt.Fprintf(&b, "&#%d", r)
	}
	return b.String()
}

func TestHardening20261219MarkerSpellingsAndPEMNeverIndexed(t *testing.T) {
	marker := wave27Marker
	hexPart := strings.TrimPrefix(marker, canary.MarkerPrefix)
	hexEnc := hex.EncodeToString([]byte(marker))
	b64 := base64.StdEncoding.EncodeToString([]byte(marker))

	colonPairs := h19Chunked(hexPart, 2, ":")
	variants := []string{
		"b0la.canary." + hexPart,
		"b0la:canary:" + colonPairs,
		"b0la/canary/" + hexPart,
		"b0la--canary--" + hexPart,
		h19Fullwidth(marker),
		"0x" + hexEnc,
		h19Chunked(hexEnc, 2, ":"), // colon-separated hex bytes
		h19Chunked(hexEnc, 2, " "), // space-separated hex bytes
		h19Chunked(b64, 4, " "),    // chunked base64
		// Mixed percent-encoded prefix + entity-encoded hex body.
		"b0la%2dcanary-" + wave53EntityEncode(hexPart[:16]) + hexPart[16:],
		h19EntityNoSemicolon(marker),
		// Double HTML-entity encoding.
		strings.ReplaceAll(wave53EntityEncode(marker), "&", "&amp;"),
		// Triple percent encoding.
		wave53PercentEncode(wave53PercentEncode(wave53PercentEncode(marker))),
	}
	pemBody := "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5"
	pemBody2 := "ejAxMjM0NTY3ODlhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h6QUJDREVGR0hJSktMTU5P"
	pem := "-----BEGIN PRIVATE KEY-----\n" + pemBody + "\n" + pemBody2 +
		"\n-----END PRIVATE KEY-----"

	root := t.TempDir()
	for i, variant := range variants {
		pack := validPack()
		pack.Finding.Title = "leak " + variant
		writePack(t, filepath.Join(root, fmt.Sprintf("v%02d", i)), pack)
	}
	pemPack := validPack()
	pemPack.Oracle.Rule = pem
	writePack(t, filepath.Join(root, "pem"), pemPack)

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(variants)+1 {
		t.Fatalf("want %d entries, got %+v", len(variants)+1, entries)
	}
	for _, e := range entries {
		if e.Valid {
			t.Errorf("leaky pack indexed as valid: %s title=%q rule=%q",
				e.Dir, e.Title, e.Rule)
		}
	}
	blob := wave53Joined(entries) + "\n" + Markdown(entries)
	lower := strings.ToLower(blob)
	if strings.Contains(lower, hexPart) {
		t.Errorf("index leaks marker hex body:\n%s", blob)
	}
	for _, variant := range variants {
		probe := variant
		if len(probe) > 200 {
			probe = probe[:200]
		}
		if strings.Contains(lower, strings.ToLower(probe)) {
			t.Errorf("index leaks marker spelling %q:\n%s", probe, blob)
		}
	}
	for _, secret := range []string{pemBody, pemBody2, "BEGIN PRIVATE KEY"} {
		if strings.Contains(blob, secret) {
			t.Errorf("index leaks PEM material %q:\n%s", secret, blob)
		}
	}
}

func TestHardening20261219MarkdownManualEntryFailsClosed(t *testing.T) {
	entries := []Entry{
		{Dir: "/packs/leaky", Title: "leak " + wave27Marker, Valid: true},
		{Dir: "/packs/bogus-hash", Title: "ok",
			MarkerSHA256: "not-a-hash", Valid: true},
		{Dir: "/packs/good", Title: "ok",
			MarkerSHA256: strings.Repeat("a", 64), Valid: true},
	}
	md := Markdown(entries)
	for _, want := range []string{"- Total: 3", "- Valid: 1", "- Invalid: 2"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	hexPart := strings.TrimPrefix(wave27Marker, canary.MarkerPrefix)
	for _, secret := range []string{wave27Marker, hexPart, "not-a-hash"} {
		if strings.Contains(md, secret) {
			t.Errorf("markdown leaks %q:\n%s", secret, md)
		}
	}
}

func TestHardening20261219DuplicatePacksAndTraversal(t *testing.T) {
	root := t.TempDir()
	// Root itself is a pack and an identical duplicate sits
	// below it: both are indexed (not collapsed, not
	// double-counted beyond the two real directories).
	writePack(t, root, validPack())
	writePack(t, filepath.Join(root, "dup"), validPack())

	// A symlinked subdirectory pointing at the duplicate,
	// and one pointing outside the tree, must not create
	// extra (traversed) entries.
	outside := t.TempDir()
	outsidePack := validPack()
	outsidePack.Finding.Title = "outside-title-must-not-appear"
	writePack(t, filepath.Join(outside, "pack"), outsidePack)
	for name, target := range map[string]string{
		"link-dup":     filepath.Join(root, "dup"),
		"link-outside": filepath.Join(outside, "pack"),
	} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
	}
	// A pack file symlinked out of the tree is an invalid
	// entry, and the outside pack's contents never surface.
	linkedDir := filepath.Join(root, "linked-file")
	if err := os.MkdirAll(linkedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "pack", PackFile),
		filepath.Join(linkedDir, PackFile)); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("want root+dup+linked-file entries, got %+v", entries)
	}
	if !entries[0].Valid || entries[0].Dir != root {
		t.Errorf("root pack entry wrong: %+v", entries[0])
	}
	dup := entryFor(t, entries, filepath.Join(root, "dup"))
	if !dup.Valid {
		t.Errorf("duplicate pack not valid: %+v", dup)
	}
	linked := entryFor(t, entries, linkedDir)
	if linked.Valid {
		t.Errorf("symlinked pack file indexed as valid: %+v", linked)
	}
	problemsContain(t, linked, "not a regular file")
	blob := wave53Joined(entries) + "\n" + Markdown(entries)
	if strings.Contains(blob, "outside-title-must-not-appear") {
		t.Errorf("index traversed symlink to outside pack:\n%s", blob)
	}
	if md := Markdown(entries); !strings.Contains(md, "- Total: 3") ||
		!strings.Contains(md, "- Valid: 2") {
		t.Errorf("duplicate/traversal counts wrong:\n%s", md)
	}

	// A root spelled with traversal segments indexes the
	// same tree identically.
	again, err := Scan(filepath.Join(root, "dup", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(entries, again) {
		t.Errorf("traversal-spelled root differs:\n%+v\n%+v", entries, again)
	}
}

func TestHardening20261219MarkdownEscapingInjection(t *testing.T) {
	entries := []Entry{{
		Dir: "/packs/a|b",
		Title: "[click](../../etc/passwd) ![img](https://evil.example/x) " +
			"<script>alert(1)</script> &#124; `code` a|b\n# injected heading",
		Valid:    false,
		Problems: []string{"x|y\n| fake | row |"},
	}}
	md := Markdown(entries)
	for _, banned := range []string{
		"[click](", "![img](", "<script>", "\n# injected", "\n| fake",
	} {
		if strings.Contains(md, banned) {
			t.Errorf("markdown injection %q survived:\n%s", banned, md)
		}
	}
	for _, want := range []string{
		`\[click\]`, `!\[img\]`, "&lt;script&gt;", "&amp;#124;", "\\`code\\`",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing escaped %q:\n%s", want, md)
		}
	}
	rows := 0
	for _, line := range strings.Split(md, "\n") {
		if strings.HasPrefix(line, "| /packs/") {
			rows++
			// 17 cells => 18 unescaped delimiter pipes
			// (generated-at/runs/timestamps/signature
			// columns added lane I 2026-12-24, integrity
			// column lane B 2026-12-25).
			if n := strings.Count(strings.ReplaceAll(line, `\|`, ""), "|"); n != 18 {
				t.Errorf("row has %d unescaped pipes, want 18: %q", n, line)
			}
		}
	}
	if rows != 1 {
		t.Errorf("want exactly one table row, got %d:\n%s", rows, md)
	}
}
