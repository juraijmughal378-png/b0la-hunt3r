package evidenceindex

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// Hardening wave 53 (2026-12-17): wave 27 redacted the exact
// lowercase raw marker. Encoded spellings of the marker and
// ordinary secrets/tokens in free-text fields still reached
// the Entry and the rendered index verbatim.

func wave53PercentEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02x", s[i])
	}
	return b.String()
}

func wave53EntityEncode(s string) string {
	var b strings.Builder
	for _, r := range s {
		fmt.Fprintf(&b, "&#%d;", r)
	}
	return b.String()
}

func wave53Joined(entries []Entry) string {
	var parts []string
	for _, e := range entries {
		parts = append(parts, e.Dir, e.Title, e.Severity, e.OWASP, e.CWE,
			e.Owner, e.AccessedAs, e.MarkerSHA256, e.Verdict, e.Rule,
			strings.Join(e.Problems, ";"))
	}
	return strings.Join(parts, "|")
}

func TestWave53EncodedMarkerAndSecretsNeverIndexed(t *testing.T) {
	marker := wave27Marker
	hexPart := strings.TrimPrefix(marker, canary.MarkerPrefix)
	b64 := base64.StdEncoding.EncodeToString([]byte(marker))
	pct := wave53PercentEncode(marker)
	hexEnc := hex.EncodeToString([]byte(marker))
	entity := wave53EntityEncode(marker)
	jwt := "eyJ" + strings.Repeat("a1_-", 6) + "." + strings.Repeat("b2_-", 6) + "." + strings.Repeat("c3_-", 6)

	root := t.TempDir()
	pack := validPack()
	pack.Finding.Title = "leak https://alice:example-pass-123@api.example.test/items?access_token=example-token-456&ok=1"
	pack.Finding.Severity = b64
	pack.Finding.OWASP = pct
	pack.Finding.CWE = hexEnc
	pack.Identities.Owner = "b0la\u200b-canary-" + hexPart
	pack.Identities.AccessedAs = "api_key=example-key-789"
	pack.Oracle.Verdict = jwt
	pack.Oracle.Rule = entity
	// The directory name itself is the uppercase marker.
	writePack(t, filepath.Join(root, strings.ToUpper(marker)), pack)

	second := validPack()
	second.Finding.Title = "Authorization: Bearer example.bearer.token123 " +
		"cookie: session=example-session-123; theme=dark password=hunter2-example"
	// The marker spelled with literal unicode escapes, as a
	// %q-quoted problem or a JSON string would carry it.
	var escaped strings.Builder
	for _, r := range marker {
		fmt.Fprintf(&escaped, "\\u%04x", r)
	}
	second.Oracle.Rule = escaped.String()
	writePack(t, filepath.Join(root, "second"), second)

	entries, err := Scan(root)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	for _, e := range entries {
		if e.Valid {
			t.Errorf("leaky pack indexed as valid: %+v", e)
		}
	}
	blob := strings.ToLower(wave53Joined(entries) + "\n" + Markdown(entries))
	for _, secret := range []string{
		marker, hexPart, strings.ToLower(b64), pct, hexEnc, entity,
		"example-pass-123", "example-token-456", "example-key-789",
		strings.ToLower(jwt), "example.bearer.token123",
		"example-session-123", "hunter2-example", "\u200b",
	} {
		if strings.Contains(blob, strings.ToLower(secret)) {
			t.Errorf("index leaks %q:\n%s", secret, blob)
		}
	}
	// Redaction is surgical: the non-secret context survives.
	if !strings.Contains(blob, "api.example.test") {
		t.Errorf("redaction nuked the whole title:\n%s", blob)
	}
}

func TestWave53MarkdownManualEntrySecretsAndMalformed(t *testing.T) {
	entries := []Entry{
		{
			Dir:          "https://bob:example-pass-999@host.test/p?token=example-token-999",
			Title:        "Bearer example-token-abc123",
			MarkerSHA256: "example-secret-marker",
			Valid:        true, // inconsistent: problems present
			Problems:     []string{"password=example-pass-111", "cookie: session=example-session-111; theme=dark"},
		},
		{Dir: "/packs/bad", Title: "\xff\xfe title\u202e", Valid: false},
	}
	md := Markdown(entries)
	for _, secret := range []string{
		"example-pass-999", "example-token-999", "example-token-abc123",
		"example-secret-marker", "example-pass-111", "example-session-111",
		"\u202e",
	} {
		if strings.Contains(md, secret) {
			t.Errorf("markdown leaks %q:\n%s", secret, md)
		}
	}
	// Fail closed: Valid=true with problems counts as invalid.
	for _, want := range []string{"- Total: 2", "- Valid: 0", "- Invalid: 2"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	if !utf8.ValidString(md) {
		t.Errorf("markdown is not valid UTF-8: %q", md)
	}
}

func TestWave53CorruptBoundaryAndPaddingFailClosed(t *testing.T) {
	root := t.TempDir()

	validJSON, err := json.Marshal(validPack())
	if err != nil {
		t.Fatal(err)
	}
	writeRaw(t, filepath.Join(root, "bom"), append([]byte{0xef, 0xbb, 0xbf}, validJSON...))
	writeRaw(t, filepath.Join(root, "deep"),
		[]byte(strings.Repeat(`{"a":`, 5000)+"1"+strings.Repeat("}", 5000)))
	writeRaw(t, filepath.Join(root, "nul"), []byte("{\"schema_version\":1}\x00garbage"))

	padded := validPack()
	padded.Identities.Owner = "  alice\u200b "
	padded.Identities.AccessedAs = "\tbob\n"
	padded.Finding.Severity = " high "
	padded.Oracle.Verdict = " confirmed "
	padded.Canary.MarkerSHA256 = " " + strings.Repeat("a", 64) + " "
	writePack(t, filepath.Join(root, "padded"), padded)

	controls := validPack()
	controls.Finding.Title = "a\u0000b\u202ec"
	controls.Oracle.Rule = "x\ty"
	writePack(t, filepath.Join(root, "controls"), controls)

	// Duplicate identical packs are both indexed, not collapsed.
	writePack(t, filepath.Join(root, "dup-a"), validPack())
	writePack(t, filepath.Join(root, "dup-b"), validPack())

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 7 {
		t.Fatalf("want 7 entries, got %+v", entries)
	}
	byBase := map[string]Entry{}
	for _, e := range entries {
		byBase[filepath.Base(e.Dir)] = e
	}
	for _, name := range []string{"bom", "deep", "nul"} {
		if e := byBase[name]; e.Valid || len(e.Problems) == 0 || e.Title != "" {
			t.Errorf("corrupt pack %s indexed as %+v", name, e)
		}
	}
	if !strings.Contains(strings.Join(byBase["deep"].Problems, ";"), "nesting") {
		t.Errorf("deep pack problem does not name nesting: %v", byBase["deep"].Problems)
	}
	e := byBase["padded"]
	if e.Valid || e.Owner != "alice" || e.AccessedAs != "bob" ||
		e.Severity != "high" || e.Verdict != "confirmed" || e.MarkerSHA256 != "" {
		t.Errorf("padded identity fields not normalised/fail-closed: %+v", e)
	}
	e = byBase["controls"]
	if e.Title != "abc" || e.Rule != "x y" {
		t.Errorf("control/format chars stored in entry: %+v", e)
	}
	if !byBase["dup-a"].Valid || !byBase["dup-b"].Valid {
		t.Errorf("duplicate packs not both valid: %+v", entries)
	}

	// Scan errors must not echo a secret-bearing path.
	secretFile := filepath.Join(t.TempDir(), strings.ToUpper(wave27Marker))
	if err := os.WriteFile(secretFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Scan(secretFile); err == nil ||
		strings.Contains(strings.ToLower(err.Error()), wave27Marker) {
		t.Errorf("Scan(file) error leaks marker: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "password=example-pass-222")
	if _, err := Scan(missing); err == nil ||
		strings.Contains(err.Error(), "example-pass-222") {
		t.Errorf("Scan(missing) error leaks secret: %v", err)
	}
}

// Lane X (2026-12-25): fixture sizes trimmed to just
// past the bounds they exercise — title/manual title
// still exceed the 256 KiB redact bound (marker at the
// tail, past the cut), rule/owner still exceed the
// 1024-byte field cap ~5x, and 300 bogus exchanges
// still produce far more than the 64-problem cap.
// Assertions unchanged; the 1 MiB/100000/3000 forms
// cost ~25s under parallel test load (217s -race).
func TestWave53HugeInputsBoundedAndDeterministic(t *testing.T) {
	root := t.TempDir()
	pack := validPack()
	pack.Finding.Title = strings.Repeat("A", 300000) + " " + wave27Marker
	pack.Oracle.Rule = strings.Repeat("B", 5000)
	pack.Identities.Owner = strings.Repeat("o", 5000)
	writePack(t, filepath.Join(root, "huge-fields"), pack)

	many := validPack()
	many.Exchanges = nil
	base := validPack().Exchanges[0]
	for i := 0; i < 300; i++ {
		ex := base
		ex.Role = "bogus"
		ex.Identity = "mallory"
		ex.Method = "DELETE"
		ex.URL = "https://evil.example.test/x"
		ex.Redacted = false
		many.Exchanges = append(many.Exchanges, ex)
	}
	writePack(t, filepath.Join(root, "many-problems"), many)

	first, err := Scan(root)
	if err != nil || len(first) != 2 {
		t.Fatalf("entries=%+v err=%v", first, err)
	}
	second, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatal("Scan of huge packs not deterministic")
	}
	if Markdown(first) != Markdown(second) {
		t.Fatal("Markdown of huge packs not byte-identical")
	}
	for _, e := range first {
		if e.Valid {
			t.Fatalf("huge pack indexed as valid: %s", e.Dir)
		}
		for _, field := range []string{e.Title, e.Rule, e.Owner} {
			if len(field) > 1100 {
				t.Errorf("field unbounded (%d bytes) in %s", len(field), e.Dir)
			}
		}
		if len(e.Problems) > 65 {
			t.Errorf("problems unbounded (%d) in %s", len(e.Problems), e.Dir)
		}
		for _, p := range e.Problems {
			if len(p) > 1100 {
				t.Errorf("problem unbounded (%d bytes) in %s", len(p), e.Dir)
			}
		}
	}
	blob := wave53Joined(first)
	if strings.Contains(blob, wave27Marker) {
		t.Error("huge title leaks marker at its tail")
	}
	if !strings.Contains(blob, "truncated") {
		t.Error("bounded fields/problems carry no truncation marker")
	}

	// A manually built huge entry renders bounded too.
	md := Markdown([]Entry{{Dir: "/p", Title: strings.Repeat("C", 300000)}})
	if len(md) > 5000 || !strings.Contains(md, "truncated") {
		t.Errorf("huge manual markdown unbounded: %d bytes", len(md))
	}

	// A root with more pack directories than the index cap is
	// truncated visibly (fail closed), never silently.
	bigRoot := t.TempDir()
	for i := 0; i < 10001; i++ {
		if err := os.Mkdir(filepath.Join(bigRoot, fmt.Sprintf("pack-%05d", i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := Scan(bigRoot)
	if err != nil {
		t.Fatal(err)
	}
	missing, truncated := 0, 0
	for _, e := range entries {
		for _, p := range e.Problems {
			if strings.Contains(p, "missing "+PackFile) {
				missing++
			}
			if strings.Contains(p, "truncated") {
				truncated++
			}
		}
	}
	if missing != 10000 || truncated != 1 {
		t.Errorf("huge root: %d missing-pack entries, %d truncation entries, want 10000/1 (total %d)",
			missing, truncated, len(entries))
	}
}

func TestWave53DeterministicOrderingCollidingDirs(t *testing.T) {
	root := t.TempDir()
	zzz := validPack()
	zzz.Finding.Title = "zzz-title"
	writePack(t, filepath.Join(root, wave27Marker), zzz)
	aaa := validPack()
	aaa.Finding.Title = "aaa-title"
	// This directory name is exactly what the marker directory
	// redacts to, so both entries share a Dir after redaction.
	writePack(t, filepath.Join(root, "canary-sha256:"+canary.Hash(wave27Marker)), aaa)

	first, err := Scan(root)
	if err != nil || len(first) != 2 {
		t.Fatalf("entries=%+v err=%v", first, err)
	}
	if first[0].Dir != first[1].Dir {
		t.Fatalf("expected colliding redacted dirs, got %+v", first)
	}
	if first[0].Title != "aaa-title" || first[1].Title != "zzz-title" {
		t.Fatalf("colliding dirs not tie-broken deterministically: %+v", first)
	}
	second, err := Scan(root)
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatalf("Scan not deterministic: %+v vs %+v (%v)", first, second, err)
	}
	reversed := []Entry{first[1], first[0]}
	if Markdown(first) != Markdown(reversed) {
		t.Fatal("Markdown serialisation depends on input order")
	}
	// Duplicate identical entries are rendered, not deduplicated.
	dup := Markdown([]Entry{first[0], first[0]})
	if !strings.Contains(dup, "- Total: 2") || strings.Count(dup, "aaa-title") != 2 {
		t.Fatalf("duplicate entries collapsed in markdown:\n%s", dup)
	}
}
