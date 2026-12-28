package canary

import (
	"strings"
	"testing"
)

// Review 2026-12-28 (wave X): a marker split by HTML
// tags (b0la-<b>canary</b>-..., tags inside the words or
// the hex body) or echoed as raw UTF-16LE/BE bytes still
// carries the whole 128-bit body, so MaskMarkers must
// mask it like every other spelling.
func TestReview20261228bTagSplitAndUTF16MarkersMasked(t *testing.T) {
	marker := MarkerPrefix + "0123456789abcdef0123456789abcdef"
	body := marker[len(MarkerPrefix):]
	want := "canary-sha256:" + Hash(marker)

	tagSplit := []string{
		"b0la-<b>canary</b>-" + body,
		"b0<span>la</span>-ca<span>nary</span>-" + body,
		"b0la-canary-<span class=\"hl\">" + body[:16] + "</span>" + body[16:],
		"b0la-canary-" + body[:8] + "<!--x-->" + body[8:],
		"note: b0la-<em>canary</em>-" + body + " end",
	}
	for _, in := range tagSplit {
		got := MaskMarkers(in)
		if strings.Contains(got, body) || !strings.Contains(got, want) {
			t.Errorf("tag-split marker not masked: %q -> %q", in, got)
		}
	}

	utf16 := func(be bool, bom string) string {
		var b strings.Builder
		b.WriteString(bom)
		for i := 0; i < len(marker); i++ {
			if be {
				b.WriteByte(0)
				b.WriteByte(marker[i])
			} else {
				b.WriteByte(marker[i])
				b.WriteByte(0)
			}
		}
		return b.String()
	}
	for name, in := range map[string]string{
		"le":     "x" + utf16(false, "") + "y",
		"be":     "x" + utf16(true, "") + "y",
		"le bom": utf16(false, "\xff\xfe"),
		"be bom": utf16(true, "\xfe\xff"),
	} {
		got := MaskMarkers(in)
		if strings.Contains(got, body) || !strings.Contains(got, want) {
			t.Errorf("utf16 %s marker not masked: %q -> %q", name, in, got)
		}
		// The hex body must not survive in UTF-16 either.
		if strings.Contains(got, body[:1]+"\x00"+body[1:2]) ||
			strings.Contains(got, "\x00"+body[:1]+"\x00"+body[1:2]) {
			t.Errorf("utf16 %s hex body survives: %q", name, got)
		}
	}

	// Positive controls: benign HTML / UTF-16 text and a
	// marker-shaped prefix with a non-hex body stay readable.
	for _, in := range []string{
		"<b>hello</b> <span class=\"x\">world, this is benign text</span>",
		"b0la-<b>canary</b>-" + strings.Repeat("z", 32),
		"h\x00e\x00l\x00l\x00o\x00 \x00w\x00o\x00r\x00l\x00d\x00, benign utf16 text here",
	} {
		if got := MaskMarkers(in); got != in {
			t.Errorf("benign input changed: %q -> %q", in, got)
		}
	}
}
