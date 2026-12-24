package canary

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Lane BJ (2026-12-24): MaskMarkers had no fuzz target
// (only FindMarkers did), and lane BE is widening
// encoded-echo masking (base64 alignments, hex,
// percent/entity spellings of an echo). These targets
// pin the contract under arbitrary surrounding text:
// an embedded marker in any of those forms masks to
// the hash form with no raw/encoded echo surviving,
// and text that cannot contain a marker spelling or
// encoded echo is returned unchanged.

const maskFuzzMarker = MarkerPrefix + "0123456789abcdef0123456789abcdef"

func maskFuzzPercent(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteString("%")
		b.WriteString(strings.ToUpper(hex.EncodeToString([]byte{s[i]})))
	}
	return b.String()
}

func maskFuzzEntity(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteString("&#")
		b.WriteString(itoa(int(s[i])))
		b.WriteString(";")
	}
	return b.String()
}

func FuzzMaskMarkersEmbedded(f *testing.F) {
	f.Add("note: ", " end", uint8(0))
	f.Add("", "", uint8(1))
	f.Add("ab", "xyz", uint8(4))
	f.Add("a", "", uint8(5))
	f.Add("hello ", " trailing", uint8(6))
	f.Add("", "", uint8(2))
	f.Add("", "", uint8(3))
	f.Add("x", "y", uint8(8))
	f.Add("", "", uint8(9))
	f.Fuzz(func(t *testing.T, pre, post string, mode uint8) {
		if len(pre) > 256 || len(post) > 256 {
			t.Skip()
		}
		upper := strings.ToUpper(maskFuzzMarker)
		var echo string
		switch mode % 10 {
		case 0:
			echo = maskFuzzMarker
		case 1:
			echo = upper
		case 2:
			echo = maskFuzzPercent(maskFuzzMarker)
		case 3:
			echo = maskFuzzEntity(maskFuzzMarker)
		case 4:
			echo = base64.StdEncoding.EncodeToString(
				[]byte(pre + maskFuzzMarker + post))
			pre, post = "", ""
		case 5:
			echo = base64.RawURLEncoding.EncodeToString(
				[]byte(pre + upper + post))
			pre, post = "", ""
		case 6:
			echo = hex.EncodeToString(
				[]byte(pre + maskFuzzMarker + post))
			pre, post = "", ""
		case 7:
			echo = strings.ToUpper(hex.EncodeToString(
				[]byte(pre + upper + post)))
			pre, post = "", ""
		case 8:
			echo = maskFuzzPercent(base64.StdEncoding.
				EncodeToString([]byte(pre + maskFuzzMarker + post)))
			pre, post = "", ""
		case 9:
			echo = maskFuzzEntity(hex.EncodeToString(
				[]byte(pre + maskFuzzMarker + post)))
			pre, post = "", ""
		}
		in := "field=" + pre + echo + post + " end"
		got := MaskMarkers(in)
		wantHash := "canary-sha256:" + Hash(maskFuzzMarker)
		if !strings.Contains(got, wantHash) {
			t.Fatalf("mode %d: MaskMarkers(%q) = %q, hash form missing",
				mode%10, in, got)
		}
		if strings.Contains(strings.ToLower(got), maskFuzzMarker) {
			t.Fatalf("mode %d: MaskMarkers(%q) = %q, raw marker survives",
				mode%10, in, got)
		}
		if echo != "" && strings.Contains(got, echo) {
			t.Fatalf("mode %d: MaskMarkers(%q) = %q, echo survives",
				mode%10, in, got)
		}
		if found := FindMarkers(got); len(found) > 0 {
			t.Fatalf("mode %d: MaskMarkers(%q) = %q, FindMarkers = %v",
				mode%10, in, got, found)
		}
		if again := MaskMarkers(got); again != got {
			t.Fatalf("mode %d: MaskMarkers not idempotent: %q -> %q",
				mode%10, got, again)
		}
	})
}

func FuzzMaskMarkersBenignUnchanged(f *testing.F) {
	f.Add("ordinary text with no marker at all")
	f.Add("b0la-canary-nothexnothexnothexnothex12")
	f.Add("canary-sha256:" + Hash(maskFuzzMarker))
	f.Add(base64.StdEncoding.EncodeToString(
		[]byte("hello world, this is a long benign field value!!")))
	f.Add(hex.EncodeToString([]byte("hello world, benign hex field value here")))
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			t.Skip()
		}
		// Precondition: text that cannot contain a marker
		// spelling (no "b0la" under ASCII folding; any
		// non-ASCII byte makes containsFoldASCII answer
		// true, so those inputs skip) and carries no
		// encoded-echo signature must pass through
		// byte-identical — masking is exact, never a
		// heuristic rewrite of benign fields.
		if containsFoldASCII(s, "b0la") || encodedSignatureHit(s) {
			t.Skip()
		}
		if got := MaskMarkers(s); got != s {
			t.Fatalf("MaskMarkers(%q) = %q, want unchanged", s, got)
		}
	})
}
