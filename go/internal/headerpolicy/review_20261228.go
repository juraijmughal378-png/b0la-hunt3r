package headerpolicy

import (
	"html"
	"net/url"
	"strings"
)

// Wave J review (2026-12-28).

// decodeEncodedLabel undoes bounded percent-encoding
// and HTML-entity layers in an identity label, so an
// encoded spelling aggregates and redacts like the
// plain one instead of printing the encoded
// address/secret (entity parity with piileak,
// 2026-12-28 second pass).
func decodeEncodedLabel(s string) string {
	for i := 0; i < 3; i++ {
		decoded := s
		if unescaped, err := url.PathUnescape(decoded); err == nil {
			decoded = unescaped
		}
		decoded = html.UnescapeString(decoded)
		if decoded == s {
			return s
		}
		s = decoded
	}
	return s
}

// foldSegmentSpelling folds a path segment's disguised
// spellings (percent layers, fullwidth/math letters and
// digits, homoglyphs, format runes) for leak/ID judging:
// the rendered segment is readable in any of them.
func foldSegmentSpelling(seg string) string {
	seg = decodeEncodedLabel(seg)
	seg = foldDisguiseRunes(stripFormat(seg))
	return strings.Map(func(r rune) rune {
		if folded, ok := homoglyphLetters[r]; ok {
			return folded
		}
		return r
	}, seg)
}

// segmentLeakShape reports whether a segment carries a
// secret or address in any disguised spelling.
func segmentLeakShape(seg string) bool {
	folded := foldSegmentSpelling(seg)
	return containsSecretShape(seg) || containsSecretShape(folded) ||
		looksLikeEmail(seg) || looksLikeEmail(folded) ||
		isCredentialPair(folded)
}

// segmentIDShape reports whether a segment is ID-shaped
// in any disguised spelling (math/fullwidth digits are
// still digits once rendered).
func segmentIDShape(seg string) bool {
	folded := foldSegmentSpelling(seg)
	return shortIDSegment(seg) || shortIDSegment(folded) ||
		numericRe.MatchString(folded)
}
