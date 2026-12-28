package apikeyleak

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
)

// Review 2026-12-28 helpers: whole-value encodings and
// array-join split spellings. Decoded text is scan-time
// only and is never retained or printed; occurrences
// carry the decoded value's hash (via add) so an encoded
// send and a plain serve compare as the same credential,
// and an encoded own-echo stays quiet.

var (
	// A base64 candidate, optionally MIME-wrapped across
	// lines. Plain words match too; they are discarded
	// unless they decode to printable text carrying a
	// provider shape or a labelled secret field.
	encodedCandidateRe = regexp.MustCompile(
		`[A-Za-z0-9+/=_-]{24,}`)
	// MIME-wrapped base64: shorter chunks joined by
	// newlines; total length is checked at decode time.
	encodedWrappedRe = regexp.MustCompile(
		`[A-Za-z0-9+/=_-]{8,}(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/=_-]{4,})+`)
	hexCandidateRe = regexp.MustCompile(`\b[0-9a-fA-F]{40,}\b`)
	// Separator-spelled hex (2026-12-28b): byte pairs
	// joined by space/colon/comma, or a 0x byte list.
	separatedHexRe = regexp.MustCompile(
		`\b[0-9a-fA-F]{2}(?:[ :,][ ]?[0-9a-fA-F]{2}){15,}\b`)
	byteListHexRe = regexp.MustCompile(
		`(?:0[xX][0-9a-fA-F]{2}\s*,\s*){15,}0[xX][0-9a-fA-F]{2}`)
	base32CandidateRe = regexp.MustCompile(`^[A-Za-z2-7]+={0,6}$`)
	// ["ghp_", "…"].join("") is the split spelling an
	// array literal makes; only an empty separator joins
	// the bare credential (join("-") does not).
	arrayJoinRe   = regexp.MustCompile(`\[\s*((?:["'` + "`" + `][^"'` + "`" + `\n]*["'` + "`" + `]\s*,?\s*)+)\]\s*\.\s*join\(\s*(?:""|'')\s*\)`)
	quotedPieceRe = regexp.MustCompile(`["'` + "`" + `]([^"'` + "`" + `\n]*)["'` + "`" + `]`)
	// A decoded labelled value must itself be value-shaped
	// (no spaces), like the plain labelled capture.
	decodedValueRe = regexp.MustCompile(
		`^[A-Za-z0-9!#$%^*~\-+/_][A-Za-z0-9._\-+/=:!#$%^*~@]{15,}$`)
)

// joinArrayLiterals folds ["a","b"].join("") to ab.
func joinArrayLiterals(text string) string {
	if !strings.Contains(text, "join") {
		return text
	}
	return arrayJoinRe.ReplaceAllStringFunc(text, func(m string) string {
		sub := arrayJoinRe.FindStringSubmatch(m)
		var joined strings.Builder
		for _, piece := range quotedPieceRe.FindAllStringSubmatch(sub[1], -1) {
			joined.WriteString(piece[1])
		}
		return joined.String()
	})
}

// decodeEncodedValue decodes one whole value as base64
// (standard or URL-safe, padded or not), base32 or hex.
// The result must be printable ASCII.
func decodeEncodedValue(value string) (string, bool) {
	values := decodeEncodedValues(value)
	if len(values) == 0 {
		return "", false
	}
	return values[0], true
}

// decodeEncodedValues returns every distinct printable
// decoding: a base32 spelling is also base64-shaped, so
// returning only the first printable decoding could hide
// the credential behind a benign-looking one.
func decodeEncodedValues(value string) []string {
	value = strings.Join(strings.Fields(value), "")
	if len(value) < 24 || len(value) > 8192 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	keep := func(raw []byte, err error) {
		if err == nil && printableASCII(string(raw)) && !seen[string(raw)] {
			seen[string(raw)] = true
			out = append(out, string(raw))
		}
	}
	if len(value)%2 == 0 && hexCandidateRe.MatchString(value) &&
		len(hexCandidateRe.FindString(value)) == len(value) {
		keep(hex.DecodeString(value))
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		keep(enc.DecodeString(value))
	}
	if base32CandidateRe.MatchString(value) {
		upper := strings.ToUpper(value)
		keep(base32.StdEncoding.DecodeString(upper))
		keep(base32.StdEncoding.WithPadding(base32.NoPadding).
			DecodeString(strings.TrimRight(upper, "=")))
		keep(base32.HexEncoding.DecodeString(upper))
		keep(base32.HexEncoding.WithPadding(base32.NoPadding).
			DecodeString(strings.TrimRight(upper, "=")))
	}
	return out
}

func printableASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '\t' || s[i] == '\n' || s[i] == '\r' {
			continue
		}
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// scanEncodedValues inventories provider shapes and
// labelled secrets carried inside base64/hex encodings
// in text (two encoding rounds, mirroring decodeVariants),
// plus a labelled field whose value is itself encoded.
// add/addLabelled are scan's closures: values are hashed
// there and never retained.
func scanEncodedValues(text string, add func(pattern, value string),
	addLabelled func(value string)) {
	scanEncodedDepth(text, 0, add, addLabelled)
	// Labelled field with an encoded opaque value: the
	// plain capture already inventoried the encoded
	// spelling; add the decoded value so ownership
	// compares against a plain serve of the same secret.
	// A decoded provider shape is handled above and must
	// not double-count as labelled.
	for _, m := range labelledRe.FindAllStringSubmatch(text, -1) {
		for _, decoded := range decodeEncodedValues(
			strings.TrimRight(m[1], ".,;!")) {
			if decodedValueRe.MatchString(decoded) &&
				!matchesProviderShape(decoded) {
				addLabelled(decoded)
			}
		}
	}
}

func scanEncodedDepth(text string, depth int,
	add func(pattern, value string), addLabelled func(value string)) {
	if depth >= 2 {
		return
	}
	candidates := encodedCandidateRe.FindAllString(text, 512)
	candidates = append(candidates, encodedWrappedRe.FindAllString(text, 512)...)
	candidates = append(candidates, hexCandidateRe.FindAllString(text, 512)...)
	for _, m := range separatedHexRe.FindAllString(text, 64) {
		candidates = append(candidates, strings.NewReplacer(
			" ", "", ":", "", ",", "").Replace(m))
	}
	for _, m := range byteListHexRe.FindAllString(text, 64) {
		cleaned := strings.NewReplacer(
			"0x", "", "0X", "", ",", "", " ", "", "\t", "").Replace(m)
		candidates = append(candidates, cleaned)
	}
	seen := map[string]bool{}
	for _, candidate := range candidates {
		for _, decoded := range decodeEncodedValues(candidate) {
			if seen[decoded] {
				continue
			}
			seen[decoded] = true
			for _, def := range providerPatterns {
				hinted := false
				for _, hint := range def.hints {
					if strings.Contains(decoded, hint) {
						hinted = true
						break
					}
				}
				if !hinted {
					continue
				}
				for _, value := range def.re.FindAllString(decoded, -1) {
					if !isPlaceholder(value) {
						add(def.kind, value)
					}
				}
			}
			lowered := strings.ToLower(decoded)
			if strings.Contains(lowered, "key") ||
				strings.Contains(lowered, "secret") ||
				strings.Contains(lowered, "token") {
				for _, m := range labelledRe.FindAllStringSubmatch(decoded, -1) {
					addLabelled(m[1])
				}
			}
			// Double encoding: the decoded text may itself be
			// an encoded credential.
			scanEncodedDepth(decoded, depth+1, add, addLabelled)
		}
	}
}

func matchesProviderShape(value string) bool {
	for _, def := range providerPatterns {
		if def.re.MatchString(value) {
			return true
		}
	}
	return false
}
