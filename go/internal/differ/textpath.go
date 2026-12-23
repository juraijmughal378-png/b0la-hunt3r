package differ

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Text-path performance helpers (2026-12-22).
//
// Profile on a 500KB non-JSON body: NormalizeBody ~1.39s, of
// which secretKeyRe ~0.93s and each other (?i) regex ~18-52ms.
// Those patterns have no literal prefix, so RE2 tries hundreds
// of NFA states at every byte. The helpers here keep outcomes
// identical while avoiding whole-body scans:
//
//   - replaceSecretKey / replaceAtFoldCandidates attempt the
//     anchored form of a pattern only at candidate starts a
//     match must begin at, in ascending order, skipping starts
//     inside a consumed match — the same leftmost,
//     non-overlapping sequence ReplaceAllStringFunc produces.
//   - containsFold prefilters skip a regex only when a keyword
//     every match requires is absent from the current string.
//   - maskTextUUIDs / maskLongHexRuns are exact scanners for
//     fixed-shape patterns.
//
// Fold handling: (?i) folds ſ with s and K (Kelvin) with k, so
// candidate search must too, or a "paſſword=" match would be
// missed. The digest/hawk gates historically used
// strings.Contains(strings.ToLower(s), ...), where ſ does NOT
// fold to s but K does lower to k; containsFold's specials
// flag selects which semantics to replicate.

// prefilterMin is the size above which a containsFold scan is
// cheaper than the regex scan it may skip. Below it the regex
// runs directly, as before.
const prefilterMin = 4096

// matchFoldAt reports whether s[i:] begins with needle
// (lowercase ASCII) under case folding. specials adds the
// (?i)-only ſ→s fold; K→k applies either way (ToLower and
// (?i) agree on it).
func matchFoldAt(s string, i int, needle string, specials bool) bool {
	j := i
	for k := 0; k < len(needle); k++ {
		if j >= len(s) {
			return false
		}
		c := s[j]
		if c < 0x80 {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[k] {
				return false
			}
			j++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[j:])
		var folded byte
		switch {
		case r == 'K':
			folded = 'k'
		case r == 'ſ' && specials:
			folded = 's'
		default:
			return false
		}
		if folded != needle[k] {
			return false
		}
		j += size
	}
	return true
}

// foldIndex returns the first fold occurrence of needle at or
// after from, or -1. Needle's first letter must not be s or k
// (their fold variants are multibyte and would need candidate
// search too); every needle used here satisfies that.
func foldIndex(s, needle string, from int, specials bool) int {
	first := needle[0]
	upper := first - 'a' + 'A'
	for i := from; i < len(s); i++ {
		if s[i] != first && s[i] != upper {
			continue
		}
		if matchFoldAt(s, i, needle, specials) {
			return i
		}
	}
	return -1
}

func containsFold(s, needle string, specials bool) bool {
	return foldIndex(s, needle, 0, specials) >= 0
}

// mayContainFold is the prefilter gate: true when s is small
// (run the regex as before) or the required keyword is present
// under (?i) folding.
func mayContainFold(s, needle string) bool {
	return len(s) <= prefilterMin || containsFold(s, needle, true)
}

func isASCIIWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '_'
}

// replaceAtFoldCandidates replaces matches of an anchored
// pattern whose every match starts with \b followed by one of
// needles (lowercase ASCII) under (?i) folding — authHeaderRe,
// bearerRe, epochParamRe and isoParamRe all have that shape.
// Candidate starts are the fold occurrences of the needles; a
// start preceded by an ASCII word byte cannot satisfy \b
// (word bytes are ASCII, so a multibyte predecessor is never
// one) and is skipped, exactly as the unanchored scan would
// reject it. replace receives the match and its submatch
// indices relative to the match start.
func replaceAtFoldCandidates(s string, anchored *regexp.Regexp, needles []string, replace func(match string, groups []int) string) string {
	var starts []int
	for _, needle := range needles {
		for from := 0; ; {
			i := foldIndex(s, needle, from, true)
			if i < 0 {
				break
			}
			starts = append(starts, i)
			from = i + 1 // overlapping occurrences count too
		}
	}
	if len(starts) == 0 {
		return s
	}
	sort.Ints(starts)
	var out strings.Builder
	pos := 0
	matched := false
	last := -1
	for _, p := range starts {
		if p < pos || p == last {
			continue // inside a consumed match, or a duplicate
		}
		last = p
		if p > 0 && isASCIIWordByte(s[p-1]) {
			continue // \b cannot hold here
		}
		loc := anchored.FindStringSubmatchIndex(s[p:])
		if loc == nil {
			continue
		}
		if !matched {
			out.Grow(len(s))
			matched = true
		}
		out.WriteString(s[pos:p])
		out.WriteString(replace(s[p:p+loc[1]], loc))
		pos = p + loc[1]
	}
	if !matched {
		return s
	}
	out.WriteString(s[pos:])
	return out.String()
}

// isSecretNameFirst reports whether c can be the first byte of
// a secretKeyRe name alternative (fold variants ſ/K start with
// a byte >= 0x80 and are admitted separately by the caller).
func isSecretNameFirst(c byte) bool {
	if c >= 'A' && c <= 'Z' {
		c += 'a' - 'A'
	}
	switch c {
	case 'a', 'b', 'c', 'd', 'e', 'i', 'j', 'l', 'm', 'n', 'o',
		'p', 'r', 's', 't', 'u', 'v', 'w', 'x':
		return true
	}
	return false
}

// secretNames is every spelling a secretKeyRe name
// alternative can take (optional separators/letters expanded),
// derived from the pattern itself at init so it cannot drift
// from the regex. If the pattern ever gains a construct the
// expansion does not understand, secretNames is nil and
// replaceSecretKey falls back to attempting every plausible
// start in the window — slower, never wrong.
var secretNames = buildSecretNameSet()

func buildSecretNameSet() map[string]bool {
	pat := secretKeyRe.String()
	i := strings.Index(pat, "(?:")
	j := strings.Index(pat, `)["']?`)
	if i < 0 || j <= i {
		return nil
	}
	set := make(map[string]bool)
	for _, alt := range strings.Split(pat[i+3:j], "|") {
		variants := []string{""}
		for k := 0; k < len(alt); {
			var options []string
			switch {
			case strings.HasPrefix(alt[k:], "[_-]?"):
				options = []string{"", "_", "-"}
				k += len("[_-]?")
			case strings.HasPrefix(alt[k:], "[_-]"):
				options = []string{"_", "-"}
				k += len("[_-]")
			case strings.HasPrefix(alt[k:], `\.`):
				options = []string{"."}
				k += len(`\.`)
			case alt[k] >= 'a' && alt[k] <= 'z' ||
				alt[k] >= '0' && alt[k] <= '9':
				if k+1 < len(alt) && alt[k+1] == '?' {
					options = []string{"", alt[k : k+1]}
					k += 2
				} else {
					options = []string{alt[k : k+1]}
					k++
				}
			default:
				return nil
			}
			next := make([]string, 0, len(variants)*len(options))
			for _, v := range variants {
				for _, o := range options {
					next = append(next, v+o)
				}
			}
			if len(next) > 64 {
				return nil
			}
			variants = next
		}
		for _, v := range variants {
			set[v] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

// foldLowerName lowercases a candidate name under (?i)
// folding (ASCII, ſ→s, K→k) into buf. ok is false for any
// other character, which no name alternative contains.
func foldLowerName(s string, buf []byte) ([]byte, bool) {
	buf = buf[:0]
	for i := 0; i < len(s); {
		c := s[i]
		if c < 0x80 {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf = append(buf, c)
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch r {
		case 'ſ':
			buf = append(buf, 's')
		case 'K':
			buf = append(buf, 'k')
		default:
			return nil, false
		}
		i += size
	}
	return buf, true
}

// replaceSecretKey is secretKeyRe.ReplaceAllStringFunc with
// the original callback, computed via candidate windows.
// Every match contains its [:=] separator; scanning back from
// a separator over regex \s ([\t\n\f\r ]) and one optional
// quote lands on the name's last byte, and the name is at most
// 27 bytes even with ſ/K fold expansion (longest alternative
// aws_secret_access_key) — so candidate names are the
// substrings ending there, starting within 27 bytes. Only
// substrings that are actual name spellings (secretNames) are
// attempted against the anchored regex, plus the optional
// leading-quote start before each. Trying candidates in
// ascending order finds exactly the matches the whole-body
// scan finds.
func replaceSecretKey(s string) string {
	var starts []int
	var buf [32]byte
	for q := 0; q < len(s); q++ {
		if s[q] != ':' && s[q] != '=' {
			continue
		}
		r := q - 1
		for r >= 0 && (s[r] == ' ' || s[r] == '\t' || s[r] == '\n' ||
			s[r] == '\f' || s[r] == '\r') {
			r--
		}
		if r < 0 {
			continue
		}
		end := r
		if s[r] == '"' || s[r] == '\'' {
			end = r - 1
		}
		if end < 0 {
			continue
		}
		if secretNames != nil {
			lo := end - 26
			if lo < 0 {
				lo = 0
			}
			for p := lo; p <= end-2; p++ {
				if c := s[p]; c < 0x80 && !isSecretNameFirst(c) {
					continue
				}
				name, ok := foldLowerName(s[p:end+1], buf[:0])
				// string(name) as a map key does not allocate.
				if !ok || !secretNames[string(name)] {
					continue
				}
				if p > 0 && (s[p-1] == '"' || s[p-1] == '\'') {
					starts = append(starts, p-1)
				}
				starts = append(starts, p)
			}
			continue
		}
		lo := end - 40
		if lo < 0 {
			lo = 0
		}
		for p := lo; p <= end; p++ {
			if c := s[p]; c == '"' || c == '\'' || c >= 0x80 ||
				isSecretNameFirst(c) {
				starts = append(starts, p)
			}
		}
	}
	if len(starts) == 0 {
		return s
	}
	sort.Ints(starts)
	var out strings.Builder
	pos := 0
	matched := false
	last := -1
	for _, p := range starts {
		if p < pos || p == last {
			continue
		}
		last = p
		loc := secretKeyAnchoredRe.FindStringSubmatchIndex(s[p:])
		if loc == nil {
			continue
		}
		match := s[p : p+loc[1]]
		replacement := secretKeyReplacement(match, loc, s[p+loc[1]:])
		if !matched {
			out.Grow(len(s))
			matched = true
		}
		out.WriteString(s[pos:p])
		out.WriteString(replacement)
		pos = p + loc[1]
	}
	if !matched {
		return s
	}
	out.WriteString(s[pos:])
	return out.String()
}

// secretKeyReplacement is the original secretKeyRe callback:
// mask the value, except an already-masked value or a scheme
// word after Authorization: (the credential after it is
// masked by the bearer/auth passes).
func secretKeyReplacement(match string, loc []int, rest string) string {
	value := strings.Trim(match[loc[4]:loc[5]], `"'`)
	if value == MaskSecret {
		return match
	}
	// Wave 3B: a custom Authorization scheme whose credential
	// the generic-auth pass already masked ("Authorization:
	// CustomScheme <secret>") keeps its scheme word; a
	// scheme-less value has no masked credential after it
	// and is masked itself.
	if containsFold(match[loc[2]:loc[3]], "authorization", true) &&
		strings.HasPrefix(strings.TrimLeft(rest, " \t"), MaskSecret) {
		return match
	}
	for _, scheme := range []string{
		"bearer", "basic", "token", "apikey", "api-key",
		"digest", "hawk", "aws4-hmac-sha256",
	} {
		if strings.EqualFold(value, scheme) {
			return match
		}
	}
	return match[loc[2]:loc[3]] + MaskSecret
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
		c >= 'A' && c <= 'F'
}

// maskTextUUIDs is textUUIDRe.ReplaceAllString(s, MaskUUID):
// fixed 36-byte shape, leftmost non-overlapping.
func maskTextUUIDs(s string) string {
	var out strings.Builder
	pos := 0
	matched := false
	for i := 0; i+36 <= len(s); {
		if isUUIDAt(s, i) {
			if !matched {
				out.Grow(len(s))
				matched = true
			}
			out.WriteString(s[pos:i])
			out.WriteString(MaskUUID)
			i += 36
			pos = i
			continue
		}
		i++
	}
	if !matched {
		return s
	}
	out.WriteString(s[pos:])
	return out.String()
}

func isUUIDAt(s string, i int) bool {
	for j := 0; j < 36; j++ {
		c := s[i+j]
		switch j {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !isHexByte(c) {
				return false
			}
		}
	}
	return true
}

// maskLongHexRuns is textHexRe.ReplaceAllString(s, MaskHex):
// maximal hex runs of 32+ (the pattern has no boundaries).
func maskLongHexRuns(s string) string {
	var out strings.Builder
	pos := 0
	matched := false
	for i := 0; i < len(s); {
		if !isHexByte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isHexByte(s[j]) {
			j++
		}
		if j-i >= 32 {
			if !matched {
				out.Grow(len(s))
				matched = true
			}
			out.WriteString(s[pos:i])
			out.WriteString(MaskHex)
			pos = j
		}
		i = j
	}
	if !matched {
		return s
	}
	out.WriteString(s[pos:])
	return out.String()
}

// maskTextISOTimes is textISOTimeRe.ReplaceAllStringFunc with
// the validISOTime gate, via candidate windows: every match
// starts with four digits and a '-' at offset 4, so candidate
// starts are four bytes before a '-' preceded by four digits.
// A match the gate rejects is still consumed, as
// ReplaceAllStringFunc consumes it.
func maskTextISOTimes(s string) string {
	var out strings.Builder
	pos := 0
	matched := false
	for q := 4; q < len(s); q++ {
		if s[q] != '-' {
			continue
		}
		p := q - 4
		if p < pos {
			continue
		}
		digits := true
		for k := 0; k < 4; k++ {
			if s[p+k] < '0' || s[p+k] > '9' {
				digits = false
				break
			}
		}
		if !digits {
			continue
		}
		loc := textISOTimeAnchoredRe.FindStringIndex(s[p:])
		if loc == nil {
			continue
		}
		match := s[p : p+loc[1]]
		if !matched {
			out.Grow(len(s))
			matched = true
		}
		out.WriteString(s[pos:p])
		if validISOTime(match) {
			out.WriteString(MaskTime)
		} else {
			out.WriteString(match)
		}
		pos = p + loc[1]
	}
	if !matched {
		return s
	}
	out.WriteString(s[pos:])
	return out.String()
}

// maskTextRFC1123 is textRFC1123Re.ReplaceAllStringFunc with
// the validRFC1123 gate, via candidate windows: every match
// is "Www, ..." so candidate starts are three bytes before a
// ", " preceded by an upper-then-lower weekday shape. A match
// the gate rejects is still consumed.
func maskTextRFC1123(s string) string {
	var out strings.Builder
	pos := 0
	matched := false
	for from := 0; ; {
		i := strings.Index(s[from:], ", ")
		if i < 0 {
			break
		}
		q := from + i
		from = q + 1
		p := q - 3
		if p < pos || p < 0 {
			continue
		}
		if s[p] < 'A' || s[p] > 'Z' ||
			s[p+1] < 'a' || s[p+1] > 'z' ||
			s[p+2] < 'a' || s[p+2] > 'z' {
			continue
		}
		loc := textRFC1123AnchoredRe.FindStringIndex(s[p:])
		if loc == nil {
			continue
		}
		match := s[p : p+loc[1]]
		if !matched {
			out.Grow(len(s))
			matched = true
		}
		out.WriteString(s[pos:p])
		if validRFC1123(match) {
			out.WriteString(MaskTime)
		} else {
			out.WriteString(match)
		}
		pos = p + loc[1]
	}
	if !matched {
		return s
	}
	out.WriteString(s[pos:])
	return out.String()
}
