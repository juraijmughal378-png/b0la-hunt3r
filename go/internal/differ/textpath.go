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
//
// Lane S perf (2026-12-25): candidate starts are found with
// strings.IndexByte (SIMD memchr) for the lower/upper first
// byte instead of a naive per-byte loop — this ran ~19
// whole-body scans per 500KB text body and was ~12% flat CPU.
// The candidate set and order are exactly the naive loop's:
// ASCII first/upper bytes only, verified by matchFoldAt.
func foldIndex(s, needle string, from int, specials bool) int {
	first := needle[0]
	upper := first - 'a' + 'A'
	for from < len(s) {
		rest := s[from:]
		i := strings.IndexByte(rest, first)
		// The upper search is bounded by the lower hit:
		// unbounded, a needle whose upper byte is absent
		// rescans to end-of-string at every candidate
		// (quadratic on a large body; Lane S profile).
		limit := len(rest)
		if i >= 0 {
			limit = i
		}
		if j := strings.IndexByte(rest[:limit], upper); j >= 0 {
			i = j
		}
		if i < 0 {
			return -1
		}
		i += from
		if matchFoldAt(s, i, needle, specials) {
			return i
		}
		from = i + 1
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
	// Lane S perf: the builder is only started when a
	// replacement actually differs from its match. A pass
	// over already-masked text (authGeneric/bearer seeing
	// "Bearer <secret>") previously rebuilt the whole body
	// byte-identically. Consumed-match skipping (pos) is
	// unchanged either way; written tracks what the builder
	// has emitted so far.
	var out strings.Builder
	pos := 0
	written := 0
	changed := false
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
		match := s[p : p+loc[1]]
		if replacement := replace(match, loc); replacement != match {
			if !changed {
				out.Grow(len(s))
				changed = true
			}
			out.WriteString(s[written:p])
			out.WriteString(replacement)
			written = p + loc[1]
		}
		pos = p + loc[1]
	}
	if !changed {
		return s
	}
	out.WriteString(s[written:])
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
	j := strings.Index(pat, `)[0-9]*["']?`)
	if j < 0 {
		j = strings.Index(pat, `)["']?`)
	}
	if i < 0 || j <= i {
		return nil
	}
	return expandNameAlternatives(
		strings.Split(pat[i+3:j], "|"))
}

// expandNameAlternatives expands pattern alternatives made
// of lowercase letters/digits, [_-]? / [_-] separators, \.
// and optional letters into every spelling they can take.
// Nil if an alternative uses a construct it does not
// understand.
func expandNameAlternatives(alts []string) map[string]bool {
	set := make(map[string]bool)
	for _, alt := range alts {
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

// secretNameTrie is secretNames as a reversed trie (Lane S
// perf, 2026-12-25): candidate names ending at a separator
// are found by walking backwards from the name's last byte,
// instead of fold-lowering and map-looking-up every one of
// the ~25 substrings ending there (foldLowerName + map
// access were ~9% of DiffText500K CPU). A name containing a
// ſ/K fold variant is not in the trie walk's alphabet, so a
// non-ASCII byte in the window falls back to the substring
// loop below for that separator. Nil when secretNames is.
type secretNameEdge struct {
	c     byte
	child int
}

type secretNameNode struct {
	next     []secretNameEdge
	terminal bool
}

var secretNameTrie = buildSecretNameTrie()

func buildSecretNameTrie() []secretNameNode {
	if secretNames == nil {
		return nil
	}
	nodes := []secretNameNode{{}}
	for name := range secretNames {
		node := 0
		for i := len(name) - 1; i >= 0; i-- {
			c := name[i]
			child := -1
			for _, e := range nodes[node].next {
				if e.c == c {
					child = e.child
					break
				}
			}
			if child < 0 {
				child = len(nodes)
				nodes = append(nodes, secretNameNode{})
				nodes[node].next = append(nodes[node].next,
					secretNameEdge{c: c, child: child})
			}
			node = child
		}
		nodes[node].terminal = true
	}
	return nodes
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
// secretKeyStart is one candidate match start. manual marks
// a start found by the ASCII trie walk, where the name is
// known to be a secretNames spelling and the match can be
// parsed directly (parseSecretKeyAt) instead of running the
// anchored mega-regex; fallback starts keep the regex.
type secretKeyStart struct {
	pos    int
	manual bool
}

func replaceSecretKey(s string) string {
	var starts []secretKeyStart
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
		// A digit suffix on the name (password1=…)
		// is part of the name run parseSecretKeyAt
		// consumes; the candidate scans judge the
		// digit-stripped name (2026-12-29).
		nameEnd := end
		for nameEnd >= 0 && s[nameEnd] >= '0' && s[nameEnd] <= '9' {
			nameEnd--
		}
		if nameEnd < 0 {
			continue
		}
		if secretNameTrie != nil {
			// Reversed-trie walk (see secretNameTrie).
			// The 27-byte and minimum-3 bounds match the
			// substring loop below exactly.
			node := 0
			ascii := true
			for p := nameEnd; p >= 0 && p > nameEnd-27; p-- {
				c := s[p]
				if c >= 0x80 {
					ascii = false
					break
				}
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				child := -1
				for _, e := range secretNameTrie[node].next {
					if e.c == c {
						child = e.child
						break
					}
				}
				if child < 0 {
					break
				}
				node = child
				if secretNameTrie[node].terminal &&
					nameEnd-p+1 >= 3 {
					if p > 0 && (s[p-1] == '"' ||
						s[p-1] == '\'') {
						starts = append(starts,
							secretKeyStart{p - 1, true})
					}
					starts = append(starts,
						secretKeyStart{p, true})
				}
			}
			if ascii {
				continue
			}
			// Non-ASCII in the window: a fold-variant
			// name (paſſword) may start at or before
			// it. Fall through to the substring loop;
			// duplicate starts are deduped after sort.
		}
		if secretNames != nil {
			lo := nameEnd - 26
			if lo < 0 {
				lo = 0
			}
			for p := lo; p <= nameEnd-2; p++ {
				if c := s[p]; c < 0x80 && !isSecretNameFirst(c) {
					continue
				}
				name, ok := foldLowerName(s[p:nameEnd+1], buf[:0])
				// string(name) as a map key does not allocate.
				if !ok || !secretNames[string(name)] {
					continue
				}
				if p > 0 && (s[p-1] == '"' || s[p-1] == '\'') {
					starts = append(starts,
						secretKeyStart{p - 1, false})
				}
				starts = append(starts,
					secretKeyStart{p, false})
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
				starts = append(starts,
					secretKeyStart{p, false})
			}
		}
	}
	if len(starts) == 0 {
		return s
	}
	sort.Slice(starts, func(i, j int) bool {
		if starts[i].pos != starts[j].pos {
			return starts[i].pos < starts[j].pos
		}
		return starts[i].manual && !starts[j].manual
	})
	// Lazy builder as in replaceAtFoldCandidates (Lane S):
	// an already-masked assignment does not rebuild the body.
	var out strings.Builder
	pos := 0
	written := 0
	changed := false
	last := -1
	for _, start := range starts {
		p := start.pos
		if p < pos || p == last {
			continue
		}
		last = p
		var matchEnd, group1End, valueStart, valueEnd int
		if start.manual {
			var ok bool
			matchEnd, group1End, valueStart, valueEnd, ok =
				parseSecretKeyAt(s, p)
			if !ok {
				continue
			}
		} else {
			loc := secretKeyAnchoredRe.FindStringSubmatchIndex(s[p:])
			if loc == nil {
				continue
			}
			matchEnd = p + loc[1]
			group1End = p + loc[3]
			valueStart = p + loc[4]
			valueEnd = p + loc[5]
		}
		match := s[p:matchEnd]
		replacement := secretKeyReplacement(match,
			s[p:group1End], s[valueStart:valueEnd],
			s[matchEnd:])
		if replacement != match {
			if !changed {
				out.Grow(len(s))
				changed = true
			}
			out.WriteString(s[written:p])
			out.WriteString(replacement)
			written = matchEnd
		}
		pos = matchEnd
	}
	if !changed {
		return s
	}
	out.WriteString(s[written:])
	return out.String()
}

// parseSecretKeyAt parses a secretKeyRe match at p without
// the regex, for trie candidates (Lane S perf: the anchored
// ~100-alternative (?i) regex at every genuine secret name
// was the largest remaining text-path cost). The candidate
// guarantees the maximal name-charset run at p (after an
// optional quote) folds to a secretNames spelling ending
// where the separator scan found it, so the regex match at
// p — if any — has exactly that name: a shorter alternative
// would need a quote/space/separator right after it, but
// the run continues there, and a longer one would need
// name characters past the run. What remains is the fixed
// pattern tail, parsed exactly:
//
//	["']? NAME ["']? \s* [:=] \s* VALUE
//	VALUE = "(\\.|[^"\\])*" | '(\\.|[^'\\])*' | [^\s,;&}\]<]+
//
// with regex \s = [\t\n\f\r ] and "." excluding newline
// (a backslash-newline inside quotes defeats the quoted
// alternative, falling back to the unquoted run). Returns
// the match end, group-1 end and value span as absolute
// offsets, or ok=false for no match.
func parseSecretKeyAt(s string, p int) (matchEnd, group1End, valueStart, valueEnd int, ok bool) {
	i := p
	if i < len(s) && (s[i] == '"' || s[i] == '\'') {
		i++
	}
	nameStart := i
	for i < len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '_' || c == '-' ||
			c == '.') {
			break
		}
		i++
	}
	if i == nameStart {
		return 0, 0, 0, 0, false
	}
	if i < len(s) && (s[i] == '"' || s[i] == '\'') {
		i++
	}
	for i < len(s) && isRegexSpace(s[i]) {
		i++
	}
	if i >= len(s) || (s[i] != ':' && s[i] != '=') {
		return 0, 0, 0, 0, false
	}
	i++
	for i < len(s) && isRegexSpace(s[i]) {
		i++
	}
	group1End = i
	if i >= len(s) {
		return 0, 0, 0, 0, false
	}
	valueEnd = -1
	if s[i] == '"' || s[i] == '\'' {
		quote := s[i]
		j := i + 1
		for j < len(s) {
			switch s[j] {
			case '\\':
				if j+1 >= len(s) || s[j+1] == '\n' {
					j = len(s)
				} else {
					j += 2
				}
			case quote:
				valueEnd = j + 1
				j = len(s)
			default:
				j++
			}
		}
	}
	if valueEnd < 0 {
		j := i
		for j < len(s) {
			c := s[j]
			if isRegexSpace(c) || c == ',' || c == ';' ||
				c == '&' || c == '}' || c == ']' ||
				c == '<' {
				break
			}
			j++
		}
		if j == i {
			return 0, 0, 0, 0, false
		}
		valueEnd = j
	}
	return valueEnd, group1End, i, valueEnd, true
}

func isRegexSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' ||
		c == '\f' || c == '\r'
}

// secretKeyReplacement is the original secretKeyRe callback:
// mask the value, except an already-masked value or a scheme
// word after Authorization: (the credential after it is
// masked by the bearer/auth passes).
func secretKeyReplacement(match, group1, rawValue, rest string) string {
	value := strings.Trim(rawValue, `"'`)
	if value == MaskSecret {
		return match
	}
	// Wave 3B: a custom Authorization scheme whose credential
	// the generic-auth pass already masked ("Authorization:
	// CustomScheme <secret>") keeps its scheme word; a
	// scheme-less value has no masked credential after it
	// and is masked itself.
	// Lane S perf: gate the fold scan on the name's first
	// letter (after the optional quote); "authorization"
	// has no s/k, so no fold variant can start it.
	name := group1
	if len(name) > 0 && (name[0] == '"' || name[0] == '\'') {
		name = name[1:]
	}
	if len(name) >= len("authorization") &&
		(name[0] == 'a' || name[0] == 'A') &&
		containsFold(group1, "authorization", true) &&
		strings.HasPrefix(strings.TrimLeft(rest, " \t"), MaskSecret) {
		return match
	}
	// No length gate here: EqualFold matches fold variants
	// of different byte length ("HawK" == "hawk").
	for _, scheme := range []string{
		"bearer", "basic", "token", "apikey", "api-key",
		"digest", "hawk", "aws4-hmac-sha256",
	} {
		if strings.EqualFold(value, scheme) {
			return match
		}
	}
	return group1 + MaskSecret
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
		c >= 'A' && c <= 'F'
}

// maskTextUUIDs is textUUIDRe.ReplaceAllString(s, MaskUUID):
// fixed 36-byte shape, leftmost non-overlapping.
//
// Lane S perf: every match has '-' at offset 8, so candidate
// starts are 8 bytes before a '-' (found with IndexByte)
// instead of testing every byte offset. Candidates ascend
// with the dashes and starts inside a consumed match are
// skipped, exactly the leftmost non-overlapping sequence.
func maskTextUUIDs(s string) string {
	var out strings.Builder
	pos := 0
	matched := false
	for from := 0; ; {
		i := strings.IndexByte(s[from:], '-')
		if i < 0 {
			break
		}
		q := from + i
		from = q + 1
		p := q - 8
		if p < pos || p+36 > len(s) {
			continue
		}
		if isUUIDAt(s, p) {
			if !matched {
				out.Grow(len(s))
				matched = true
			}
			out.WriteString(s[pos:p])
			out.WriteString(MaskUUID)
			pos = p + 36
		}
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
	// Lane S perf: '-' candidates via IndexByte, and the
	// builder starts only when a match is actually masked
	// (a gate-rejected match is still consumed via pos,
	// but does not rebuild the body byte-identically).
	var out strings.Builder
	pos := 0
	written := 0
	changed := false
	for from := 4; from < len(s); {
		i := strings.IndexByte(s[from:], '-')
		if i < 0 {
			break
		}
		q := from + i
		from = q + 1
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
		if validISOTime(match) && !scheduleContextBefore(s, p) {
			if !changed {
				out.Grow(len(s))
				changed = true
			}
			out.WriteString(s[written:p])
			out.WriteString(MaskTime)
			written = p + loc[1]
		}
		pos = p + loc[1]
	}
	if !changed {
		return s
	}
	out.WriteString(s[written:])
	return out.String()
}

// maskTextRFC1123 is textRFC1123Re.ReplaceAllStringFunc with
// the validRFC1123 gate, via candidate windows: every match
// is "Www, ..." so candidate starts are three bytes before a
// ", " preceded by an upper-then-lower weekday shape. A match
// the gate rejects is still consumed.
func maskTextRFC1123(s string) string {
	// Lazy builder as in maskTextISOTimes (Lane S).
	var out strings.Builder
	pos := 0
	written := 0
	changed := false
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
		if validRFC1123(match) && !scheduleContextBefore(s, p) {
			if !changed {
				out.Grow(len(s))
				changed = true
			}
			out.WriteString(s[written:p])
			out.WriteString(MaskTime)
			written = p + loc[1]
		}
		pos = p + loc[1]
	}
	if !changed {
		return s
	}
	out.WriteString(s[written:])
	return out.String()
}

// replaceLongCodeQuery is longCodeQueryRe.ReplaceAllString
// with "${1}"+MaskSecret, computed via candidate windows
// (Lane S perf, 2026-12-25): every match starts with '?' or
// '&', so the anchored form is attempted only there instead
// of scanning the whole body with a (?i) alternation — that
// scan was ~29% of DiffText500K CPU. Candidates ascend and
// starts inside a consumed match are skipped, exactly the
// leftmost non-overlapping sequence ReplaceAllString
// produces; the builder starts only on an actual change
// (a replacement always differs: the value is 16+ chars,
// MaskSecret is not).
func replaceLongCodeQuery(s string) string {
	var starts []int
	for _, sep := range []byte{'?', '&'} {
		for from := 0; ; {
			i := strings.IndexByte(s[from:], sep)
			if i < 0 {
				break
			}
			starts = append(starts, from+i)
			from += i + 1
		}
	}
	if len(starts) == 0 {
		return s
	}
	sort.Ints(starts)
	var out strings.Builder
	pos := 0
	written := 0
	changed := false
	for _, p := range starts {
		if p < pos {
			continue // inside a consumed match
		}
		loc := longCodeQueryAnchoredRe.FindStringSubmatchIndex(s[p:])
		if loc == nil {
			continue
		}
		if !changed {
			out.Grow(len(s))
			changed = true
		}
		out.WriteString(s[written:p])
		out.WriteString(s[p+loc[2] : p+loc[3]])
		out.WriteString(MaskSecret)
		written = p + loc[1]
		pos = written
	}
	if !changed {
		return s
	}
	out.WriteString(s[written:])
	return out.String()
}
