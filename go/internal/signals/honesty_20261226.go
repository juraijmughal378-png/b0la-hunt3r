package signals

import (
	"strings"
	"unicode"
)

// Adversarial roll-up honesty review (2026-12-26, wave 3
// lane). The 2026-12-25 boundary judged single words, so
// grouped PII (spaced card/SSN/IBAN), separator-word and
// two-word labels ("password : …", "private key: …"),
// homoglyph/fullwidth/combining-mark labels, encoded
// label separators ("password%3A…"), marker spellings
// ("b0la-marker-…"), passphrase continuations and
// punct-wrapped/assignment disguised verdicts
// ("(CONFIRMED)", "finding=true", "severity=critical")
// all reached the roll-up verbatim; whitespace/loudness
// duplicates inflated the count; and Module/Verdict
// bypassed cleanSignalField entirely. Helpers below
// close those spellings at the same boundary; ordinary
// prose controls in review_20261226_test.go stay
// byte-identical.

// foldSignalWord folds a word for judging only: fullwidth
// to ASCII, Cyrillic/Greek lookalikes to their Latin
// twins, combining marks dropped, lower-cased. The
// rendered text is never rewritten by folding — a word
// is only redacted/neutralised when its folded form is
// a label or claim.
func foldSignalWord(s string) string {
	needs := false
	for _, r := range s {
		if r >= 0x80 {
			needs = true
			break
		}
	}
	if !needs {
		return strings.ToLower(s)
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			r -= 0xfee0
		case unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r):
			continue
		default:
			if twin, ok := signalLookalikes[r]; ok {
				r = twin
			}
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

var signalLookalikes = map[rune]rune{
	// Cyrillic
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
	'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's',
	'һ': 'h', 'ԁ': 'd', 'А': 'a', 'В': 'b', 'Е': 'e',
	'К': 'k', 'М': 'm', 'Н': 'h', 'О': 'o', 'Р': 'p',
	'С': 'c', 'Т': 't', 'Х': 'x', 'І': 'i', 'Ј': 'j',
	'Ѕ': 's',
	// Greek
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v',
	'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
	'Α': 'a', 'Β': 'b', 'Ε': 'e', 'Η': 'h', 'Ι': 'i',
	'Κ': 'k', 'Μ': 'm', 'Ν': 'n', 'Ο': 'o', 'Ρ': 'p',
	'Τ': 't', 'Χ': 'x', 'Ζ': 'z',
}

// signalIBAN validates an unspaced IBAN (ISO 13616
// mod-97), so random alphanumeric IDs survive.
func signalIBAN(word string) bool {
	w := strings.ToUpper(strings.Trim(word, "\"'([{<)]}>.,;"))
	if len(w) < 15 || len(w) > 34 {
		return false
	}
	for i := 0; i < len(w); i++ {
		c := w[i]
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	if !(w[0] >= 'A' && w[0] <= 'Z' && w[1] >= 'A' && w[1] <= 'Z' &&
		isAllSignalDigits(w[2:4])) {
		return false
	}
	// Rearranged: BBAN + country + check digits, letters
	// expanded A=10..Z=35, remainder must be 1.
	rem := 0
	for _, part := range []string{w[4:], w[:4]} {
		for i := 0; i < len(part); i++ {
			c := part[i]
			if c >= '0' && c <= '9' {
				rem = (rem*10 + int(c-'0')) % 97
			} else {
				v := int(c-'A') + 10
				rem = (rem*10 + v/10) % 97
				rem = (rem*10 + v%10) % 97
			}
		}
	}
	return rem == 1
}

// signalMarkerWord catches canary/marker/sentinel
// spellings whose suffix is a value, not prose:
// canary_hunter2x9zz, b0la-marker-01234567,
// sentinel-0123456789abcdef. "canary token" and
// "evidence-marker" carry no digit-bearing suffix.
func signalMarkerWord(word string) bool {
	lower := foldSignalWord(strings.Trim(word, "\"'([{<)]}>.,;"))
	for _, marker := range []string{"canary", "marker", "sentinel"} {
		idx := strings.Index(lower, marker)
		if idx < 0 {
			continue
		}
		rest := lower[idx+len(marker):]
		if rest == "" || (rest[0] != '-' && rest[0] != '_' && rest[0] != '.') {
			continue
		}
		suffix := strings.Trim(rest, "-_.")
		if len(suffix) < 8 {
			continue
		}
		digit, alnum := false, true
		for i := 0; i < len(suffix); i++ {
			c := suffix[i]
			switch {
			case c >= '0' && c <= '9':
				digit = true
			case c >= 'a' && c <= 'z':
			default:
				alnum = false
			}
		}
		if alnum && digit {
			return true
		}
	}
	return false
}

// groupedSecretWords marks word indexes forming a
// grouped PII value across spaces: card 4-4-4-4 /
// 4-6-5 (Luhn), SSN 3-2-4 (SSA ranges), IBAN in
// 4-char groups (mod-97). Single words are judged by
// signalCardOrSSN/signalIBAN; only the spaced spellings
// need the sequence view.
func groupedSecretWords(words []string) []bool {
	marked := make([]bool, len(words))
	digits := func(w string) (string, bool) {
		w = strings.Trim(w, "\"'([{<)]}>.,;")
		return w, w != "" && isAllSignalDigits(w)
	}
	luhn := func(d string) bool {
		if len(d) < 13 || len(d) > 19 || d[0] < '2' || d[0] > '6' {
			return false
		}
		sum := 0
		for i := len(d) - 1; i >= 0; i-- {
			v := int(d[i] - '0')
			if (len(d)-i)%2 == 0 {
				v *= 2
				if v > 9 {
					v -= 9
				}
			}
			sum += v
		}
		return sum%10 == 0
	}
	for i := range words {
		// Card / SSN: runs of digit groups.
		for _, shape := range [][]int{{4, 4, 4, 4}, {4, 6, 5}, {4, 4, 4, 4, 3}, {3, 2, 4}} {
			if i+len(shape) > len(words) {
				continue
			}
			joined, ok := "", true
			for j, want := range shape {
				d, isDigits := digits(words[i+j])
				if !isDigits || len(d) != want {
					ok = false
					break
				}
				joined += d
			}
			if !ok {
				continue
			}
			valid := false
			if len(shape) == 3 && shape[0] == 3 {
				area := atoiSignal(joined[:3])
				valid = area != 0 && area != 666 && area < 900 &&
					atoiSignal(joined[3:5]) != 0 && atoiSignal(joined[5:]) != 0
			} else {
				valid = luhn(joined)
			}
			if valid {
				for j := range shape {
					marked[i+j] = true
				}
			}
		}
		// IBAN: CCdd then 4-char groups (last may be short).
		first := strings.Trim(words[i], "\"'([{<)]}>.,;")
		if len(first) == 4 && isSignalLetterByte(first, 0) &&
			isSignalLetterByte(first, 1) && isAllSignalDigits(first[2:]) {
			joined := first
			end := i
			for end+1 < len(words) {
				next := strings.Trim(words[end+1], "\"'([{<)]}>.,;")
				if len(next) < 1 || len(next) > 4 {
					break
				}
				alnum := true
				for k := 0; k < len(next); k++ {
					c := next[k]
					if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' ||
						c >= '0' && c <= '9') {
						alnum = false
					}
				}
				if !alnum {
					break
				}
				joined += next
				end++
				if len(next) < 4 {
					break
				}
			}
			if end > i && signalIBAN(joined) {
				for j := i; j <= end; j++ {
					marked[j] = true
				}
			}
		}
	}
	// Spaced international phone: "+1 415 555 0132".
	for i := 0; i+3 < len(words); i++ {
		if words[i] != "+1" {
			continue
		}
		ok := true
		for j, want := range []int{3, 3, 4} {
			d, isDigits := digits(words[i+1+j])
			if !isDigits || len(d) != want {
				ok = false
			}
		}
		if ok {
			for j := 0; j < 4; j++ {
				marked[i+j] = true
			}
		}
	}
	return marked
}

// hasGroupedSecret is the cheap pre-scan for the ASCII
// path: a digit group, a space, another digit group.
func hasGroupedSecret(s string) bool {
	// Cheap gate: a digit, a space and a digit (or an
	// IBAN country group) must exist before splitting.
	gate := false
	for i := 1; i+1 < len(s); i++ {
		if s[i] == ' ' && s[i-1] >= '0' && s[i-1] <= '9' &&
			s[i+1] >= '0' && s[i+1] <= '9' {
			gate = true
			break
		}
	}
	if !gate {
		return false
	}
	words, _ := splitSignalWords(s)
	for _, m := range groupedSecretWords(words) {
		if m {
			return true
		}
	}
	return false
}

// passphraseContinuationWords are prose words that end a
// passphrase continuation: after "password: <value> was
// observed" the prose is evidence, not secret.
var passphraseStopWords = map[string]bool{
	"was": true, "were": true, "is": true, "are": true,
	"in": true, "on": true, "at": true, "to": true,
	"the": true, "a": true, "an": true, "and": true,
	"or": true, "for": true, "with": true, "from": true,
	"observed": true, "expired": true, "missing": true,
	"required": true, "reset": true, "policy": true,
	"field": true, "header": true, "present": true,
	"invalid": true, "checked": true, "verified": true,
	"served": true, "response": true, "request": true,
	"end": true, "not": true, "no": true, "yes": true,
}

// strongPasswordLabel reports whether prev names a
// password/passphrase value in the strong (colon/equals
// or separator-word) form, whose following plain words
// may be passphrase continuation.
func strongPasswordLabel(prev2, prev string) bool {
	label := foldSignalWord(strings.Trim(prev, "\"'([{<"))
	if op := signalCompoundOp(label); op != "" {
		label = label[:len(label)-len(op)]
		return label == "password" || label == "passphrase" || label == "passwd"
	}
	if strings.HasSuffix(label, ":") || strings.HasSuffix(label, "=") {
		label = strings.TrimRight(label, ":=")
		return label == "password" || label == "passphrase" || label == "passwd"
	}
	if isSignalSeparatorWord(prev) {
		label2 := foldSignalWord(strings.Trim(prev2, "\"'([{<"))
		return label2 == "password" || label2 == "passphrase" || label2 == "passwd"
	}
	return false
}

func isSignalSeparatorWord(w string) bool {
	switch w {
	case ":", "=", "-", "->", "=>", "|":
		return true
	}
	// Compound assignment as its own word
	// ("password += …", lane K 2026-12-31) separates a
	// label from its value exactly as "=" does.
	return signalCompoundOp(w) == w && w != ""
}

// signalCompoundOps are the assignment operators that
// glue or separate a label and its value without being
// a plain "=" or ":" (lane K 2026-12-31):
// "password+=…", "token||=…", "secret??=…",
// "isFinding:=true". Longest first so "||=" wins
// over "|=".
var signalCompoundOps = []string{
	"<<=", ">>=", "||=", "&&=", "??=", ":=",
	"+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
}

// signalCompoundOp returns the compound assignment
// operator s ends with, or "".
func signalCompoundOp(s string) string {
	for _, op := range signalCompoundOps {
		if strings.HasSuffix(s, op) {
			return op
		}
	}
	return ""
}

// passphraseWord reports a plain alphabetic word that
// could continue a passphrase.
func passphraseWord(w string) bool {
	w = strings.Trim(w, "\"'([{<)]}>.,;")
	if len(w) < 3 || passphraseStopWords[foldSignalWord(w)] ||
		signalLabelStoplist[foldSignalWord(w)] {
		return false
	}
	for _, r := range w {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	return true
}

// dedupeKey normalises a signal for duplicate judgement:
// whitespace runs collapse and edges trim, so spelling
// variants of one signal count once. Loud is excluded —
// the same signal at two loudnesses is one signal, and
// the louder spelling (sorted first) is kept.
// 2026-12-30b: dynamic content is normalised for
// counting only (the rendered detail is unchanged) —
// two signals differing only in a request/trace/
// correlation ID, an ETag or an ISO timestamp are one
// signal counted twice. Host, identity, status and hit
// count are real distinctions and are never normalised.
// 2026-12-30c: vendor trace headers (x-correlation-id,
// cf-ray, traceparent, x-amzn-requestid), query-glued
// spellings (?requestId=…, page=1&traceId=…), timing
// values (took/elapsed/duration/latency), an epoch
// timestamp= and a space-separated clock time join the
// dynamic set; a bare dynamic label only swallows a
// following value-shaped word, so "requestId hits=3"
// and "etag observed" keep their distinctions.
func dedupeKey(s Signal) string {
	dynamicLabel := func(w string) (string, bool) {
		// Compound-assignment glue ("requestId+=…",
		// lane K wave 3) trims like "=" glue.
		key := foldSignalWord(strings.Trim(w, "\"'([{<)]}>.,;:=?&+-*/%|^"))
		key = strings.NewReplacer("-", "", "_", "", ".", "").Replace(key)
		switch key {
		case "requestid", "xrequestid", "traceid",
			"correlationid", "spanid", "etag",
			"xcorrelationid", "xtraceid", "cfray",
			"traceparent", "tracestate", "xamznrequestid",
			"xamzrequestid", "timestamp",
			"took", "elapsed", "elapsedms", "duration",
			"durationms", "latency", "latencyms":
			return key, true
		}
		return "", false
	}
	// splitDynamicKey judges the label at the end of a
	// glued key ("https://host/path?requestId",
	// "?traceId"), keeping the prefix — host and route
	// are real distinctions — in the normalised key.
	splitDynamicKey := func(key string) (string, bool) {
		prefix := ""
		if idx := strings.LastIndexAny(key, "/?&#"); idx >= 0 {
			prefix, key = key[:idx+1], key[idx+1:]
		}
		if normKey, dynamic := dynamicLabel(key); dynamic {
			return prefix + normKey, true
		}
		return "", false
	}
	isTimestamp := func(w string) bool {
		w = strings.Trim(w, "\"'([{<)]}>.,;")
		if len(w) < 19 || w[4] != '-' || w[7] != '-' ||
			(w[10] != 'T' && w[10] != 't') ||
			w[13] != ':' || w[16] != ':' {
			return false
		}
		for _, i := range []int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
			if w[i] < '0' || w[i] > '9' {
				return false
			}
		}
		return true
	}
	// isClockTime is the time half of a space-separated
	// timestamp ("2026-12-30 10:05:31").
	isClockTime := func(w string) bool {
		w = strings.Trim(w, "\"'([{<)]}>.,;")
		if len(w) < 8 || w[2] != ':' || w[5] != ':' {
			return false
		}
		for _, i := range []int{0, 1, 3, 4, 6, 7} {
			if w[i] < '0' || w[i] > '9' {
				return false
			}
		}
		return true
	}
	// dynamicValue reports whether the word after a bare
	// dynamic label is its value, not the next field or
	// an outcome word: a value carries a digit and no
	// assignment glue.
	dynamicValue := func(w string) bool {
		if strings.ContainsAny(w, "=:") {
			return false
		}
		for i := 0; i < len(w); i++ {
			if w[i] >= '0' && w[i] <= '9' {
				return true
			}
		}
		return false
	}
	norm := func(v string) string {
		words := strings.Fields(v)
		for i, w := range words {
			if isTimestamp(w) || isClockTime(w) {
				words[i] = "{dynamic}"
				continue
			}
			if strings.Contains(w, "=") {
				parts := strings.Split(w, "&")
				changed := false
				for j, part := range parts {
					if key, _, ok := strings.Cut(part, "="); ok {
						if normKey, dynamic := splitDynamicKey(key); dynamic {
							parts[j] = normKey + "={dynamic}"
							changed = true
						}
					}
				}
				if changed {
					words[i] = strings.Join(parts, "&")
					continue
				}
			}
			if key, _, ok := strings.Cut(w, ":"); ok {
				if normKey, dynamic := dynamicLabel(key); dynamic {
					words[i] = normKey + ":{dynamic}"
					continue
				}
			}
			if _, dynamic := dynamicLabel(w); dynamic &&
				i+1 < len(words) && dynamicValue(words[i+1]) {
				words[i+1] = "{dynamic}"
			}
		}
		return strings.Join(words, " ")
	}
	return norm(s.Module) + "\x00" + norm(s.Verdict) + "\x00" +
		norm(s.Subject) + "\x00" + norm(s.Detail)
}

// dedupeSignals collapses exact and whitespace-variant
// duplicates, keeping the first (loudest, post-sort)
// spelling. Distinct subjects/details are all kept.
func dedupeSignals(out []Signal) []Signal {
	seen := make(map[string]bool, len(out))
	deduped := out[:0]
	for _, s := range out {
		key := dedupeKey(s)
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, s)
	}
	return deduped
}

// makeSignal is the single construction boundary: every
// field, Module and Verdict included, passes
// cleanSignalField, so no module can smuggle a forged
// marker, claim or credential through a field the
// roll-up prints but previously did not clean. Normal
// module/verdict spellings pass byte-identical.
func makeSignal(module, verdict, subject, detail string, loud bool) Signal {
	return Signal{
		Module:  cleanSignalField(module),
		Verdict: cleanSignalField(verdict),
		Subject: cleanSignalField(subject),
		Detail:  cleanSignalField(detail),
		Loud:    loud,
	}
}
