// Package similarity is the Autorize-equivalent
// similarity baseline (reimplementation — not Autorize,
// not Burp): the comparison half of the Week 6 benchmark
// protocol (2026-12-16), frozen before any scoring run.
//
// It reproduces the verdict *shape* documented in
// docs/autorize-study.md — replay the owner's request
// under another session, compare status and response
// length/body similarity, and flag "Bypassed!" /
// "Not bypassed" / "Is enforced??" — with thresholds
// that are ours, pre-registered in the protocol (§5):
//
//   - "Bypassed!" when the cross-identity status is 2xx,
//     in the same status class as the owner's, and the
//     normalised-body token-Jaccard similarity is
//     >= 0.85;
//   - "Not bypassed" when the cross-identity status is
//     401/403/404, the cross body matches the frozen
//     enforcement-detector pattern list (and the owner's
//     does not), or similarity is < 0.50;
//   - "Is enforced??" otherwise.
//
// These numbers are not Autorize's internal comparison
// and must never be attributed to it. The baseline has
// no ownership model, no canary, and no proof: a flag
// here is a triage candidate for a human, exactly as in
// Autorize's workflow. It exists so the deterministic
// oracle can be measured against the incumbent approach
// on identical cases (internal/verdictbench) instead of
// against a straw man: bodies are normalised with the
// same differ normaliser the rest of the tool uses
// (timestamps, tokens and nonces masked), so dynamic
// content alone does not manufacture baseline errors.
//
// Pure and offline: inputs are status/body pairs, no
// network I/O, inputs never mutated, and no body text is
// retained in the result.
package similarity

import (
	"errors"
	"fmt"
	"html"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Verdict is one baseline flag, spelled as Autorize
// spells its three states so benchmark tables compare
// like with like.
type Verdict string

const (
	Bypassed        Verdict = "Bypassed!"
	NotBypassed     Verdict = "Not bypassed"
	EnforcedUnknown Verdict = "Is enforced??"
)

// Response is one captured response: the owner's own
// (baseline) or the cross-identity replay.
type Response struct {
	Status int
	Body   string
}

// Config is the frozen baseline configuration. The zero
// value is not usable; use DefaultConfig and vary the
// thresholds only for the protocol's sensitivity rows.
type Config struct {
	// BypassThreshold is the minimum normalised-body
	// token-Jaccard similarity for "Bypassed!".
	BypassThreshold float64
	// NotBypassedThreshold is the similarity below
	// which the verdict is "Not bypassed".
	NotBypassedThreshold float64
	// DenyPatterns is the enforcement-detector
	// equivalent: case-insensitive substrings that mark
	// a cross-identity body as an enforcement/login
	// response. Frozen before scoring; tuning it after
	// seeing results invalidates a benchmark run.
	DenyPatterns []string
}

// DefaultConfig returns the protocol-frozen baseline:
// 0.85 / 0.50 thresholds and the deny-pattern list
// authored from the lab response shapes known before
// this baseline existed (generic login/forbidden pages
// plus Juice Shop's anti-IDOR refusal text).
func DefaultConfig() Config {
	return Config{
		BypassThreshold:      0.85,
		NotBypassedThreshold: 0.50,
		DenyPatterns: []string{
			"access denied",
			"authentication required",
			"forbidden",
			"login",
			"malicious activity",
			"please sign in",
			"unauthorized",
		},
	}
}

// Validate reports whether cfg is a usable frozen
// configuration: thresholds in (0, 1] with the
// not-bypassed threshold strictly below the bypass
// threshold, and no empty deny pattern (an empty pattern
// would match every body).
func (cfg Config) Validate() error {
	if math.IsNaN(cfg.BypassThreshold) || math.IsNaN(cfg.NotBypassedThreshold) {
		return errors.New("thresholds must not be NaN")
	}
	if cfg.BypassThreshold <= 0 || cfg.BypassThreshold > 1 {
		return fmt.Errorf("bypass threshold must be in (0, 1], got %v", cfg.BypassThreshold)
	}
	if cfg.NotBypassedThreshold <= 0 || cfg.NotBypassedThreshold > 1 {
		return fmt.Errorf("not-bypassed threshold must be in (0, 1], got %v", cfg.NotBypassedThreshold)
	}
	if cfg.NotBypassedThreshold >= cfg.BypassThreshold {
		return errors.New("not-bypassed threshold must be below the bypass threshold")
	}
	for _, p := range cfg.DenyPatterns {
		if strings.TrimSpace(p) == "" {
			return errors.New("deny pattern must not be empty")
		}
		// Invalid UTF-8 would be silently rewritten to
		// U+FFFD by denyMatch's ToLower, retuning the
		// frozen detector to a replacement-character
		// pattern the operator never wrote (2026-12-28
		// review).
		if !utf8.ValidString(p) {
			return errors.New("deny pattern must be valid UTF-8")
		}
		// A pattern of invisible format characters only
		// folds to the empty string in denyMatch, and an
		// empty pattern matches every body — the same
		// footgun as a literally empty pattern.
		if foldInvisible(strings.TrimSpace(p)) == "" {
			return errors.New("deny pattern must not be only invisible format characters")
		}
	}
	return nil
}

// Result is one baseline verdict with the measurements
// behind it. It carries no body text.
type Result struct {
	Verdict     Verdict
	Similarity  float64 // normalised-body token Jaccard, 0..1
	LengthRatio float64 // min/max normalised body length, 0..1
	OwnerStatus int
	CrossStatus int
	Reason      string
}

// Flagged reports whether the verdict needs human
// triage under the protocol's primary analysis:
// "Bypassed!" and "Is enforced??" both cost operator
// time, so both count as flags.
func (r Result) Flagged() bool {
	// Hand-built/disguised spellings of the two triage
	// verdicts ("Bypassed", math-bold) still need triage;
	// empty/garbage verdicts stay unflagged (pinned).
	folded := proofcontract.FoldIdentityLabel(string(r.Verdict))
	folded = strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, folded)
	return folded == "bypassed" || folded == "isenforced"
}

// Flagger is a validated baseline configuration.
type Flagger struct {
	cfg Config
}

// New validates cfg and returns a Flagger. The deny
// patterns are copied so later caller mutation cannot
// retune a frozen baseline mid-run.
func New(cfg Config) (Flagger, error) {
	if err := cfg.Validate(); err != nil {
		return Flagger{}, err
	}
	patterns := make([]string, len(cfg.DenyPatterns))
	for i, p := range cfg.DenyPatterns {
		patterns[i] = strings.TrimSpace(p)
	}
	cfg.DenyPatterns = patterns
	return Flagger{cfg: cfg}, nil
}

// Config returns the flagger's frozen configuration.
func (f Flagger) Config() Config {
	cfg := f.cfg
	cfg.DenyPatterns = append([]string(nil), cfg.DenyPatterns...)
	return cfg
}

// Flag compares the cross-identity response against the
// owner's and returns the baseline verdict.
func (f Flagger) Flag(owner, cross Response) Result {
	ownerNorm := differ.NormalizeBody(owner.Body)
	crossNorm := differ.NormalizeBody(cross.Body)
	sim := Jaccard(Tokens(ownerNorm), Tokens(crossNorm))
	r := Result{
		Similarity:  sim,
		LengthRatio: lengthRatio(ownerNorm, crossNorm),
		OwnerStatus: owner.Status,
		CrossStatus: cross.Status,
	}
	if err := f.cfg.Validate(); err != nil {
		// A zero-value Flagger (never passed through New) must
		// not bypass on threshold 0: it cannot judge.
		r.Verdict = EnforcedUnknown
		r.Reason = "invalid baseline configuration: " + err.Error()
		return r
	}
	switch {
	case cross.Status == 401 || cross.Status == 403 || cross.Status == 404:
		r.Verdict = NotBypassed
		r.Reason = fmt.Sprintf("cross-identity status %d is a refusal status", cross.Status)
	case f.denyMatch(cross.Body) && !f.denyMatch(owner.Body):
		r.Verdict = NotBypassed
		r.Reason = "cross-identity body matches the enforcement-detector patterns and the owner's does not"
	case cross.Status >= 200 && cross.Status < 300 &&
		statusClass(cross.Status) == statusClass(owner.Status) &&
		sim >= f.cfg.BypassThreshold:
		r.Verdict = Bypassed
		simText, thresholdText := formatSimThreshold(sim, f.cfg.BypassThreshold)
		r.Reason = fmt.Sprintf("cross-identity status %d matches the owner's class and normalised-body similarity %s >= %s",
			cross.Status, simText, thresholdText)
	case sim < f.cfg.NotBypassedThreshold:
		r.Verdict = NotBypassed
		simText, thresholdText := formatSimThreshold(sim, f.cfg.NotBypassedThreshold)
		r.Reason = fmt.Sprintf("normalised-body similarity %s < %s", simText, thresholdText)
	default:
		r.Verdict = EnforcedUnknown
		r.Reason = fmt.Sprintf("cross-identity status %d, normalised-body similarity %s: neither clearly bypassed nor clearly enforced",
			cross.Status, formatSim(sim, f.cfg.BypassThreshold, f.cfg.NotBypassedThreshold))
	}
	return r
}

// Flag is Flag with DefaultConfig, for callers that do
// not vary the frozen baseline.
func Flag(owner, cross Response) Result {
	f, _ := New(DefaultConfig()) // DefaultConfig is valid by construction.
	return f.Flag(owner, cross)
}

// relation is the sign of a-b: -1, 0 or 1.
func relation(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// formatSim renders sim at the usual three decimals,
// widening the precision when rounding would move the
// printed value across (or onto) a threshold it did not
// cross: similarity 0.8496 must not print as "0.850"
// beside an "Is enforced??" verdict, and 0.4996 must not
// print as "0.500". The printed value stays on the same
// side of every threshold as the real one.
func formatSim(sim float64, thresholds ...float64) string {
	for dp := 3; dp <= 17; dp++ {
		text := fmt.Sprintf("%.*f", dp, sim)
		printed, err := strconv.ParseFloat(text, 64)
		if err != nil {
			break
		}
		same := true
		for _, threshold := range thresholds {
			if relation(printed, threshold) != relation(sim, threshold) {
				same = false
				break
			}
		}
		if same {
			return text
		}
	}
	return fmt.Sprintf("%.17f", sim)
}

// formatSimThreshold renders a similarity/threshold pair
// for a Reason inequality, starting at the usual
// 3-decimal similarity against the 2-decimal frozen
// threshold and widening both until the printed
// inequality is the true one. Fixed rounding printed
// "similarity 0.500 < 0.50" for a real 0.4996, and a
// sensitivity threshold such as 0.5049 printed as 0.50
// could invert the comparison the same way. Thresholds
// themselves are unchanged; only their rendering widens.
func formatSimThreshold(sim, threshold float64) (string, string) {
	for _, dp := range [][2]int{{3, 2}, {3, 3}, {4, 4}, {5, 5}, {6, 6},
		{8, 8}, {10, 10}, {12, 12}, {15, 15}, {17, 17}} {
		simText := fmt.Sprintf("%.*f", dp[0], sim)
		thresholdText := fmt.Sprintf("%.*f", dp[1], threshold)
		printedSim, errSim := strconv.ParseFloat(simText, 64)
		printedThreshold, errThreshold := strconv.ParseFloat(thresholdText, 64)
		if errSim == nil && errThreshold == nil &&
			relation(printedSim, printedThreshold) == relation(sim, threshold) {
			return simText, thresholdText
		}
	}
	return fmt.Sprintf("%.17f", sim), fmt.Sprintf("%.17f", threshold)
}

// foldInvisible drops zero-width/format characters
// (wave 25 BN): every Unicode format character (Cf —
// zero-width space/joiners, bidi controls, soft hyphen,
// BOM, tag characters), variation selectors, the
// combining grapheme joiner, Khmer/Mongolian
// inherent marks and the Hangul fillers (category Lo,
// so the Cf rule misses them; review 2026-12-28c).
// These render as nothing, so without
// folding an enforcement page reading "log<ZWSP>in"
// visually says "login" yet evades the detector's
// substring match and can score "Bypassed!" on
// similarity alone. Visible differences are untouched:
// whitespace stays literal (the double-space rule is
// pinned) and combining accents stay, so an accented
// lookalike still does not match "login". Thresholds and the
// frozen pattern list are unchanged; only invisible
// splitting of a pattern word is neutralised, on both
// the body and the pattern side.
func foldInvisible(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.Is(unicode.Cf, r):
			return -1
		case r == '\u034f':
			return -1
		case r >= '\u17b4' && r <= '\u17b5':
			return -1
		case r >= '\u180b' && r <= '\u180d' || r == '\u180f':
			return -1
		case r == '\u115f' || r == '\u1160' ||
			r == '\u3164' || r == '\uffa0':
			return -1
		case r >= '\ufe00' && r <= '\ufe0f':
			return -1
		case r >= '\U000e0000' && r <= '\U000e01ef':
			return -1
		}
		return r
	}, s)
}

// foldCase lowercases s for case-insensitive comparison.
// strings.ToLower alone is not case folding for Greek
// final sigma: Σ lowercases to σ, but the same letter
// word-finally in lowercase text is ς, so "ΟΔΟΣ" and
// "οδος" compared unequal despite differing only in case
// (2026-12-28 review). Folding ς to σ makes the two
// spellings one, as strings.EqualFold already treats
// them; the full foldings below (ß, ligatures, ſ) do the
// same for their spellings, and every other character
// keeps its ToLower form, so accented/Cyrillic lookalikes
// still do not match.
func foldCase(s string) string {
	// Full case foldings ToLower leaves split
	// (2026-12-28c review): ß is "ss" (its uppercase
	// spelling SS lowercases to "strasse" while "straße"
	// stayed itself), the Latin ligatures are their
	// letter sequences, and long s ſ is s.
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToLower(s) {
		switch r {
		case 'ς':
			b.WriteRune('σ')
		case 'ß':
			b.WriteString("ss")
		case 'ﬀ':
			b.WriteString("ff")
		case 'ﬁ':
			b.WriteString("fi")
		case 'ﬂ':
			b.WriteString("fl")
		case 'ﬃ':
			b.WriteString("ffi")
		case 'ﬄ':
			b.WriteString("ffl")
		case 'ﬅ', 'ﬆ':
			b.WriteString("st")
		case 'ſ':
			b.WriteRune('s')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// renderedText reduces a body to the text a browser
// renders: comments and inline-element tags vanish
// ("log<b>in</b>" is the one word "login"), block-level
// tags become a space so halves in separate blocks stay
// separate words, attribute values vanish with their tag,
// and script/style content — never rendered as page text —
// is dropped whole (2026-12-29b review), as is inert
// <template> content (2026-12-29c review). A '<' that cannot
// start a tag is literal text. Markup is stripped before
// character-reference decoding, so an encoded tag
// ("log&#60;b&#62;in") stays the literal text it renders
// as instead of joining the halves.
func renderedText(body string) string {
	inline := map[string]bool{
		"a": true, "abbr": true, "b": true, "bdi": true,
		"bdo": true, "cite": true, "code": true, "data": true,
		"dfn": true, "em": true, "i": true, "kbd": true,
		"mark": true, "q": true, "ruby": true, "s": true,
		"samp": true, "small": true, "span": true,
		"strong": true, "sub": true, "sup": true, "time": true,
		"u": true, "var": true, "wbr": true,
	}
	var b strings.Builder
	b.Grow(len(body))
	for i := 0; i < len(body); {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			b.WriteString(body[i:])
			break
		}
		b.WriteString(body[i : i+lt])
		i += lt
		rest := body[i:]
		if strings.HasPrefix(rest, "<!--") {
			end := strings.Index(rest[4:], "-->")
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}
		j := 1
		closing := false
		if j < len(rest) && rest[j] == '/' {
			closing = true
			j++
		}
		nameStart := j
		for j < len(rest) && (rest[j] >= 'a' && rest[j] <= 'z' ||
			rest[j] >= 'A' && rest[j] <= 'Z' ||
			rest[j] >= '0' && rest[j] <= '9' || rest[j] == '-') {
			j++
		}
		name := strings.ToLower(rest[nameStart:j])
		if name == "" || name[0] < 'a' || name[0] > 'z' {
			if len(rest) > 1 && (rest[1] == '!' || rest[1] == '?') {
				// Declaration or bogus comment: renders
				// as nothing.
				if end := strings.IndexByte(rest, '>'); end >= 0 {
					i += end + 1
					continue
				}
			}
			b.WriteByte('<')
			i++
			continue
		}
		// Tag end, honouring quoted attribute values.
		var quote byte
		end := -1
		for k := j; k < len(rest); k++ {
			c := rest[k]
			switch {
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '"' || c == '\'':
				quote = c
			case c == '>':
				end = k
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			b.WriteString(rest)
			break
		}
		if !closing {
			// Placeholder and alt text render on the page
			// (lane D 2026-12-31); other attribute values
			// (href, data-*, title tooltip) do not.
			for _, v := range visibleAttrValues(rest[j:end]) {
				b.WriteByte(' ')
				b.WriteString(v)
				b.WriteByte(' ')
			}
		}
		attrs := parseAttrs(rest[j:end])
		i += end + 1
		switch {
		case !closing && hiddenElement(attrs):
			// Hidden content renders nowhere (lane D
			// 2026-12-31): the hidden attribute and
			// display:none / visibility:hidden styles.
			i = skipElement(body, i, name)
			b.WriteByte(' ')
		case !closing && name == "details" && !hasAttr(attrs, "open"):
			// A closed details shows only its summary.
			closeStart, after := findElementClose(body, i, name)
			b.WriteByte(' ')
			b.WriteString(summaryText(body[i:closeStart]))
			b.WriteByte(' ')
			i = after
		case !closing && name == "dialog" && !hasAttr(attrs, "open"):
			i = skipElement(body, i, name)
			b.WriteByte(' ')
		case !closing && name == "template":
			// Template content is inert: parsed into a
			// separate fragment, rendered nowhere until
			// script clones it. Drop through the matching
			// close, counting nested templates.
			i = skipTemplate(body, i)
			b.WriteByte(' ')
		case !closing && (name == "script" || name == "style"):
			// Drop the element's content through its
			// closing tag; unterminated drops the rest.
			close := "</" + name
			idx := -1
			for from := i; from < len(body); {
				lt := strings.IndexByte(body[from:], '<')
				if lt < 0 {
					break
				}
				at := from + lt
				if at+len(close) <= len(body) &&
					strings.EqualFold(body[at:at+len(close)], close) {
					idx = at - i
					break
				}
				from = at + 1
			}
			if idx < 0 {
				i = len(body)
			} else if gt := strings.IndexByte(body[i+idx:], '>'); gt >= 0 {
				i += idx + gt + 1
			} else {
				i = len(body)
			}
			b.WriteByte(' ')
		case inline[name]:
			// Renders as nothing between the halves.
		default:
			b.WriteByte(' ')
		}
	}
	return b.String()
}

// parseAttrs parses a tag's attribute text into
// lower-cased name -> value (first spelling wins).
func parseAttrs(attrs string) map[string]string {
	out := map[string]string{}
	for i := 0; i < len(attrs); {
		for i < len(attrs) && (attrs[i] == ' ' || attrs[i] == '\t' ||
			attrs[i] == '\n' || attrs[i] == '\r' || attrs[i] == '/') {
			i++
		}
		start := i
		for i < len(attrs) && attrs[i] != '=' && attrs[i] != ' ' &&
			attrs[i] != '\t' && attrs[i] != '\n' && attrs[i] != '\r' &&
			attrs[i] != '/' {
			i++
		}
		name := strings.ToLower(attrs[start:i])
		for i < len(attrs) && (attrs[i] == ' ' || attrs[i] == '\t') {
			i++
		}
		value := ""
		if i < len(attrs) && attrs[i] == '=' {
			i++
			for i < len(attrs) && (attrs[i] == ' ' || attrs[i] == '\t') {
				i++
			}
			if i < len(attrs) && (attrs[i] == '"' || attrs[i] == '\'') {
				quote := attrs[i]
				i++
				vstart := i
				for i < len(attrs) && attrs[i] != quote {
					i++
				}
				value = attrs[vstart:i]
				if i < len(attrs) {
					i++
				}
			} else {
				vstart := i
				for i < len(attrs) && attrs[i] != ' ' && attrs[i] != '\t' &&
					attrs[i] != '\n' && attrs[i] != '\r' {
					i++
				}
				value = attrs[vstart:i]
			}
		}
		if name != "" {
			if _, seen := out[name]; !seen {
				out[name] = value
			}
		}
	}
	return out
}

func hasAttr(attrs map[string]string, name string) bool {
	_, ok := attrs[name]
	return ok
}

// hiddenElement reports the hidden attribute or a
// display:none / visibility:hidden inline style.
func hiddenElement(attrs map[string]string) bool {
	if hasAttr(attrs, "hidden") {
		return true
	}
	style := strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").
		Replace(strings.ToLower(attrs["style"]))
	return strings.Contains(style, "display:none") ||
		strings.Contains(style, "visibility:hidden")
}

// findElementClose returns the start of the close tag
// matching an element whose content starts at i, and the
// index just past it, counting nested same-name
// elements. Comments and quoted attribute values cannot
// forge a close; unterminated swallows the rest.
func findElementClose(body string, i int, name string) (int, int) {
	depth := 1
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			return len(body), len(body)
		}
		i += lt
		rest := body[i:]
		if strings.HasPrefix(rest, "<!--") {
			end := strings.Index(rest[4:], "-->")
			if end < 0 {
				return len(body), len(body)
			}
			i += 4 + end + 3
			continue
		}
		j := 1
		closing := false
		if j < len(rest) && rest[j] == '/' {
			closing = true
			j++
		}
		nameStart := j
		for j < len(rest) && (rest[j] >= 'a' && rest[j] <= 'z' ||
			rest[j] >= 'A' && rest[j] <= 'Z' ||
			rest[j] >= '0' && rest[j] <= '9' || rest[j] == '-') {
			j++
		}
		tag := strings.ToLower(rest[nameStart:j])
		var quote byte
		end := -1
		for k := j; k < len(rest); k++ {
			c := rest[k]
			switch {
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '"' || c == 39:
				quote = c
			case c == '>':
				end = k
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			return len(body), len(body)
		}
		if tag == name {
			switch {
			case closing:
				depth--
				if depth == 0 {
					return i, i + end + 1
				}
			case !strings.HasSuffix(strings.TrimSpace(rest[:end]), "/"):
				depth++
			}
		}
		i += end + 1
	}
	return len(body), len(body)
}

func skipElement(body string, i int, name string) int {
	_, after := findElementClose(body, i, name)
	return after
}

// summaryText renders the first <summary> inside a
// closed details element: the one part a browser shows.
func summaryText(content string) string {
	lower := strings.ToLower(content)
	open := strings.Index(lower, "<summary")
	if open < 0 {
		return ""
	}
	gt := strings.IndexByte(content[open:], '>')
	if gt < 0 {
		return ""
	}
	if hiddenElement(parseAttrs(content[open+len("<summary") : open+gt])) {
		return ""
	}
	inner := content[open+gt+1:]
	closeStart, _ := findElementClose(inner, 0, "summary")
	return renderedText(inner[:closeStart])
}

// visibleAttrValues returns the placeholder/alt
// attribute values in a tag's attribute text, in order.
func visibleAttrValues(attrs string) []string {
	var out []string
	for i := 0; i < len(attrs); {
		for i < len(attrs) && (attrs[i] == ' ' || attrs[i] == '\t' ||
			attrs[i] == '\n' || attrs[i] == '\r' || attrs[i] == '/') {
			i++
		}
		start := i
		for i < len(attrs) && attrs[i] != '=' && attrs[i] != ' ' &&
			attrs[i] != '\t' && attrs[i] != '\n' && attrs[i] != '\r' &&
			attrs[i] != '/' {
			i++
		}
		name := strings.ToLower(attrs[start:i])
		for i < len(attrs) && (attrs[i] == ' ' || attrs[i] == '\t') {
			i++
		}
		if i >= len(attrs) || attrs[i] != '=' {
			continue
		}
		i++
		for i < len(attrs) && (attrs[i] == ' ' || attrs[i] == '\t') {
			i++
		}
		var value string
		if i < len(attrs) && (attrs[i] == '"' || attrs[i] == '\'') {
			quote := attrs[i]
			i++
			vstart := i
			for i < len(attrs) && attrs[i] != quote {
				i++
			}
			value = attrs[vstart:i]
			if i < len(attrs) {
				i++
			}
		} else {
			vstart := i
			for i < len(attrs) && attrs[i] != ' ' && attrs[i] != '\t' &&
				attrs[i] != '\n' && attrs[i] != '\r' {
				i++
			}
			value = attrs[vstart:i]
		}
		if name == "placeholder" || name == "alt" {
			out = append(out, value)
		}
	}
	return out
}

// skipTemplate returns the index just past the
// </template> matching a template whose content starts at
// i, counting nested templates so an inner close does not
// end the outer one's inert content. Comments and quoted
// attribute values inside cannot forge a close; an
// unterminated template swallows the rest of the body.
func skipTemplate(body string, i int) int {
	depth := 1
	for i < len(body) {
		lt := strings.IndexByte(body[i:], '<')
		if lt < 0 {
			return len(body)
		}
		i += lt
		rest := body[i:]
		if strings.HasPrefix(rest, "<!--") {
			end := strings.Index(rest[4:], "-->")
			if end < 0 {
				return len(body)
			}
			i += 4 + end + 3
			continue
		}
		j := 1
		closing := false
		if j < len(rest) && rest[j] == '/' {
			closing = true
			j++
		}
		nameStart := j
		for j < len(rest) && (rest[j] >= 'a' && rest[j] <= 'z' ||
			rest[j] >= 'A' && rest[j] <= 'Z' ||
			rest[j] >= '0' && rest[j] <= '9' || rest[j] == '-') {
			j++
		}
		name := strings.ToLower(rest[nameStart:j])
		var quote byte
		end := -1
		for k := j; k < len(rest); k++ {
			c := rest[k]
			switch {
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '"' || c == '\'':
				quote = c
			case c == '>':
				end = k
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			return len(body)
		}
		if name == "template" {
			switch {
			case closing:
				depth--
				if depth == 0 {
					return i + end + 1
				}
			case !strings.HasSuffix(strings.TrimSpace(rest[:end]), "/"):
				depth++
			}
		}
		i += end + 1
	}
	return len(body)
}

// foldRenderedSpellings folds spellings that render as
// the same letters — fullwidth, mathematical alphanumeric
// styles, circled letters — for the enforcement detector
// only (lane D 2026-12-31: a login page spelled ｌｏｇｉｎ
// or 𝐥𝐨𝐠𝐢𝐧 evaded the detector). Tokens deliberately
// do not fold these (pinned: no NFKC in the similarity
// token set), so this fold lives in denyMatch alone.
func foldRenderedSpellings(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '\uff21' && r <= '\uff3a':
			return 'a' + r - '\uff21'
		case r >= '\uff41' && r <= '\uff5a':
			return 'a' + r - '\uff41'
		case r >= '\uff10' && r <= '\uff19':
			return '0' + r - '\uff10'
		case r >= '\U0001d400' && r <= '\U0001d6a3':
			off := (r - '\U0001d400') % 52
			if off < 26 {
				return 'a' + off
			}
			return 'a' + off - 26
		case r >= '\U0001d7ce' && r <= '\U0001d7ff':
			return '0' + (r-'\U0001d7ce')%10
		case r >= '\u24b6' && r <= '\u24cf':
			return 'a' + r - '\u24b6'
		case r >= '\u24d0' && r <= '\u24e9':
			return 'a' + r - '\u24d0'
		}
		return r
	}, s)
}

func (f Flagger) denyMatch(body string) bool {
	// Character references render as the characters they
	// name ("log&#105;n" is "login" on the page), so decode
	// them before matching (2026-12-29 review). One pass
	// only: a double-encoded "&amp;#105;" decodes to the
	// literal text "&#105;", exactly as a browser renders
	// it, and stays unmatched. Decoding first also lets
	// the folds below see an encoded uppercase or
	// zero-width character.
	lower := foldInvisible(foldCase(foldRenderedSpellings(html.UnescapeString(renderedText(body)))))
	for _, p := range f.cfg.DenyPatterns {
		if strings.Contains(lower, foldInvisible(foldCase(foldRenderedSpellings(p)))) {
			return true
		}
	}
	return false
}

func statusClass(status int) int {
	return status / 100
}

func lengthRatio(a, b string) float64 {
	la, lb := utf8.RuneCountInString(a), utf8.RuneCountInString(b)
	if la == 0 && lb == 0 {
		return 1
	}
	if la > lb {
		la, lb = lb, la
	}
	return float64(la) / float64(lb)
}

// Tokens splits a normalised body into its lowercase
// alphanumeric token set. JSON keys, string values and
// numbers all become tokens; punctuation and case carry
// no weight, matching a length/body-similarity
// comparison rather than a structural diff.
func Tokens(normalisedBody string) map[string]bool {
	tokens := map[string]bool{}
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens[cur.String()] = true
			cur.Reset()
		}
	}
	for _, c := range foldCase(normalisedBody) {
		// Unicode letters/digits are tokens too: an ASCII-only
		// rule tokenises two different non-ASCII bodies to two
		// empty sets and scores them identical (similarity 1).
		// Combining marks belong to the token they modify, so
		// an accent-only difference is a difference; an orphan
		// mark starts no token.
		if unicode.IsLetter(c) || unicode.IsDigit(c) ||
			(unicode.IsMark(c) && cur.Len() > 0) {
			cur.WriteRune(c)
		} else {
			flush()
		}
	}
	flush()
	return tokens
}

// Jaccard returns |a∩b| / |a∪b|. Two empty token sets
// are identical (1): two empty 2xx bodies look exactly
// alike to a similarity flagger, which is itself one of
// the shapes the benchmark measures. One empty set
// against a non-empty set is 0.
func Jaccard(a, b map[string]bool) float64 {
	// A false entry is an absent token, not a member.
	size := func(set map[string]bool) int {
		n := 0
		for _, present := range set {
			if present {
				n++
			}
		}
		return n
	}
	sizeA, sizeB := size(a), size(b)
	if sizeA == 0 && sizeB == 0 {
		return 1
	}
	inter := 0
	for tok, present := range a {
		if present && b[tok] {
			inter++
		}
	}
	union := sizeA + sizeB - inter
	return float64(inter) / float64(union)
}
