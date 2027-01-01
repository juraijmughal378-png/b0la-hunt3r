// Package mutationaudit is CLI 206 (2027-01-01, Week 5
// day 3): offline confirmation audit for mutation
// round-2 attempts (verb swap, method override,
// content-type swap, duplicate field). A mutation is
// confirmed ONLY on private-marker receipt or a
// verified state effect in read-back records, with a
// refused unmutated baseline as control. HEAD/OPTIONS
// spec behaviour and Allow-header recon are never
// findings; a 2xx alone confirms nothing.
//
// Lane A hardening (2027-01-01): a marker already
// present in the baseline (echo included) is
// already_accessible, not mutation proof; encoded
// marker forms (percent, JSON/HTML escapes, base64,
// hex, invisible splits, case change) count as
// receipt; a delete effect needs a gone (404/410)
// read-back after a marker-bearing before record,
// and a planted effect needs readable read-backs, so
// refusal echoes and session-expiry read-backs forge
// nothing; HEAD/OPTIONS are spec behaviour only on
// 2xx; input/report parsing is schema-strict (exact
// keys, no lone surrogates) and ParseReport rejects
// verdict/status/proof combinations Build cannot
// produce.
//
// Lane E wave2 hardening (2027-01-01): rows carry
// baseline/mutated/override methods, content types,
// baseline-marker receipt and read-back
// conclusiveness (schema_version stays 1: CLI 206 is
// same-day, pre-push, and the fields are additive for
// JSON consumers; ParseReport now refuses pre-wave2
// rows without methods rather than trusting them, so
// regenerate any same-day report). ParseReport
// refuses verdict/method combinations Build cannot
// produce: no-mutation (same-method verb swap, no-op
// override, same-type content swap when the baseline
// type is recorded) or HEAD/OPTIONS-baseline
// confirmed, spec_behaviour for a non-HEAD/OPTIONS
// effective method (or HEAD with a refused baseline),
// accepted_no_effect for HEAD/OPTIONS or for DELETE
// without a conclusive read-back, already_accessible
// without baseline-marker receipt, clean verdicts
// hiding a baseline marker, and any state effect
// without a conclusive read-back. A baseline that
// already received the marker is already_accessible
// even when the mutated response does not repeat it,
// and a marker split across the baseline and mutated
// records is inconclusive, never clean. Markers split
// across JSON string values or header values and
// ROT13/reversed/atbash/separator-split/byte-array
// spellings count as receipt; low-diversity markers
// are not proof material.
package mutationaudit

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const Notice = "Offline mutation audit only: no traffic was sent. " +
	"Recorded responses are operator-supplied and their authenticity is not verified; " +
	"confirmed means marker receipt or verified state effect in these records, " +
	"and enforced/spec_behaviour describe these records, not proof the endpoint is safe."

const (
	MaxCases = 10000
	maxBytes = 32 << 20
	maxBody  = 1 << 20
)

type Response struct {
	Status  int               `json:"status"`
	Body    string            `json:"body"`
	Headers map[string]string `json:"headers,omitempty"`
}

type Case struct {
	ID             string `json:"id"`
	Kind           string `json:"kind"` // verb_swap|method_override|content_type_swap|duplicate_field
	Path           string `json:"path"`
	Owner          string `json:"owner"`
	Attacker       string `json:"attacker"`
	BaselineMethod string `json:"baseline_method"`
	MutatedMethod  string `json:"mutated_method"`
	Override       string `json:"override,omitempty"`
	ContentType    string `json:"content_type,omitempty"`
	// BaselineContentType, when recorded for a
	// content_type_swap, lets Build refuse a swap that
	// changed nothing; absent, the swap is operator
	// assertion.
	BaselineContentType string    `json:"baseline_content_type,omitempty"`
	PrivateMarkers      []string  `json:"private_markers,omitempty"`
	PlantedValue        string    `json:"planted_value,omitempty"`
	Baseline            *Response `json:"baseline_response,omitempty"`
	Mutated             Response  `json:"mutated_response"`
	ReadbackBefore      *Response `json:"readback_before,omitempty"`
	ReadbackAfter       *Response `json:"readback_after,omitempty"`
}

type Input struct {
	Cases []Case `json:"cases"`
}

type Options struct {
	FailOnConfirmed    bool
	FailOnInconclusive bool
	MaxConfirmed       int
	MaxSet             bool
}

type Row struct {
	Index               int    `json:"index"`
	ID                  string `json:"id"`
	Kind                string `json:"kind"`
	Path                string `json:"path"`
	Owner               string `json:"owner"`
	Attacker            string `json:"attacker"`
	Verdict             string `json:"verdict"`
	BaselineMethod      string `json:"baseline_method"`
	MutatedMethod       string `json:"mutated_method"`
	Override            string `json:"override,omitempty"`
	ContentType         string `json:"content_type,omitempty"`
	BaselineContentType string `json:"baseline_content_type,omitempty"`
	BaselineStatus      int    `json:"baseline_status"`
	MutatedStatus       int    `json:"mutated_status"`
	MarkerInMutated     bool   `json:"marker_in_mutated"`
	// BaselineMarker reports the private marker was
	// already received in the unmutated baseline.
	BaselineMarker bool `json:"baseline_marker"`
	StateEffect    bool `json:"state_effect"`
	// ReadbackConclusive reports whether the read-back
	// pair could decide state at all; a state effect
	// implies it, and an accepted DELETE requires it.
	ReadbackConclusive bool   `json:"readback_conclusive"`
	Reason             string `json:"reason"`
}

type Gate struct {
	Tripped bool     `json:"tripped"`
	Reasons []string `json:"reasons"`
}

type Report struct {
	SchemaVersion     int    `json:"schema_version"`
	Notice            string `json:"notice"`
	Total             int    `json:"total_cases"`
	Confirmed         int    `json:"confirmed"`
	Enforced          int    `json:"enforced"`
	SpecBehaviour     int    `json:"spec_behaviour"`
	AcceptedNoEffect  int    `json:"accepted_no_effect"`
	AlreadyAccessible int    `json:"already_accessible"`
	Inconclusive      int    `json:"inconclusive"`
	Rows              []Row  `json:"rows"`
	Gate              Gate   `json:"gate"`
}

var verdictReason = map[string]string{
	"confirmed":          "private marker received or verified state effect under the mutation, with the unmutated baseline refused; status alone never confirms",
	"enforced":           "mutated request was refused (400/401/403/404/405/406/409/410/415/422/501); the mutation did not reach guarded data or state in these records",
	"spec_behaviour":     "HEAD/OPTIONS spec behaviour or Allow-header reconnaissance only; not a finding without guarded data or state effect",
	"accepted_no_effect": "mutated request was accepted (2xx) but no private marker and no verified state effect; accepted is not confirmed",
	"already_accessible": "unmutated baseline already received the marker or effect, so the mutation is not the cause; triage the baseline access itself",
	"inconclusive":       "missing or unusable control records (baseline, markers/planted value, or read-back pair); never clean",
}

var kinds = map[string]bool{"verb_swap": true, "method_override": true, "content_type_swap": true, "duplicate_field": true}

// invisibleRune reports controls and format characters
// that can spoof a rendered label or split a marker
// occurrence invisibly (bidi controls/isolates,
// zero-width, soft hyphen, variation selectors, tag
// characters), mirroring normaudit.
func invisibleRune(r rune) bool {
	if r >= 0x20 && r < 0x7f {
		return false
	}
	return r < 0x20 || (r >= 0x7f && r <= 0x9f) ||
		r == 0x00ad || r == 0x034f || r == 0x061c || r == 0x115f ||
		r == 0x1160 || r == 0x17b4 || r == 0x17b5 ||
		(r >= 0x180b && r <= 0x180f) ||
		(r >= 0x200b && r <= 0x200f) ||
		(r >= 0x202a && r <= 0x202e) ||
		(r >= 0x2060 && r <= 0x206f) ||
		r == 0x2800 || r == 0x3164 || r == 0xfeff || r == 0xffa0 ||
		(r >= 0xfe00 && r <= 0xfe0f) ||
		(r >= 0xfff9 && r <= 0xfffb) ||
		r == 0xfffe || r == 0xffff ||
		(r >= 0xe0000 && r <= 0xe007f) ||
		(r >= 0xe0100 && r <= 0xe01ef)
}

func cleanLabel(s string) bool {
	if s == "" || len(s) > 256 || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if invisibleRune(r) {
			return false
		}
	}
	return true
}

// confusableRune maps common Cyrillic/Greek lookalikes
// to the Latin letter they render as, so a homoglyph
// identity cannot pose as a second account.
func confusableRune(r rune) (rune, bool) {
	switch r {
	case 0x0430, 0x03b1:
		return 'a', true
	case 0x0435, 0x03b5:
		return 'e', true
	case 0x043e, 0x03bf:
		return 'o', true
	case 0x0440, 0x03c1:
		return 'p', true
	case 0x0441:
		return 'c', true
	case 0x0445, 0x03c7:
		return 'x', true
	case 0x0443:
		return 'y', true
	case 0x0456, 0x0454, 0x03b9:
		return 'i', true
	case 0x0458:
		return 'j', true
	case 0x0455:
		return 's', true
	case 0x04bb:
		return 'h', true
	case 0x0501:
		return 'd', true
	case 0x03ba:
		return 'k', true
	case 0x03bd:
		return 'v', true
	case 0x03c4:
		return 't', true
	case 0x03c5:
		return 'u', true
	case 0x0410, 0x0391:
		return 'A', true
	case 0x0412, 0x0392:
		return 'B', true
	case 0x0415, 0x0395:
		return 'E', true
	case 0x0417, 0x0396:
		return 'Z', true
	case 0x041d, 0x0397:
		return 'H', true
	case 0x0406, 0x0399:
		return 'I', true
	case 0x041a, 0x039a:
		return 'K', true
	case 0x041c, 0x039c:
		return 'M', true
	case 0x041e, 0x039f:
		return 'O', true
	case 0x0420, 0x03a1:
		return 'P', true
	case 0x0421:
		return 'C', true
	case 0x0422, 0x03a4:
		return 'T', true
	case 0x0425, 0x03a7:
		return 'X', true
	}
	return r, false
}

// latinBase maps common Latin-1 accented letters to
// their base letter so precomposed and decomposed
// spellings fold together.
func latinBase(r rune) rune {
	switch {
	case r >= 0xc0 && r <= 0xc5, r >= 0xe0 && r <= 0xe5:
		return 'a'
	case r == 0xc6 || r == 0xe6:
		return 'a'
	case r == 0xc7 || r == 0xe7:
		return 'c'
	case r >= 0xc8 && r <= 0xcb, r >= 0xe8 && r <= 0xeb:
		return 'e'
	case r >= 0xcc && r <= 0xcf, r >= 0xec && r <= 0xef:
		return 'i'
	case r == 0xd0 || r == 0xf0:
		return 'd'
	case r == 0xd1 || r == 0xf1:
		return 'n'
	case r >= 0xd2 && r <= 0xd6, r >= 0xf2 && r <= 0xf6, r == 0xd8, r == 0xf8:
		return 'o'
	case r >= 0xd9 && r <= 0xdc, r >= 0xf9 && r <= 0xfc:
		return 'u'
	case r == 0xdd || r == 0xfd || r == 0xff:
		return 'y'
	case r == 0xde || r == 0xfe:
		return 't'
	case r == 0xdf:
		return 's'
	}
	return r
}

// fold normalises a label for identity/duplicate
// comparison: case, whitespace runs, trailing dots,
// fullwidth forms, ligatures, homoglyphs and
// invisibles do not create a distinct identity.
func fold(s string) string {
	// Fast path: plain lowercase ASCII, single internal
	// spaces, no trailing dot folds to itself.
	identity := s != "" && s[len(s)-1] != '.' && s[0] != ' ' && s[len(s)-1] != ' '
	prevSpace := false
	for i := 0; identity && i < len(s); i++ {
		c := s[i]
		if c >= 0x80 || c < 0x20 || c == 0x7f || (c >= 'A' && c <= 'Z') || (c == ' ' && prevSpace) {
			identity = false
			break
		}
		prevSpace = c == ' '
	}
	if identity {
		return s
	}
	var b strings.Builder
	space := false
	for _, r := range s {
		if invisibleRune(r) && !unicode.IsSpace(r) {
			continue
		}
		if unicode.Is(unicode.Mn, r) {
			// Combining mark: decomposed spelling folds
			// to the base letter.
			continue
		}
		r = latinBase(r)
		if unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		if r >= 0xff01 && r <= 0xff5e {
			r = r - 0xff01 + 0x21
		}
		switch r {
		case 0xfb00:
			b.WriteString("ff")
			continue
		case 0xfb01:
			b.WriteString("fi")
			continue
		case 0xfb02:
			b.WriteString("fl")
			continue
		case 0xfb03:
			b.WriteString("ffi")
			continue
		case 0xfb04:
			b.WriteString("ffl")
			continue
		case 0xfb05, 0xfb06:
			b.WriteString("st")
			continue
		}
		if plain, ok := confusableRune(r); ok {
			r = plain
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.TrimRight(b.String(), ".")
}

func validMethod(m string) bool {
	if m == "" || len(m) > 32 || m[0] == '-' || m[len(m)-1] == '-' {
		return false
	}
	prevHyphen := false
	for i := 0; i < len(m); i++ {
		c := m[i]
		if c == '-' {
			if prevHyphen {
				return false
			}
			prevHyphen = true
			continue
		}
		if c < 'A' || c > 'Z' {
			return false
		}
		prevHyphen = false
	}
	return true
}

func validPath(p string) bool {
	if !strings.HasPrefix(p, "/") || len(p) > 2048 || !utf8.ValidString(p) ||
		strings.TrimSpace(p) != p || strings.ContainsAny(p, " \t\r\n") {
		return false
	}
	for _, r := range p {
		if invisibleRune(r) {
			return false
		}
	}
	return true
}

func validMarker(m string) bool {
	if len(m) < 8 || len(m) > 512 || !utf8.ValidString(m) || strings.TrimSpace(m) != m {
		return false
	}
	// Low-diversity values ("AAAAAAAA", "abababab")
	// occur in ordinary bodies by chance and cannot
	// prove receipt or stored state.
	distinct := map[rune]bool{}
	for _, r := range m {
		if invisibleRune(r) {
			return false
		}
		distinct[r] = true
	}
	return len(distinct) >= 4
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)):
		default:
			return false
		}
	}
	return true
}

// validContentType accepts a media type with optional
// name=value parameters; free text is not a recorded
// content-type swap.
func validContentType(ct string) bool {
	if !cleanLabel(ct) {
		return false
	}
	parts := strings.Split(ct, ";")
	media := strings.TrimSpace(parts[0])
	slash := strings.Index(media, "/")
	if slash < 0 || strings.Count(media, "/") != 1 ||
		!isToken(media[:slash]) || !isToken(media[slash+1:]) {
		return false
	}
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		eq := strings.Index(p, "=")
		if eq < 0 || !isToken(p[:eq]) {
			return false
		}
		v := p[eq+1:]
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		if v == "" || strings.ContainsAny(v, " \t") {
			return false
		}
	}
	return true
}

func validateResponse(name string, r Response) error {
	if r.Status < 100 || r.Status > 599 {
		return fmt.Errorf("mutationaudit: %s status out of range", name)
	}
	if len(r.Body) > maxBody || !utf8.ValidString(r.Body) {
		return fmt.Errorf("mutationaudit: %s body too large or not UTF-8", name)
	}
	if len(r.Headers) > 128 {
		return fmt.Errorf("mutationaudit: %s too many headers", name)
	}
	var seen map[string]bool
	if len(r.Headers) > 0 {
		seen = map[string]bool{}
	}
	for k, v := range r.Headers {
		if !isToken(k) || len(k) > 256 || len(v) > 8192 || !utf8.ValidString(v) {
			return fmt.Errorf("mutationaudit: %s header invalid", name)
		}
		if seen[fold(k)] {
			return fmt.Errorf("mutationaudit: %s duplicate header name", name)
		}
		seen[fold(k)] = true
		for _, ch := range v {
			if unicode.IsControl(ch) && ch != '\t' {
				return fmt.Errorf("mutationaudit: %s header control character", name)
			}
		}
	}
	return nil
}

// percentDecode decodes %XX sequences, leaving
// invalid sequences untouched.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// jsonUnescape resolves backslash escapes anywhere in
// the haystack (JSON string content, \uXXXX forms),
// leaving invalid escapes untouched.
func jsonUnescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		switch s[i+1] {
		case 'x':
			if i+3 < len(s) {
				if v, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i += 3
					continue
				}
			}
			b.WriteByte(s[i])
		case '"', '\\', '/':
			b.WriteByte(s[i+1])
			i++
		case 'b':
			b.WriteByte('\b')
			i++
		case 'f':
			b.WriteByte('\f')
			i++
		case 'n':
			b.WriteByte('\n')
			i++
		case 'r':
			b.WriteByte('\r')
			i++
		case 't':
			b.WriteByte('\t')
			i++
		case 'u':
			if i+5 < len(s) {
				if v, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil {
					r := rune(v)
					i += 5
					// Surrogate pair.
					if v >= 0xd800 && v <= 0xdbff && i+6 < len(s) && s[i+1] == '\\' && s[i+2] == 'u' {
						if lo, err := strconv.ParseUint(s[i+3:i+7], 16, 32); err == nil && lo >= 0xdc00 && lo <= 0xdfff {
							r = 0x10000 + (rune(v)-0xd800)*0x400 + (rune(lo) - 0xdc00)
							i += 6
						}
					}
					b.WriteRune(r)
					continue
				}
			}
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func stripInvisible(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if invisibleRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// stripTags removes markup tags so a marker split by
// HTML formatting still reads as received text.
func stripTags(s string) string {
	if !strings.Contains(s, "<") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '<' {
			if j := strings.IndexByte(s[i:], '>'); j >= 0 && j < 256 {
				i += j
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// decodeView repeatedly applies the decodings an
// attacker can apply to a received body: HTML
// entities, JSON escapes and percent-encoding (double
// encoding included), then strips invisibles that
// split a marker spelling.
// quotedPrintableDecode resolves =XX escapes and
// soft line breaks.
func quotedPrintableDecode(s string) string {
	if !strings.Contains(s, "=") {
		return s
	}
	s = strings.ReplaceAll(s, "=\r\n", "")
	s = strings.ReplaceAll(s, "=\n", "")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '=' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func decodeView(s string) string {
	out := s
	for i := 0; i < 4; i++ {
		next := quotedPrintableDecode(percentDecode(jsonUnescape(html.UnescapeString(stripTags(out)))))
		if next == out {
			break
		}
		out = next
	}
	return stripInvisible(out)
}

// markerForms are the spellings searched in a
// haystack variant: exact, URL-escaped, JSON-escaped,
// hex, and the alignment-stable cores of the base64
// encodings (a marker inside a larger base64 blob
// keeps a deterministic core regardless of the bytes
// around it).
type markerFormSet struct {
	forms      []string
	alnumForms []string
}

var formsCache = struct {
	sync.Mutex
	m map[string]markerFormSet
}{m: map[string]markerFormSet{}}

func cachedMarkerFormSet(m string) markerFormSet {
	formsCache.Lock()
	defer formsCache.Unlock()
	if f, ok := formsCache.m[m]; ok {
		return f
	}
	if len(formsCache.m) >= 4096 {
		formsCache.m = map[string]markerFormSet{}
	}
	set := markerFormSet{forms: markerForms(m)}
	for _, f := range set.forms {
		if len(f) >= 8 && alnumOnly(f) == f {
			set.alnumForms = append(set.alnumForms, f)
		}
	}
	formsCache.m[m] = set
	return set
}

func cachedMarkerForms(m string) []string {
	return cachedMarkerFormSet(m).forms
}

// rot13, reversed and atbash spellings are decodable
// receipt forms an operator can apply to a body.
func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

func atbash(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'z' - (r - 'a')
		case r >= 'A' && r <= 'Z':
			return 'Z' - (r - 'A')
		}
		return r
	}, s)
}

func reversedRunes(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// alnumOnly drops every non-alphanumeric byte, so
// separator-split spellings (spaced letters, dots,
// underscores, spaced hex, MIME-wrapped base64)
// read as one token. Callers require a minimum core
// length so punctuation-heavy markers cannot match
// on a fragment.
func alnumOnly(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// alnumLowerOnly is alnumOnly with ASCII lowering in
// one pass, for the separator-split haystack view.
func alnumLowerOnly(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			b.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + 'a' - 'A')
		}
	}
	return b.String()
}

func markerForms(m string) []string {
	forms := []string{m, strings.ToLower(m), url.QueryEscape(m), url.PathEscape(m),
		hex.EncodeToString([]byte(m)), strings.ToUpper(hex.EncodeToString([]byte(m))),
		rot13(m), strings.ToLower(rot13(m)),
		reversedRunes(m), strings.ToLower(reversedRunes(m)),
		atbash(m), strings.ToLower(atbash(m))}
	for _, t := range []string{m, rot13(m), reversedRunes(m), atbash(m)} {
		if core := alnumOnly(strings.ToLower(t)); len(core) >= 8 {
			forms = append(forms, core)
		}
	}
	if b, err := json.Marshal(m); err == nil && len(b) >= 2 {
		forms = append(forms, string(b[1:len(b)-1]))
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		for k := 0; k < 3; k++ {
			raw := append(make([]byte, k), m...)
			e := enc.EncodeToString(raw)
			drop := []int{0, 2, 3}[k]
			if drop >= len(e) {
				continue
			}
			core := strings.TrimRight(e[drop:], "=")
			if len(core) > 6 {
				core = core[:len(core)-2]
			}
			if len(core) >= 8 {
				forms = append(forms, core)
				if ac := alnumOnly(strings.ToLower(core)); len(ac) >= 8 {
					forms = append(forms, ac)
				}
			}
		}
	}
	seen := map[string]bool{}
	out := forms[:0]
	for _, f := range forms {
		if f != "" && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

// jsonStringValuesConcat concatenates the string
// values (not keys) of a JSON-shaped haystack in
// document order, so a marker split across fields
// or array elements reassembles. Keys are skipped:
// {"a":"CANARY-","b":"7f3a"} carries the marker in
// its values, while marker fragments used as keys
// are not value receipt.
func jsonStringValuesConcat(s string) string {
	return jsonStringConcat(s, false)
}

// jsonStringKeysConcat concatenates object keys in
// document order: a marker split across keys is
// received just as a full marker used as a key is.
func jsonStringKeysConcat(s string) string {
	return jsonStringConcat(s, true)
}

func jsonStringConcat(s string, keys bool) string {
	var b strings.Builder
	found := false
	for i := 0; i < len(s); i++ {
		if s[i] != '"' && s[i] != '\'' {
			continue
		}
		quote := s[i]
		j := i + 1
		for j < len(s) {
			if s[j] == '\\' {
				j += 2
				continue
			}
			if s[j] == quote {
				break
			}
			j++
		}
		if j >= len(s) {
			break
		}
		k := j + 1
		for k < len(s) && (s[k] == ' ' || s[k] == '\t' || s[k] == '\n' || s[k] == '\r') {
			k++
		}
		isKey := k < len(s) && s[k] == ':'
		if isKey != keys {
			i = j
			continue
		}
		b.WriteString(jsonUnescape(s[i+1 : j]))
		found = true
		i = j
	}
	if !found {
		return ""
	}
	return b.String()
}

// formValuesConcat concatenates the values of
// form/cookie/query pairs (a=...&b=..., a=...; b=...)
// in order, percent-decoded, so a marker split
// across fields reassembles.
func formValuesConcat(s string) string {
	if !strings.Contains(s, "=") {
		return ""
	}
	var b strings.Builder
	found := false
	for _, pair := range strings.FieldsFunc(s, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		eq := strings.Index(pair, "=")
		if eq < 0 {
			continue
		}
		v := strings.TrimSpace(pair[eq+1:])
		if decoded, err := url.QueryUnescape(v); err == nil {
			v = decoded
		}
		b.WriteString(v)
		found = true
	}
	if !found {
		return ""
	}
	return b.String()
}

// encodedTokenContains decodes candidate base64 /
// base32 / hex runs in the haystack and checks the
// decoded bytes for a marker, covering whole-blob
// encodings at any alignment.
func encodedTokenContains(h string, markers []string, depth int) bool {
	isRun := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '+' || c == '/' || c == '=' || c == '-' || c == '_'
	}
	for i := 0; i < len(h); {
		if !isRun(h[i]) {
			i++
			continue
		}
		j := i
		for j < len(h) && isRun(h[j]) {
			j++
		}
		run := h[i:j]
		i = j
		if len(run) < 12 {
			continue
		}
		// Encoded blobs carry digits, symbols or mixed
		// case; a plain word run is not a candidate.
		hasDigit, hasSymbol, hasLower, hasUpper := false, false, false, false
		for i := 0; i < len(run); i++ {
			switch c := run[i]; {
			case c >= '0' && c <= '9':
				hasDigit = true
			case c >= 'a' && c <= 'z':
				hasLower = true
			case c >= 'A' && c <= 'Z':
				hasUpper = true
			default:
				hasSymbol = true
			}
		}
		if !hasDigit && !hasSymbol && !(hasLower && hasUpper) {
			continue
		}
		decoded := [][]byte{}
		if len(run)%2 == 0 {
			if b, err := hex.DecodeString(run); err == nil {
				decoded = append(decoded, b)
			}
		}
		padded := run
		if rem := len(padded) % 4; rem != 0 {
			padded += strings.Repeat("=", 4-rem)
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			if b, err := enc.DecodeString(padded); err == nil {
				decoded = append(decoded, b)
			}
		}
		if b, err := base32.StdEncoding.DecodeString(strings.ToUpper(padded)); err == nil {
			decoded = append(decoded, b)
		}
		for _, b := range decoded {
			s := string(b)
			for _, m := range markers {
				if strings.Contains(s, m) || strings.Contains(strings.ToLower(s), strings.ToLower(m)) {
					return true
				}
			}
			// Nested encodings (base64 of base64, JSON
			// escapes inside a blob) and compressed
			// blobs are still decodable receipt.
			if depth < 2 && containsMarkerDepth(Response{Body: s}, markers, depth+1) {
				return true
			}
			if decompressedContains(b, markers) {
				return true
			}
		}
	}
	return false
}

// labelsCarryProof is the cheap label variant of
// containsMarker: exact/encoded forms, percent-decoded
// and folded spellings, no token decoding.
func labelsCarryProof(labels []string, markers []string) bool {
	for _, m := range markers {
		set := cachedMarkerFormSet(m)
		forms := set.forms
		foldM := fold(m)
		for _, label := range labels {
			if label == "" {
				continue
			}
			decoded := percentDecode(label)
			for _, f := range forms {
				if f != "" && (strings.Contains(label, f) || strings.Contains(decoded, f)) {
					return true
				}
			}
			if strings.Contains(fold(label), foldM) {
				return true
			}
			// Separator-split spelling across labels.
			alnum := alnumOnly(fold(label))
			for _, f := range set.alnumForms {
				if strings.Contains(alnum, f) {
					return true
				}
			}
		}
	}
	return false
}

// containsMarker checks exact and encoded forms in
// the body and in header names and values. A marker
// received in any decodable form is receipt.
// decompressedContains checks gzip/zlib blobs
// for a marker, with a hard output cap.
func decompressedContains(b []byte, markers []string) bool {
	// Magic-gated: trying decompression on every
	// decoded blob would let many small crafted blobs
	// each expand to the output cap.
	var readers []func() (io.ReadCloser, error)
	if len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b {
		readers = append(readers, func() (io.ReadCloser, error) { return gzip.NewReader(bytes.NewReader(b)) })
	}
	if len(b) >= 2 && b[0] == 0x78 {
		readers = append(readers, func() (io.ReadCloser, error) { return zlib.NewReader(bytes.NewReader(b)) })
	}
	for _, open := range readers {
		rc, err := open()
		if err != nil {
			continue
		}
		out, err := io.ReadAll(io.LimitReader(rc, 2<<20))
		rc.Close()
		if err != nil || len(out) == 0 {
			continue
		}
		s := string(out)
		for _, m := range markers {
			if strings.Contains(s, m) || strings.Contains(strings.ToLower(s), strings.ToLower(m)) {
				return true
			}
		}
	}
	return false
}

func containsMarker(r Response, markers []string) bool {
	return containsMarkerDepth(r, markers, 0)
}

func containsMarkerDepth(r Response, markers []string, depth int) bool {
	if len(markers) == 0 {
		return false
	}
	hay := []string{r.Body}
	keys := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		hay = append(hay, k, r.Headers[k])
	}
	// A marker split across JSON string values or
	// keys, form/cookie fields, header values or
	// names, or across body and a header value is
	// still received in pieces the attacker can
	// reassemble, so those concatenations are
	// haystacks too.
	for _, h := range append([]string{}, hay...) {
		if strings.ContainsAny(h, "\"'") {
			for _, concat := range []string{jsonStringValuesConcat(h), jsonStringKeysConcat(h)} {
				if concat != "" && concat != h {
					hay = append(hay, concat)
				}
			}
		}
		if concat := formValuesConcat(h); concat != "" && concat != h {
			hay = append(hay, concat)
		}
	}
	if len(keys) > 0 {
		values := make([]string, 0, len(keys))
		for _, k := range keys {
			values = append(values, r.Headers[k])
		}
		joined := strings.Join(values, "")
		hay = append(hay, joined, r.Body+joined, strings.Join(keys, ""))
	}
	forms := make([][]string, len(markers))
	alnumForms := make([][]string, len(markers))
	lowerMarkers := make([]string, len(markers))
	foldMarkers := make([]string, len(markers))
	for i, m := range markers {
		set := cachedMarkerFormSet(m)
		forms[i] = set.forms
		alnumForms[i] = set.alnumForms
		lowerMarkers[i] = strings.ToLower(m)
		foldMarkers[i] = fold(m)
	}
	for _, h := range hay {
		// Fast exact path before building decoded views.
		for _, fs := range forms {
			for _, f := range fs {
				if f != "" && strings.Contains(h, f) {
					return true
				}
			}
		}
	}
	for _, h := range hay {
		// Build decoded/folded variants only when the
		// haystack carries something they could change:
		// escape triggers, invisibles, uppercase or
		// non-ASCII. Plain lowercase ASCII was already
		// covered by the exact-form search above.
		hasUpper, hasNonASCII, hasTrigger, hasDigit := false, false, false, false
		for i := 0; i < len(h); i++ {
			c := h[i]
			switch {
			case c >= 'A' && c <= 'Z':
				hasUpper = true
			case c >= '0' && c <= '9':
				hasDigit = true
			case c >= 0x80 || c < 0x20:
				hasNonASCII = true
			case c == '%' || c == '\\' || c == '&' || c == '<' || c == '=':
				hasTrigger = true
			}
		}
		var variants []string
		if hasTrigger || hasNonASCII {
			decoded := decodeView(h)
			variants = append(variants, decoded)
			if hasUpper {
				variants = append(variants, strings.ToLower(decoded))
			}
			if hasNonASCII {
				variants = append(variants, fold(h), fold(decoded))
			}
		} else if hasUpper {
			variants = append(variants, strings.ToLower(h))
		}
		for i, m := range markers {
			for _, v := range variants {
				if strings.Contains(v, m) || strings.Contains(v, lowerMarkers[i]) || strings.Contains(v, foldMarkers[i]) {
					return true
				}
				for _, f := range forms[i] {
					if f != "" && strings.Contains(v, f) {
						return true
					}
				}
			}
		}
		// Separator-split spelling: search the
		// alphanumeric-only view for alphanumeric forms
		// (marker/transform cores, hex, base64 cores).
		alnumView := alnumLowerOnly(h)
		if hasNonASCII {
			alnumView = alnumOnly(fold(h))
		}
		if alnum := alnumView; alnum != h {
			for _, fs := range alnumForms {
				for _, f := range fs {
					if strings.Contains(alnum, f) {
						return true
					}
				}
			}
		}
		if hasDigit && strings.Contains(h, ",") && byteArrayContains(h, markers) {
			return true
		}
		if len(h) >= 12 && (hasDigit || hasUpper) && encodedTokenContains(h, markers, depth) {
			return true
		}
	}
	return false
}

// splitAcrossResponses reports a marker reassembling
// only across the baseline and mutated records:
// neither alone is receipt, together the attacker
// holds both pieces, so no clean verdict stands.
// Only boundary windows are joined: a reassembling
// form (marker, hex, base64 core, byte array) is at
// most a few KB, and rescanning whole bodies would
// multiply the cost of every clean verdict.
func splitAcrossResponses(baseline, mutated Response, markers []string) bool {
	const window = 8192
	head := func(s string) string {
		if len(s) > window {
			return s[:window]
		}
		return s
	}
	tail := func(s string) string {
		if len(s) > window {
			return s[len(s)-window:]
		}
		return s
	}
	joinedValues := func(r Response) string {
		keys := make([]string, 0, len(r.Headers))
		for k := range r.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		values := make([]string, 0, len(keys))
		for _, k := range keys {
			values = append(values, r.Headers[k])
		}
		return strings.Join(values, "")
	}
	bodies := []string{baseline.Body, mutated.Body}
	combos := []string{
		tail(bodies[0]) + head(bodies[1]),
		tail(bodies[1]) + head(bodies[0]),
	}
	// JSON string values may carry the fragments at
	// the ends of each record's value sequence.
	bConcat := jsonStringValuesConcat(baseline.Body)
	mConcat := jsonStringValuesConcat(mutated.Body)
	if bConcat != "" && mConcat != "" {
		combos = append(combos, tail(bConcat)+head(mConcat), tail(mConcat)+head(bConcat))
	}
	if bv := joinedValues(baseline); bv != "" {
		combos = append(combos, tail(mutated.Body)+head(bv), tail(bv)+head(mutated.Body))
	}
	if mv := joinedValues(mutated); mv != "" {
		combos = append(combos, tail(baseline.Body)+head(mv), tail(mv)+head(baseline.Body))
	}
	for _, combo := range combos {
		if containsMarker(Response{Body: combo}, markers) {
			return true
		}
	}
	return false
}

// byteArrayContains decodes runs of byte values
// (decimal or 0x hex, comma/space separated, as in a
// JSON byte array) and checks the bytes for a
// marker.
func byteArrayContains(h string, markers []string) bool {
	var run []byte
	flush := func() bool {
		if len(run) >= 8 {
			s := string(run)
			for _, m := range markers {
				if strings.Contains(s, m) || strings.Contains(strings.ToLower(s), strings.ToLower(m)) {
					return true
				}
			}
		}
		run = run[:0]
		return false
	}
	for i := 0; i < len(h); {
		c := h[i]
		if c >= '0' && c <= '9' {
			j := i
			base := 10
			if c == '0' && i+1 < len(h) && (h[i+1] == 'x' || h[i+1] == 'X') {
				base = 16
				j = i + 2
			}
			start := j
			for j < len(h) && (h[j] >= '0' && h[j] <= '9' ||
				base == 16 && (h[j] >= 'a' && h[j] <= 'f' || h[j] >= 'A' && h[j] <= 'F')) {
				j++
			}
			if j == start {
				if flush() {
					return true
				}
				i++
				continue
			}
			v, err := strconv.ParseUint(h[start:j], base, 32)
			if err != nil || v > 255 {
				if flush() {
					return true
				}
			} else {
				run = append(run, byte(v))
			}
			i = j
			continue
		}
		if c == ',' || c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
			c == '[' || c == ']' || c == '{' || c == '}' {
			i++
			continue
		}
		if flush() {
			return true
		}
		i++
	}
	return flush()
}

// sameContentType compares media types semantically:
// case, spacing around separators and parameter
// quoting do not make a swap.
func sameContentType(a, b string) bool {
	normalise := func(ct string) string {
		var out strings.Builder
		for _, r := range strings.ToLower(ct) {
			if r == ' ' || r == '\t' || r == '"' {
				continue
			}
			out.WriteRune(r)
		}
		return out.String()
	}
	return normalise(a) == normalise(b)
}

// partialMarker reports partial receipt of a marker
// in a response without the full marker: the suffix
// fragment alone, or prefix and suffix fragments
// together (split with intervening content). A
// structural prefix alone ("CANARY-OWNER-") is not
// partial receipt. With prefixCounts (planted-value
// storage), a prefix fragment alone also counts:
// a truncated stored value is partial state.
// Partial receipt is not proof, but no clean verdict
// stands over it.
func partialMarker(r Response, markers []string, prefixCounts bool) bool {
	hay := r.Body
	if concat := jsonStringValuesConcat(r.Body); concat != "" {
		hay = concat
	}
	keys := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		hay += k + r.Headers[k]
	}
	lowerHay := strings.ToLower(hay)
	contains := func(frag string) bool {
		return strings.Contains(hay, frag) ||
			strings.Contains(lowerHay, strings.ToLower(frag))
	}
	for _, m := range markers {
		if len(m) < 10 {
			continue
		}
		prefixLen := len(m) / 2
		if prefixLen < 8 {
			prefixLen = 8
		}
		suffixLen := len(m) / 3
		if suffixLen < 8 {
			suffixLen = 8
		}
		prefix := contains(m[:prefixLen])
		suffix := contains(m[len(m)-suffixLen:])
		if suffix || prefix && (prefixCounts || suffix) {
			return true
		}
	}
	return false
}

func isRefusal(status int) bool {
	switch status {
	case 400, 401, 403, 404, 405, 406, 409, 410, 415, 422, 501:
		return true
	}
	return false
}
func is2xx(s int) bool  { return s >= 200 && s < 300 }
func isGone(s int) bool { return s == 404 || s == 410 }

// stateEffect verifies a write (planted value) or
// delete (marker object gone) effect from the
// read-back pair. conclusive reports whether the
// pair can decide at all: refusal echoes, expired
// sessions and unestablished before-records are
// unusable, never effect and never no-effect.
func stateEffect(c Case) (effect bool, conclusive bool) {
	if c.ReadbackBefore == nil || c.ReadbackAfter == nil {
		return false, false
	}
	before, after := *c.ReadbackBefore, *c.ReadbackAfter
	checks := 0
	conclusive = true
	if c.PlantedValue != "" {
		checks++
		planted := []string{c.PlantedValue}
		beforeHas := containsMarker(before, planted)
		afterHas := containsMarker(after, planted)
		beforeEstablished := is2xx(before.Status) || isGone(before.Status)
		switch {
		case (!beforeHas && partialMarker(before, planted, true)) ||
			(!afterHas && partialMarker(after, planted, true)):
			// Partial planted storage/echo: the pair
			// cannot decide the effect.
			conclusive = false
		case afterHas && is2xx(after.Status) && beforeEstablished && !beforeHas:
			effect = true
		case afterHas && is2xx(after.Status) && is2xx(before.Status) && beforeHas:
			// Already stored before the mutation.
		case !afterHas && is2xx(after.Status):
			// Readable after-record without the value.
		default:
			conclusive = false
		}
	}
	if len(c.PrivateMarkers) > 0 {
		checks++
		beforeHas := containsMarker(before, c.PrivateMarkers)
		afterHas := containsMarker(after, c.PrivateMarkers)
		switch {
		case !afterHas && partialMarker(after, c.PrivateMarkers, false):
			conclusive = false
		case is2xx(before.Status) && beforeHas && isGone(after.Status) && !afterHas:
			effect = true
		case is2xx(before.Status) && beforeHas && is2xx(after.Status) && afterHas:
			// Still present with its marker.
		case !beforeHas && is2xx(after.Status):
			// Object readable after; not deleted.
		default:
			conclusive = false
		}
	}
	if checks == 0 {
		return false, false
	}
	if effect {
		return true, true
	}
	return false, conclusive
}

func Build(in Input, opts Options) (Report, error) {
	if len(in.Cases) == 0 || len(in.Cases) > MaxCases {
		return Report{}, fmt.Errorf("mutationaudit: cases must be 1..%d", MaxCases)
	}
	if opts.MaxSet && opts.MaxConfirmed < 0 {
		return Report{}, fmt.Errorf("mutationaudit: max confirmed negative")
	}
	rep := Report{SchemaVersion: 1, Notice: Notice, Total: len(in.Cases), Rows: []Row{}}
	seenID := map[string]bool{}
	for i, c := range in.Cases {
		if !cleanLabel(c.ID) || seenID[fold(c.ID)] {
			return Report{}, fmt.Errorf("mutationaudit: case %d id invalid or duplicate", i)
		}
		seenID[fold(c.ID)] = true
		if !kinds[c.Kind] || !validPath(c.Path) || !cleanLabel(c.Owner) || !cleanLabel(c.Attacker) ||
			fold(c.Owner) == fold(c.Attacker) || !validMethod(c.BaselineMethod) || !validMethod(c.MutatedMethod) {
			return Report{}, fmt.Errorf("mutationaudit: case %d header fields invalid", i)
		}
		if c.Override != "" && !validMethod(c.Override) {
			return Report{}, fmt.Errorf("mutationaudit: case %d override invalid", i)
		}
		if c.Kind == "method_override" && c.Override == "" {
			return Report{}, fmt.Errorf("mutationaudit: case %d method_override needs override", i)
		}
		if c.Kind != "method_override" && c.Override != "" {
			return Report{}, fmt.Errorf("mutationaudit: case %d override only for method_override", i)
		}
		if c.Kind == "content_type_swap" && c.ContentType == "" {
			return Report{}, fmt.Errorf("mutationaudit: case %d content_type_swap needs content_type", i)
		}
		if c.ContentType != "" && !validContentType(c.ContentType) {
			return Report{}, fmt.Errorf("mutationaudit: case %d content_type invalid", i)
		}
		if c.BaselineContentType != "" &&
			(c.Kind != "content_type_swap" || !validContentType(c.BaselineContentType)) {
			return Report{}, fmt.Errorf("mutationaudit: case %d baseline_content_type invalid", i)
		}
		if len(c.PrivateMarkers) > 64 {
			return Report{}, fmt.Errorf("mutationaudit: case %d too many markers", i)
		}
		for _, m := range c.PrivateMarkers {
			if !validMarker(m) {
				return Report{}, fmt.Errorf("mutationaudit: case %d marker invalid", i)
			}
		}
		if c.PlantedValue != "" && !validMarker(c.PlantedValue) {
			return Report{}, fmt.Errorf("mutationaudit: case %d planted value invalid", i)
		}
		// Proof material must not ride in published
		// labels: an echoed path/id would forge receipt
		// and the report would print the marker.
		proofMaterial := append([]string{}, c.PrivateMarkers...)
		if c.PlantedValue != "" {
			proofMaterial = append(proofMaterial, c.PlantedValue)
		}
		labels := []string{c.ID, c.Path, c.Owner, c.Attacker, c.ContentType,
			c.BaselineContentType, c.BaselineMethod, c.MutatedMethod, c.Override}
		// Joined labels too: a marker split across id
		// and path reassembles in the printed row.
		if labelsCarryProof(append(labels, strings.Join(labels, "")), proofMaterial) {
			return Report{}, fmt.Errorf("mutationaudit: case %d marker or planted value in labels", i)
		}
		for _, m := range c.PrivateMarkers {
			if c.PlantedValue != "" && fold(c.PlantedValue) == fold(m) {
				return Report{}, fmt.Errorf("mutationaudit: case %d planted value equals private marker", i)
			}
		}
		if err := validateResponse("mutated", c.Mutated); err != nil {
			return Report{}, err
		}
		for _, named := range []struct {
			name string
			p    *Response
		}{{"baseline", c.Baseline}, {"readback_before", c.ReadbackBefore}, {"readback_after", c.ReadbackAfter}} {
			if named.p != nil {
				if err := validateResponse(named.name, *named.p); err != nil {
					return Report{}, err
				}
			}
		}
		row := Row{Index: i, ID: c.ID, Kind: c.Kind, Path: c.Path, Owner: c.Owner, Attacker: c.Attacker,
			BaselineMethod: c.BaselineMethod, MutatedMethod: c.MutatedMethod, Override: c.Override,
			ContentType: c.ContentType, BaselineContentType: c.BaselineContentType,
			MutatedStatus: c.Mutated.Status}
		if c.Baseline != nil {
			row.BaselineStatus = c.Baseline.Status
		}
		effMethod := c.MutatedMethod
		if c.Kind == "method_override" {
			effMethod = c.Override
		}
		markerMut := len(c.PrivateMarkers) > 0 && containsMarker(c.Mutated, c.PrivateMarkers)
		baselineMarker := c.Baseline != nil && len(c.PrivateMarkers) > 0 &&
			containsMarker(*c.Baseline, c.PrivateMarkers)
		effect, conclusive := stateEffect(c)
		row.MarkerInMutated, row.BaselineMarker = markerMut, baselineMarker
		row.StateEffect, row.ReadbackConclusive = effect, conclusive
		hasProofMaterial := len(c.PrivateMarkers) > 0 || c.PlantedValue != ""
		// A verb_swap to the same method, or an override
		// that changes nothing, is no mutation: a retry
		// difference cannot be attributed to it.
		noMutation := (c.Kind == "verb_swap" && c.MutatedMethod == c.BaselineMethod) ||
			(c.Kind == "method_override" && c.MutatedMethod == c.Override && c.Override == c.BaselineMethod) ||
			(c.Kind == "content_type_swap" && c.BaselineContentType != "" &&
				sameContentType(c.BaselineContentType, c.ContentType))
		verdict := ""
		switch {
		case c.Baseline == nil || !hasProofMaterial:
			verdict = "inconclusive"
		case baselineMarker && !markerMut && !effect:
			// The unmutated baseline already received
			// the marker; a mutated refusal/spec/accepted
			// response without it must not hide that
			// access behind a clean verdict.
			verdict = "already_accessible"
		case isRefusal(c.Mutated.Status) && !markerMut && !effect:
			verdict = "enforced"
		case markerMut || effect:
			switch {
			case !is2xx(c.Mutated.Status):
				// Marker/effect beside a refused, errored
				// or redirected mutation: echo or
				// unattributable state change, not proof.
				verdict = "inconclusive"
			case markerMut && baselineMarker && !effect:
				// Attacker already received the marker in
				// the unmutated baseline (error echo
				// included); the mutation is not the cause.
				verdict = "already_accessible"
			case !isRefusal(c.Baseline.Status):
				verdict = "inconclusive"
			case noMutation:
				verdict = "inconclusive"
			case (c.BaselineMethod == "HEAD" || c.BaselineMethod == "OPTIONS") && effMethod != c.BaselineMethod:
				// A HEAD/OPTIONS refusal is not a guarded
				// control for a different effective method.
				verdict = "inconclusive"
			default:
				verdict = "confirmed"
			}
		case effMethod == "OPTIONS" && is2xx(c.Mutated.Status):
			verdict = "spec_behaviour"
		case effMethod == "HEAD" && is2xx(c.Mutated.Status):
			// HEAD mirroring an allowed baseline is spec
			// behaviour; HEAD accepted while the baseline
			// was refused (or unusable) is suspicious but
			// carries no marker, so it cannot confirm.
			if is2xx(c.Baseline.Status) {
				verdict = "spec_behaviour"
			} else {
				verdict = "inconclusive"
			}
		case is2xx(c.Mutated.Status):
			readbackPair := c.ReadbackBefore != nil && c.ReadbackAfter != nil
			switch {
			case effMethod == "DELETE" && !conclusive:
				// An accepted delete without a conclusive
				// read-back is unverified, not no-effect.
				verdict = "inconclusive"
			case c.PlantedValue != "" && !conclusive:
				verdict = "inconclusive"
			case readbackPair && !conclusive:
				verdict = "inconclusive"
			default:
				verdict = "accepted_no_effect"
			}
		default:
			verdict = "inconclusive"
		}
		if (verdict == "enforced" || verdict == "spec_behaviour" || verdict == "accepted_no_effect") &&
			c.Baseline != nil && len(c.PrivateMarkers) > 0 &&
			(splitAcrossResponses(*c.Baseline, c.Mutated, c.PrivateMarkers) ||
				partialMarker(*c.Baseline, c.PrivateMarkers, false) ||
				partialMarker(c.Mutated, c.PrivateMarkers, false)) {
			verdict = "inconclusive"
		}
		row.Verdict, row.Reason = verdict, verdictReason[verdict]
		switch verdict {
		case "confirmed":
			rep.Confirmed++
		case "enforced":
			rep.Enforced++
		case "spec_behaviour":
			rep.SpecBehaviour++
		case "accepted_no_effect":
			rep.AcceptedNoEffect++
		case "already_accessible":
			rep.AlreadyAccessible++
		default:
			rep.Inconclusive++
		}
		rep.Rows = append(rep.Rows, row)
	}
	reasons := []string{}
	if opts.FailOnConfirmed && rep.Confirmed > 0 {
		reasons = append(reasons, "confirmed present")
	}
	if opts.FailOnInconclusive && rep.Inconclusive > 0 {
		reasons = append(reasons, "inconclusive present")
	}
	if opts.MaxSet && rep.Confirmed > opts.MaxConfirmed {
		reasons = append(reasons, fmt.Sprintf("confirmed %d exceeds max %d", rep.Confirmed, opts.MaxConfirmed))
	}
	rep.Gate = Gate{Tripped: len(reasons) > 0, Reasons: reasons}
	return rep, nil
}

// Strict parsing: exact schema keys only (a single
// case-variant key is refused, not just duplicates),
// duplicate/case-variant keys refused, unknown fields
// refused, null only for optional pointer responses,
// lone surrogates refused.
type jsonSchema struct {
	object    map[string]*jsonSchema
	array     *jsonSchema
	headers   bool
	allowNull bool
}

var scalarSchema = &jsonSchema{}

func objSchema(fields map[string]*jsonSchema) *jsonSchema { return &jsonSchema{object: fields} }
func arrSchema(elem *jsonSchema) *jsonSchema              { return &jsonSchema{array: elem} }

var responseSchema = objSchema(map[string]*jsonSchema{
	"status": scalarSchema, "body": scalarSchema,
	"headers": {headers: true},
})

var optionalResponseSchema = &jsonSchema{object: responseSchema.object, allowNull: true}

var inputSchema = objSchema(map[string]*jsonSchema{
	"cases": arrSchema(objSchema(map[string]*jsonSchema{
		"id": scalarSchema, "kind": scalarSchema, "path": scalarSchema,
		"owner": scalarSchema, "attacker": scalarSchema,
		"baseline_method": scalarSchema, "mutated_method": scalarSchema,
		"override": scalarSchema, "content_type": scalarSchema,
		"baseline_content_type": scalarSchema,
		"private_markers":       arrSchema(scalarSchema),
		"planted_value":         scalarSchema,
		"baseline_response":     optionalResponseSchema,
		"mutated_response":      responseSchema,
		"readback_before":       optionalResponseSchema,
		"readback_after":        optionalResponseSchema,
	})),
})

var reportSchema = objSchema(map[string]*jsonSchema{
	"schema_version": scalarSchema, "notice": scalarSchema,
	"total_cases": scalarSchema, "confirmed": scalarSchema,
	"enforced": scalarSchema, "spec_behaviour": scalarSchema,
	"accepted_no_effect": scalarSchema, "already_accessible": scalarSchema,
	"inconclusive": scalarSchema,
	"rows": arrSchema(objSchema(map[string]*jsonSchema{
		"index": scalarSchema, "id": scalarSchema, "kind": scalarSchema,
		"path": scalarSchema, "owner": scalarSchema, "attacker": scalarSchema,
		"verdict": scalarSchema, "baseline_method": scalarSchema,
		"mutated_method": scalarSchema, "override": scalarSchema,
		"content_type": scalarSchema, "baseline_content_type": scalarSchema,
		"baseline_status": scalarSchema,
		"mutated_status":  scalarSchema, "marker_in_mutated": scalarSchema,
		"baseline_marker": scalarSchema,
		"state_effect":    scalarSchema, "readback_conclusive": scalarSchema,
		"reason": scalarSchema,
	})),
	"gate": objSchema(map[string]*jsonSchema{
		"tripped": scalarSchema, "reasons": arrSchema(scalarSchema),
	}),
})

func scan(dec *json.Decoder, depth int, schema *jsonSchema) error {
	if depth > 64 {
		return fmt.Errorf("mutationaudit: JSON too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		if schema.allowNull {
			return nil
		}
		return fmt.Errorf("mutationaudit: JSON null refused here")
	}
	d, isDelim := tok.(json.Delim)
	if schema.object != nil || schema.headers {
		if !isDelim || d != '{' {
			return fmt.Errorf("mutationaudit: JSON object expected")
		}
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, _ := kt.(string)
			if seen[fold(k)] {
				return fmt.Errorf("mutationaudit: duplicate or case-variant key refused")
			}
			seen[fold(k)] = true
			if schema.headers {
				// Header values must be strings; a null
				// or nested value is refused whatever
				// the header is named.
				vt, err := dec.Token()
				if err != nil {
					return err
				}
				if _, ok := vt.(string); !ok {
					return fmt.Errorf("mutationaudit: header value must be a string")
				}
				continue
			}
			field, ok := schema.object[k]
			if !ok {
				return fmt.Errorf("mutationaudit: unknown or case-variant key refused")
			}
			if err := scan(dec, depth+1, field); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	if schema.array != nil {
		if !isDelim || d != '[' {
			return fmt.Errorf("mutationaudit: JSON array expected")
		}
		for dec.More() {
			if err := scan(dec, depth+1, schema.array); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	if isDelim {
		return fmt.Errorf("mutationaudit: unexpected delimiter")
	}
	return nil
}

// loneSurrogate reports a \uD800-\uDFFF escape in a
// JSON string that is not half of a valid pair; the
// decoder would silently mangle it to U+FFFD.
func loneSurrogate(raw []byte) bool {
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 >= len(raw) {
				return false
			}
			if raw[i+1] != 'u' {
				i++
				continue
			}
			if i+5 >= len(raw) {
				return false
			}
			v, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 32)
			if err != nil {
				i += 5
				continue
			}
			i += 5
			if v >= 0xdc00 && v <= 0xdfff {
				return true
			}
			if v >= 0xd800 && v <= 0xdbff {
				// Need an immediate low surrogate.
				if i+6 < len(raw) && raw[i+1] == '\\' && raw[i+2] == 'u' {
					if lo, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 32); err == nil &&
						lo >= 0xdc00 && lo <= 0xdfff {
						i += 6
						continue
					}
				}
				return true
			}
		}
	}
	return false
}

func strictDecode(raw []byte, dst any, schema *jsonSchema) error {
	if len(raw) == 0 || len(raw) > maxBytes || !utf8.Valid(raw) {
		return fmt.Errorf("mutationaudit: input empty, too large, or not UTF-8")
	}
	if loneSurrogate(raw) {
		return fmt.Errorf("mutationaudit: lone surrogate refused")
	}
	if err := scan(json.NewDecoder(bytes.NewReader(raw)), 0, schema); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("mutationaudit: invalid JSON shape")
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("mutationaudit: trailing data refused")
	}
	return nil
}

func ParseInput(raw []byte) (Input, error) {
	var in Input
	if err := strictDecode(raw, &in, inputSchema); err != nil {
		return Input{}, err
	}
	return in, nil
}

func ParseReport(raw []byte) (Report, error) {
	var rep Report
	if err := strictDecode(raw, &rep, reportSchema); err != nil {
		return Report{}, err
	}
	if rep.SchemaVersion != 1 || rep.Notice != Notice || rep.Total < 1 || rep.Total > MaxCases || len(rep.Rows) != rep.Total {
		return Report{}, fmt.Errorf("mutationaudit: report header invalid")
	}
	counts := map[string]int{}
	seen := map[string]bool{}
	for i, r := range rep.Rows {
		reason, ok := verdictReason[r.Verdict]
		if !ok || r.Reason != reason || r.Index != i || !cleanLabel(r.ID) || seen[fold(r.ID)] ||
			!kinds[r.Kind] || !validPath(r.Path) || !cleanLabel(r.Owner) || !cleanLabel(r.Attacker) ||
			fold(r.Owner) == fold(r.Attacker) {
			return Report{}, fmt.Errorf("mutationaudit: report row invalid")
		}
		seen[fold(r.ID)] = true
		if r.BaselineStatus != 0 && (r.BaselineStatus < 100 || r.BaselineStatus > 599) {
			return Report{}, fmt.Errorf("mutationaudit: report row status invalid")
		}
		if r.MutatedStatus < 100 || r.MutatedStatus > 599 {
			return Report{}, fmt.Errorf("mutationaudit: report row status invalid")
		}
		// Method fields must be coherent for the kind,
		// exactly as Build requires of a case.
		if !validMethod(r.BaselineMethod) || !validMethod(r.MutatedMethod) ||
			(r.Override != "" && !validMethod(r.Override)) ||
			(r.Kind == "method_override") != (r.Override != "") {
			return Report{}, fmt.Errorf("mutationaudit: report row methods invalid")
		}
		// A verified state effect implies a conclusive
		// read-back pair in every verdict.
		if r.StateEffect && !r.ReadbackConclusive {
			return Report{}, fmt.Errorf("mutationaudit: report row effect without conclusive read-back")
		}
		if (r.ContentType != "" && !validContentType(r.ContentType)) ||
			(r.Kind == "content_type_swap" && r.ContentType == "") ||
			(r.BaselineContentType != "" &&
				(r.Kind != "content_type_swap" || !validContentType(r.BaselineContentType))) {
			return Report{}, fmt.Errorf("mutationaudit: report row content type invalid")
		}
		effMethod := r.MutatedMethod
		if r.Kind == "method_override" {
			effMethod = r.Override
		}
		noMutation := (r.Kind == "verb_swap" && r.MutatedMethod == r.BaselineMethod) ||
			(r.Kind == "method_override" && r.MutatedMethod == r.Override && r.Override == r.BaselineMethod) ||
			(r.Kind == "content_type_swap" && r.BaselineContentType != "" &&
				sameContentType(r.BaselineContentType, r.ContentType))
		// Verdict/status/proof/method combinations must
		// be ones Build can produce.
		proof := r.MarkerInMutated || r.StateEffect
		consistent := false
		switch r.Verdict {
		case "confirmed":
			consistent = isRefusal(r.BaselineStatus) && is2xx(r.MutatedStatus) && proof &&
				(!r.BaselineMarker || r.StateEffect) && !noMutation &&
				!((r.BaselineMethod == "HEAD" || r.BaselineMethod == "OPTIONS") && effMethod != r.BaselineMethod)
		case "enforced":
			consistent = r.BaselineStatus != 0 && isRefusal(r.MutatedStatus) && !proof && !r.BaselineMarker
		case "spec_behaviour":
			consistent = r.BaselineStatus != 0 && is2xx(r.MutatedStatus) && !proof && !r.BaselineMarker &&
				(effMethod == "OPTIONS" || (effMethod == "HEAD" && is2xx(r.BaselineStatus)))
		case "accepted_no_effect":
			consistent = r.BaselineStatus != 0 && is2xx(r.MutatedStatus) && !proof && !r.BaselineMarker &&
				effMethod != "HEAD" && effMethod != "OPTIONS" &&
				!(effMethod == "DELETE" && !r.ReadbackConclusive)
		case "already_accessible":
			// Build reaches this only when the baseline
			// already received the marker, with no state
			// effect; the mutated response either repeats
			// the marker on 2xx or does not carry it.
			consistent = r.BaselineStatus != 0 && r.BaselineMarker && !r.StateEffect &&
				(is2xx(r.MutatedStatus) || !r.MarkerInMutated)
		case "inconclusive":
			consistent = true
		}
		if !consistent {
			return Report{}, fmt.Errorf("mutationaudit: report row verdict inconsistent with statuses/proof")
		}
		counts[r.Verdict]++
	}
	if counts["confirmed"] != rep.Confirmed || counts["enforced"] != rep.Enforced ||
		counts["spec_behaviour"] != rep.SpecBehaviour || counts["accepted_no_effect"] != rep.AcceptedNoEffect ||
		counts["already_accessible"] != rep.AlreadyAccessible || counts["inconclusive"] != rep.Inconclusive {
		return Report{}, fmt.Errorf("mutationaudit: report counts do not recount")
	}
	if rep.Gate.Tripped != (len(rep.Gate.Reasons) > 0) || rep.Gate.Reasons == nil || len(rep.Gate.Reasons) > 3 {
		return Report{}, fmt.Errorf("mutationaudit: report gate inconsistent")
	}
	// Gate reasons are emitted in one canonical order
	// with no duplicates.
	lastOrder := -1
	for _, reason := range rep.Gate.Reasons {
		order := -1
		switch {
		case reason == "confirmed present" && rep.Confirmed > 0:
			order = 0
		case reason == "inconclusive present" && rep.Inconclusive > 0:
			order = 1
		default:
			var n, max int
			if _, err := fmt.Sscanf(reason, "confirmed %d exceeds max %d", &n, &max); err == nil &&
				reason == fmt.Sprintf("confirmed %d exceeds max %d", n, max) && n == rep.Confirmed && max >= 0 && n > max {
				order = 2
			}
		}
		if order < 0 || order <= lastOrder {
			return Report{}, fmt.Errorf("mutationaudit: report gate reason invalid")
		}
		lastOrder = order
	}
	return rep, nil
}

// renderSafe keeps hand-built reports from forging
// text lines: invisibles become '?', and labels with
// spaces are quoted.
func renderSafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if invisibleRune(r) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	if strings.ContainsAny(out, " \t\"") {
		return strconv.Quote(out)
	}
	return out
}

func renderLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		if invisibleRune(r) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func RenderText(rep Report) string {
	var b strings.Builder
	b.WriteString("B0LA-HUNT3R mutation audit (offline)\n")
	fmt.Fprintf(&b, "total %d confirmed %d enforced %d spec_behaviour %d accepted_no_effect %d already_accessible %d inconclusive %d\n",
		rep.Total, rep.Confirmed, rep.Enforced, rep.SpecBehaviour, rep.AcceptedNoEffect, rep.AlreadyAccessible, rep.Inconclusive)
	for _, r := range rep.Rows {
		fmt.Fprintf(&b, "%s %s %s %s baseline=%d mutated=%d marker=%v state_effect=%v baseline_method=%s mutated_method=%s override=%s readback_conclusive=%v baseline_marker=%v content_type=%s baseline_content_type=%s\n",
			renderSafe(r.Verdict), renderSafe(r.ID), renderSafe(r.Kind), renderSafe(r.Path), r.BaselineStatus, r.MutatedStatus, r.MarkerInMutated, r.StateEffect,
			renderSafe(r.BaselineMethod), renderSafe(r.MutatedMethod), renderSafe(r.Override), r.ReadbackConclusive,
			r.BaselineMarker, renderSafe(r.ContentType), renderSafe(r.BaselineContentType))
	}
	if rep.Gate.Tripped {
		reasons := make([]string, len(rep.Gate.Reasons))
		for i, reason := range rep.Gate.Reasons {
			reasons[i] = renderLine(reason)
		}
		fmt.Fprintf(&b, "gate: TRIPPED (%s)\n", strings.Join(reasons, "; "))
	} else {
		b.WriteString("gate: PASS\n")
	}
	b.WriteString(renderLine(rep.Notice) + "\n")
	return b.String()
}
