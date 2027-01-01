// Package fptriage is the Week 5 false-positive killer:
// it triages Autorize-style cross-identity flags using
// five recorded responses per case — owner baseline,
// owner repeat (variance), attacker replay, attacker-own
// (session-alias check) and unauthenticated — plus the
// private markers only the owner should see. Each
// recorded response may also carry its headers
// (optional "headers" map, name -> values): a marker
// disclosed only in Location/ETag/Content-Disposition
// is still disclosed. Absent headers keep the old
// body-only behaviour; headers are never rendered.
//
// Research 2026-12-30: Autorize-style status/length/
// content comparison flags dynamic content (timestamps,
// CSRF, nonces) and cannot tell public data, empty/
// redacted 200s, or me/current session aliases from a
// leak. AuthProbe confirms against a ground-truth owner
// fetch. Here a leak is confirmed ONLY when a private
// marker from the owner baseline appears in the attacker
// response and NOT in the unauthenticated response;
// every other shape is an explicit false-positive class
// or inconclusive. Offline: no traffic is sent, records
// are operator-supplied, authenticity is not verified,
// and a triage verdict is not an evidence pack.
package fptriage

import (
	"bytes"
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
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

const Notice = "Offline false-positive triage only: no traffic was sent. " +
	"Recorded responses are operator-supplied and their authenticity is not verified; a confirmed_leak here means a private marker was present in the supplied attacker record, not a replayable evidence pack. " +
	"Inconclusive is never clean, and a false-positive class is a statement about these records, not proof the endpoint enforces authorisation for every object."

const (
	MaxCases  = 10000
	maxBytes  = 32 << 20
	maxBody   = 1 << 20
	maxMarker = 512

	maxHeaderNames   = 64
	maxHeaderValues  = 8 // per name
	maxHeaderTotal   = 128
	maxHeaderNameLen = 128
	maxHeaderValLen  = 8192
	maxHeadersBytes  = 64 << 10
)

type Response struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
	// Headers is optional: nil means headers were not
	// recorded (old body-only records), a non-nil map
	// (even empty) means they were. Values keep wire
	// order and duplicates (e.g. Set-Cookie).
	Headers map[string][]string `json:"headers,omitempty"`
}
type Case struct {
	ID              string    `json:"id"`
	Method          string    `json:"method"`
	Path            string    `json:"path"`
	Owner           string    `json:"owner"`
	Attacker        string    `json:"attacker"`
	Visibility      string    `json:"visibility,omitempty"` // private|public|shared
	PrivateMarkers  []string  `json:"private_markers"`
	OwnerResponse   Response  `json:"owner_response"`
	OwnerRepeat     *Response `json:"owner_repeat,omitempty"`
	AttackerResp    Response  `json:"attacker_response"`
	AttackerOwn     *Response `json:"attacker_own_response,omitempty"`
	Unauthenticated *Response `json:"unauthenticated_response,omitempty"`
}
type Input struct {
	Cases []Case `json:"cases"`
}
type Options struct {
	FailOnConfirmed bool
	FailOnInconcl   bool
	MaxConfirmed    int
	MaxSet          bool
}
type Row struct {
	Index         int    `json:"index"`
	ID            string `json:"id"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	Owner         string `json:"owner"`
	Attacker      string `json:"attacker"`
	Verdict       string `json:"verdict"`
	StateChanging bool   `json:"state_changing"`
	MarkersInAtk  int    `json:"markers_in_attacker"`
	MarkersTotal  int    `json:"markers_total"`
	Reason        string `json:"reason"`
}
type Gate struct {
	Tripped bool     `json:"tripped"`
	Reasons []string `json:"reasons"`
}
type Report struct {
	SchemaVersion int    `json:"schema_version"`
	Notice        string `json:"notice"`
	Total         int    `json:"total_cases"`
	Confirmed     int    `json:"confirmed_leak"`
	StateChanging int    `json:"state_changing_confirmed"`
	Public        int    `json:"false_positive_public"`
	EmptyRedacted int    `json:"false_positive_empty_redacted"`
	SessionAlias  int    `json:"false_positive_session_alias"`
	Enforced      int    `json:"enforced"`
	Inconclusive  int    `json:"inconclusive"`
	Rows          []Row  `json:"rows"`
	Gate          Gate   `json:"gate"`
}

var verdicts = map[string]bool{
	"confirmed_leak": true, "false_positive_public": true,
	"false_positive_empty_redacted": true, "false_positive_session_alias": true,
	"enforced": true, "inconclusive": true,
}

func isFormatRune(r rune) bool {
	switch {
	case r == 0x00ad || r == 0x061c || r == 0x180e || r == 0x200b ||
		r == 0x200e || r == 0x200f || r == 0xfeff:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2060 && r <= 0x2064,
		r >= 0x2066 && r <= 0x206f, r >= 0xfff9 && r <= 0xfffb:
		return true
	}
	return false
}
func cleanLabel(s string) bool {
	if s == "" || len(s) > 512 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || isFormatRune(r) {
			return false
		}
	}
	return true
}

// foldIdentity normalises an identity/ID for equality
// checks only (display keeps the original): surrounding
// and repeated space, zero-width joiners, fullwidth forms,
// common ligatures and Latin lookalikes, and case must not
// let one identity pose as two.
var confusables = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x',
	'А': 'a', 'В': 'b', 'Е': 'e', 'К': 'k', 'М': 'm', 'Н': 'h', 'О': 'o',
	'Р': 'p', 'С': 'c', 'Т': 't', 'Х': 'x', 'і': 'i', 'І': 'i', 'ј': 'j',
	'ѕ': 's', 'һ': 'h', 'ԁ': 'd', 'ο': 'o', 'α': 'a',
	'ﬁ': 'f', 'ﬂ': 'f', 'ﬀ': 'f', 'ﬃ': 'f', 'ﬄ': 'f', 'ſ': 's', 'K': 'k',
}
var ligatureTail = map[rune]string{'ﬁ': "i", 'ﬂ': "l", 'ﬀ': "f", 'ﬃ': "fi", 'ﬄ': "fl"}

// foldCompatRune maps a compatibility/invisible spelling
// to the plain text a reader sees (lane C 2026-12-31,
// mirroring oracle/proofcontract): invisible fillers,
// variation selectors and combining marks vanish (so NFD
// and NFC spellings fold together), mathematical and
// circled letters become ASCII, and precomposed accented
// Latin letters become their base letter. ok=false means
// keep the rune as-is.
func foldCompatRune(r rune) (string, bool) {
	if r < 0x80 {
		return "", false // every folded form is non-ASCII
	}
	switch r {
	case 0x2800, 0x115f, 0x1160, 0x3164, 0xffa0, 0x17b4,
		0x17b5, 0x180b, 0x180c, 0x180d, 0x180f, 0xfffe, 0xffff:
		return "", true
	case 'ı':
		return "i", true
	case 'ς':
		return "σ", true
	case '。', '｡':
		return ".", true
	}
	if r >= 0xfe00 && r <= 0xfe0f || r >= 0xe0100 && r <= 0xe01ef {
		return "", true
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
		return "", true
	}
	// Mathematical alphanumeric styles: 52-rune blocks
	// (A-Z then a-z) from U+1D400, digits from U+1D7CE.
	if r >= 0x1d400 && r <= 0x1d6a3 {
		off := (r - 0x1d400) % 52
		if off < 26 {
			return string(rune('a' + off)), true
		}
		return string(rune('a' + off - 26)), true
	}
	if r >= 0x1d7ce && r <= 0x1d7ff {
		return string(rune('0' + (r-0x1d7ce)%10)), true
	}
	switch {
	case r >= 0x24b6 && r <= 0x24cf: // circled capitals
		return string(rune('a' + r - 0x24b6)), true
	case r >= 0x24d0 && r <= 0x24e9: // circled small
		return string(rune('a' + r - 0x24d0)), true
	case r >= 0x249c && r <= 0x24b5: // parenthesised small
		return string(rune('a' + r - 0x249c)), true
	}
	// Precomposed accented Latin-1 (input lower-cased by
	// the caller where it matters; handle both cases).
	lr := unicode.ToLower(r)
	switch {
	case lr >= 0xe0 && lr <= 0xe5:
		return "a", true
	case lr == 0xe6:
		return "ae", true
	case lr == 0xe7:
		return "c", true
	case lr >= 0xe8 && lr <= 0xeb:
		return "e", true
	case lr >= 0xec && lr <= 0xef:
		return "i", true
	case lr == 0xf0:
		return "d", true
	case lr == 0xf1:
		return "n", true
	case lr >= 0xf2 && lr <= 0xf6 || lr == 0xf8:
		return "o", true
	case lr >= 0xf9 && lr <= 0xfc:
		return "u", true
	case lr == 0xfd || lr == 0xff:
		return "y", true
	case lr == 0xfe:
		return "th", true
	}
	return "", false
}

func foldIdentity(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if r == 0x200c || r == 0x200d || isFormatRune(r) {
			continue
		}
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
		if r == 0x3000 {
			continue
		}
		if tail, ok := ligatureTail[r]; ok {
			b.WriteRune(confusables[r])
			b.WriteString(tail)
			continue
		}
		if c, ok := confusables[r]; ok {
			r = c
		}
		if folded, ok := foldCompatRune(r); ok {
			b.WriteString(folded)
			continue
		}
		if r == 'ß' || r == 'ẞ' {
			b.WriteString("ss")
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return strings.TrimRight(b.String(), ".")
}

func validPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") ||
		strings.ContainsAny(p, "\\") {
		return false
	}
	for _, r := range p {
		if unicode.IsSpace(r) {
			return false
		}
	}
	return true
}
func scrubPath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	// Strip matrix params (;token=...) from every segment.
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		if j := strings.IndexByte(seg, ';'); j >= 0 {
			parts[i] = seg[:j]
		}
	}
	return strings.Join(parts, "/")
}
func stateChanging(m string) bool {
	switch m {
	case "POST", "PUT", "PATCH", "DELETE",
		// Rack override verbs and cache eviction are
		// state-changing too (lane D 2027-01-01).
		"LINK", "UNLINK", "PURGE":
		return true
	}
	return false
}
func success(s int) bool { return s >= 200 && s < 300 }
func refused(s int) bool {
	return s == 401 || s == 403 || s == 404 || s == 405 || s == 410
}

// decodeEscapes resolves JSON-style string escapes
// (\uXXXX incl. surrogate pairs, \/, \\, \", \n, ...) in a
// body copy so an escaped rendering of a marker is found.
func decodeEscapes(s string) string {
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
		n := s[i+1]
		switch n {
		case 'x':
			// JS-style \xHH escape (lane C).
			if i+3 < len(s) {
				if v, err := strconv.ParseUint(s[i+2:i+4], 16, 32); err == nil {
					b.WriteRune(rune(v))
					i += 3
					continue
				}
			}
			b.WriteByte(s[i])
		case 'u':
			// JS-style \u{...} code-point escape (lane C).
			if i+2 < len(s) && s[i+2] == '{' {
				if j := strings.IndexByte(s[i+3:], '}'); j > 0 && j <= 6 {
					if v, err := strconv.ParseUint(s[i+3:i+3+j], 16, 32); err == nil && v <= 0x10ffff {
						b.WriteRune(rune(v))
						i += 3 + j
						continue
					}
				}
			}
			if i+5 < len(s) {
				if v, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil {
					r := rune(v)
					i += 5
					if r >= 0xd800 && r <= 0xdbff && i+6 < len(s) &&
						s[i+1] == '\\' && s[i+2] == 'u' {
						if v2, err := strconv.ParseUint(s[i+3:i+7], 16, 32); err == nil &&
							v2 >= 0xdc00 && v2 <= 0xdfff {
							r = 0x10000 + (r-0xd800)*0x400 + (rune(v2) - 0xdc00)
							i += 6
						}
					}
					if r >= 0xd800 && r <= 0xdfff {
						r = utf8.RuneError
					}
					b.WriteRune(r)
					continue
				}
			}
			b.WriteByte(s[i])
		case 'n':
			b.WriteByte('\n')
			i++
		case 'r':
			b.WriteByte('\r')
			i++
		case 't':
			b.WriteByte('\t')
			i++
		case 'b':
			b.WriteByte('\b')
			i++
		case 'f':
			b.WriteByte('\f')
			i++
		case '/', '\\', '"', '\'':
			b.WriteByte(n)
			i++
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// foldBody strips zero-width/format runes and NULs (a
// UTF-16-style rendering recorded as a string) and folds
// fullwidth and compatibility forms so an obfuscated
// marker is found. Combining marks vanish and accented
// letters fold to their base, so NFC/NFD spellings match.
func foldBody(s string) string {
	needs := false
	for _, r := range s {
		if r == 0 || r == 0x200c || r == 0x200d || isFormatRune(r) ||
			(r >= 0xff01 && r <= 0xff5e) {
			needs = true
			break
		}
		if _, ok := foldCompatRune(r); ok {
			needs = true
			break
		}
		// Wave3 lane C: homoglyph/ligature spellings fold
		// like the canary match; identity folding already
		// treated them as the same text, body search did not.
		if _, ok := confusables[r]; ok || r == 'ß' || r == 'ẞ' {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == 0 || r == 0x200c || r == 0x200d || isFormatRune(r) {
			continue
		}
		if r >= 0xff01 && r <= 0xff5e {
			r = r - 0xff01 + 0x21
		}
		if tail, ok := ligatureTail[r]; ok {
			b.WriteRune(confusables[r])
			b.WriteString(tail)
			continue
		}
		if c, ok := confusables[r]; ok {
			r = c
		}
		if r == 'ß' || r == 'ẞ' {
			b.WriteString("ss")
			continue
		}
		if folded, ok := foldCompatRune(r); ok {
			b.WriteString(folded)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// cssDecode resolves CSS escapes (\62<space> is 'b',
// \. is '.') in a body copy: a style block carries the
// same text as the rendered page (lane C).
func cssDecode(s string) string {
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
		j := i + 1
		for j < len(s) && j <= i+6 && isHexDigit(s[j]) {
			j++
		}
		if j > i+1 {
			v, err := strconv.ParseUint(s[i+1:j], 16, 32)
			if err == nil && v > 0 && v <= 0x10ffff {
				b.WriteRune(rune(v))
				// One whitespace terminator is consumed.
				if j < len(s) && (s[j] == ' ' || s[j] == '\t') {
					j++
				}
				i = j - 1
				continue
			}
		}
		if s[i+1] == '\n' || s[i+1] == '\r' {
			i++
			continue
		}
		b.WriteByte(s[i+1])
		i++
	}
	return b.String()
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// qpDecode resolves quoted-printable =XX escapes and soft
// line breaks in a body copy (mail-style renderings).
func qpDecode(s string) string {
	if !strings.Contains(s, "=") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '=' && i+2 < len(s) && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			v, _ := strconv.ParseUint(s[i+1:i+3], 16, 32)
			b.WriteByte(byte(v))
			i += 2
			continue
		}
		if s[i] == '=' && i+1 < len(s) && (s[i+1] == '\n' || s[i+1] == '\r') {
			for i+1 < len(s) && (s[i+1] == '\n' || s[i+1] == '\r') {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// stripTags removes HTML tags/comments, leaving the
// rendered text a reader sees.
func stripTags(s string) string {
	if !strings.Contains(s, "<") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '<' {
			if j := strings.IndexByte(s[i:], '>'); j >= 0 {
				i += j
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// markerSet returns which markers appear in body, raw or in
// a common encoded rendering. Lane C (2026-12-31): the
// search is a bounded closure — decodings compose
// (double-URL, URL-of-HTML, JSON-escape+URL), base64/hex
// blobs wrapping the marker with other data are decoded
// and searched (including MIME-wrapped and double-encoded
// blobs, and UTF-16 renderings via foldBody), and matching
// is case-insensitive like the oracle's canary match. The
// same search runs for attacker and control records, so
// proof and downgrade cannot disagree about a spelling.
// Encoded copies are only built when a raw search misses.
func markerSet(body string, markers []string) map[string]bool {
	found, _ := markerSetC(body, markers)
	return found
}

// markerSetC also reports whether the bounded search was
// complete. Wave3 lane C: decoy padding could exhaust the
// blob/variant caps before the real encoded marker, and
// the caller still concluded "enforced" — a truncated
// search must downgrade negative verdicts, never clean.
func markerSetC(body string, markers []string) (map[string]bool, bool) {
	found := map[string]bool{}
	var missing []string
	for _, m := range markers {
		if m != "" && strings.Contains(body, m) {
			found[m] = true
		} else if m != "" {
			missing = append(missing, m)
		}
	}
	if len(missing) == 0 {
		return found, true
	}
	variants, complete := decodedVariants(body)
	// Lower-cased folded copies, computed once: servers
	// normalise case, and an upper-cased marker is still
	// the private text leaving.
	lowered := make([]string, len(variants))
	for i, v := range variants {
		lowered[i] = strings.ToLower(foldBody(v))
	}
	for _, m := range missing {
		lm := strings.ToLower(foldBody(m))
		for _, v := range lowered {
			if strings.Contains(v, lm) {
				found[m] = true
				break
			}
		}
		if found[m] {
			continue
		}
		for _, enc := range []string{
			base64.StdEncoding.EncodeToString([]byte(m)),
			base64.RawStdEncoding.EncodeToString([]byte(m)),
			base64.URLEncoding.EncodeToString([]byte(m)),
			base64.RawURLEncoding.EncodeToString([]byte(m)),
			hex.EncodeToString([]byte(m)),
			strings.ToUpper(hex.EncodeToString([]byte(m))),
			// Base32 renderings likewise (lane D
			// 2027-01-01).
			base32.StdEncoding.EncodeToString([]byte(m)),
			base32.StdEncoding.WithPadding(base32.NoPadding).
				EncodeToString([]byte(m)),
			strings.ToLower(base32.StdEncoding.EncodeToString([]byte(m))),
			base32.HexEncoding.EncodeToString([]byte(m)),
			base32.HexEncoding.WithPadding(base32.NoPadding).
				EncodeToString([]byte(m)),
			strings.ToLower(base32.HexEncoding.EncodeToString([]byte(m))),
		} {
			if strings.Contains(body, enc) {
				found[m] = true
				break
			}
		}
		if found[m] {
			continue
		}
		// Base64-wrapped marker at any byte alignment: the
		// interior groups are invariant under prefix/suffix
		// bytes, so the trimmed core appears verbatim in
		// the blob even when blob decoding was capped by
		// decoy padding. Core floor keeps this a disclosure
		// of most of the marker, not a short substring.
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.URLEncoding,
		} {
			for prefix := 0; prefix < 3 && !found[m]; prefix++ {
				full := enc.EncodeToString(
					append(make([]byte, prefix), m...))
				full = strings.TrimRight(full, "=")
				lo := 0
				if prefix > 0 {
					lo = 4
				}
				if len(full)-4-lo >= 12 &&
					strings.Contains(body, full[lo:len(full)-4]) {
					found[m] = true
				}
			}
		}
	}
	return found, complete
}

// decodedVariants is the bounded decoding closure of body:
// each round applies every single-step decoding to every
// variant found so far and decodes base64/hex candidate
// blobs, for at most 3 rounds and 96 variants.
func decodedVariants(body string) ([]string, bool) {
	seen := map[string]bool{body: true}
	variants := []string{body}
	frontier := []string{body}
	budget := 4 << 20 // total decoded blob bytes
	complete := true
	for round := 0; round < 3; round++ {
		var next []string
		add := func(v string) {
			if v == "" || seen[v] {
				return
			}
			if len(variants)+len(next) >= 96 {
				complete = false // variant cap: search truncated
				return
			}
			seen[v] = true
			next = append(next, v)
		}
		// Frontier only, with trigger gates: rescanning
		// every variant every round made a 900KB blob body
		// take ~0.8s (lane C wave 2).
		for _, v := range frontier {
			if strings.Contains(v, "&") {
				add(html.UnescapeString(v))
			}
			if strings.Contains(v, `\`) {
				add(decodeEscapes(v))
				add(cssDecode(v))
			}
			if strings.Contains(v, "=") {
				add(qpDecode(v))
			}
			if strings.Contains(v, "<") {
				add(stripTags(v))
			}
			add(foldBody(v))
			if strings.Contains(v, "%") {
				if u, err := url.PathUnescape(v); err == nil {
					add(u)
				}
			}
			if strings.ContainsAny(v, "%+") {
				if u, err := url.QueryUnescape(v); err == nil {
					add(u)
				}
			}
			blobs, blobComplete := decodeBlobs(v, &budget)
			if !blobComplete {
				complete = false
			}
			for _, decoded := range blobs {
				add(decoded)
			}
			// MIME-wrapped blob: line breaks split the
			// token, so also scan the whitespace-joined
			// text (gated on a newline).
			if strings.ContainsAny(v, "\r\n") {
				joined := strings.Map(func(r rune) rune {
					if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
						return -1
					}
					return r
				}, v)
				if joined != v {
					blobs, blobComplete := decodeBlobs(joined, &budget)
					if !blobComplete {
						complete = false
					}
					for _, decoded := range blobs {
						add(decoded)
					}
				}
			}
		}
		if len(next) == 0 {
			break
		}
		variants = append(variants, next...)
		frontier = next
		if round == 2 {
			// A fourth decoding layer may still exist
			// (quadruple encoding): bounded closure did
			// not prove absence.
			complete = false
		}
	}
	return variants, complete
}

func isBlobByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '+' || c == '/' ||
		c == '=' || c == '-' || c == '_'
}

// decodeBlobs decodes base64/hex candidate tokens in s
// (a blob wrapping the marker with other data still
// discloses it) plus space/colon-separated hex pairs.
// Bounded by token count/length and the shared budget.
func decodeBlobs(s string, budget *int) ([]string, bool) {
	var out []string
	complete := true
	tokens := 0
	for i := 0; i < len(s) && *budget > 0 && tokens < 2048; {
		if !isBlobByte(s[i]) {
			i++
			continue
		}
		j := i
		for j < len(s) && isBlobByte(s[j]) {
			j++
		}
		token := s[i:j]
		i = j
		if len(token) > 65536 {
			complete = false // oversized candidate skipped
			continue
		}
		if len(token) < 12 {
			continue
		}
		tokens++
		*budget -= len(token)
		for _, raw := range decodeBlobToken(token) {
			out = append(out, string(raw))
		}
	}
	if tokens >= 2048 || *budget <= 0 {
		// Candidate cap or byte budget exhausted: later
		// tokens in s may not have been decoded (decoy
		// padding). Conservative even if the cap landed
		// exactly at the end — absence is not proven
		// either way, and the caller only downgrades to
		// inconclusive.
		complete = false
	}
	// Separated hex pairs: "61 6c 69 ..." / "61:6c:...".
	for i := 0; i+2 < len(s) && *budget > 0; {
		if !isHexDigit(s[i]) || !isHexDigit(s[i+1]) ||
			(s[i+2] != ' ' && s[i+2] != ':') {
			i++
			continue
		}
		sep := s[i+2]
		var compact []byte
		j := i
		for j+2 < len(s) && isHexDigit(s[j]) && isHexDigit(s[j+1]) &&
			s[j+2] == sep {
			compact = append(compact, s[j], s[j+1])
			j += 3
		}
		if j+1 < len(s) && isHexDigit(s[j]) && isHexDigit(s[j+1]) {
			compact = append(compact, s[j], s[j+1])
			j += 2
		}
		if len(compact) >= 16 {
			*budget -= len(compact)
			if raw, err := hex.DecodeString(string(compact)); err == nil {
				out = append(out, string(raw))
			}
		}
		i = j
	}
	if *budget <= 0 {
		complete = false
	}
	return out, complete
}

func decodeBlobToken(token string) [][]byte {
	var out [][]byte
	// Hex first: an all-hex token is unambiguous.
	if len(token)%2 == 0 {
		if raw, err := hex.DecodeString(token); err == nil && len(raw) > 0 {
			out = append(out, raw)
		}
	}
	trimmed := strings.TrimRight(token, "=")
	for _, enc := range []*base64.Encoding{
		base64.RawStdEncoding, base64.RawURLEncoding,
	} {
		if raw, err := enc.DecodeString(trimmed); err == nil && len(raw) > 0 {
			out = append(out, raw)
		}
	}
	return out
}
func markersIn(body string, markers []string) int {
	return len(markerSet(body, markers))
}
func containsMarker(s string, markers []string) bool {
	found, complete := markerSetC(s, markers)
	// Fail closed: a truncated label search cannot prove
	// the marker is absent from the label.
	return len(found) > 0 || !complete
}

// responseMarkerSet is the union over body, header names
// and each header value searched SEPARATELY: concatenating
// components could synthesise a marker split across a
// boundary that no single component disclosed. Header
// names are case-insensitive, so a marker carried as a
// header name matches in any case.
func responseMarkerSet(r Response, markers []string) (map[string]bool, bool) {
	found, complete := markerSetC(r.Body, markers)
	for name, values := range r.Headers {
		lowerName := strings.ToLower(name)
		for _, m := range markers {
			if m != "" && strings.Contains(lowerName, strings.ToLower(m)) {
				found[m] = true
			}
		}
		for _, v := range values {
			vfound, vcomplete := markerSetC(v, markers)
			if !vcomplete {
				complete = false
			}
			for m := range vfound {
				found[m] = true
			}
		}
	}
	return found, complete
}

// parseJSONStrict decodes one JSON value, refusing
// duplicate (case-folded) object keys and trailing data:
// first-wins and last-wins parsers must not disagree about
// what a body says.
func parseJSONStrict(s string) (any, bool) {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	v, ok := decodeValue(dec, 0)
	if !ok {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return v, true
}
func decodeValue(dec *json.Decoder, depth int) (any, bool) {
	if depth > 32 {
		return nil, false
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, true
	}
	switch delim {
	case '{':
		obj := map[string]any{}
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, false
			}
			key, _ := kt.(string)
			folded := foldIdentity(key)
			if seen[folded] {
				return nil, false
			}
			seen[folded] = true
			val, ok := decodeValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			obj[key] = val
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return obj, true
	case '[':
		arr := []any{}
		for dec.More() {
			val, ok := decodeValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return arr, true
	default:
		return nil, false
	}
}

func emptyish(body string) bool {
	t := strings.TrimSpace(body)
	switch t {
	case "", "{}", "[]", "null", `""`, "0", "false":
		return true
	}
	v, ok := parseJSONStrict(t)
	if !ok {
		return false
	}
	return allEmpty(v, 0)
}
func allEmpty(v any, depth int) bool {
	if depth > 32 {
		return false
	}
	switch x := v.(type) {
	case nil:
		return true
	case string:
		s := strings.ToLower(strings.TrimSpace(x))
		switch s {
		case "", "redacted", "***", "[redacted]", "[masked]",
			"masked", "hidden", "null":
			return true
		}
		// Mask-only strings (****, ••••) carry no data.
		if len([]rune(s)) >= 3 {
			mask := true
			for _, r := range s {
				if r != '*' && r != '•' {
					mask = false
					break
				}
			}
			return mask
		}
		return false
	case []any:
		for _, e := range x {
			if !allEmpty(e, depth+1) {
				return false
			}
		}
		return true
	case map[string]any:
		for k, e := range x {
			// A data-bearing key (title, email, id-like
			// string) is itself leaked content even when
			// its value is empty/redacted.
			if !genericKey(k) || !allEmpty(e, depth+1) {
				return false
			}
		}
		return true
	}
	return false
}
func genericKey(k string) bool {
	if len(k) == 0 || len(k) > 32 {
		return false
	}
	for i, r := range k {
		if r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			continue
		}
		if i > 0 && r >= '0' && r <= '9' {
			continue
		}
		return false
	}
	return true
}

// strictEqualBody is session-alias equality WITHOUT
// dynamic-content masking: masking token/csrf fields would
// hide exactly the secret-bearing difference that separates
// an alias from a leak. JSON key order/whitespace may vary;
// duplicate keys or any value difference defeat equality.
func strictEqualBody(a, b string) bool {
	ta, tb := strings.TrimSpace(a), strings.TrimSpace(b)
	if ta == tb {
		return true
	}
	va, okA := parseJSONStrict(ta)
	vb, okB := parseJSONStrict(tb)
	if !okA || !okB {
		return false
	}
	ca, errA := json.Marshal(va)
	cb, errB := json.Marshal(vb)
	return errA == nil && errB == nil && bytes.Equal(ca, cb)
}

// strictEqualResponse is alias equality over body AND
// recorded headers, with no volatile-header masking (a
// differing Date/request-id makes the records unequal, so
// operators should omit volatile headers when recording).
// Headers recorded on only one side — including recorded
// empty vs not recorded — cannot prove equality.
func strictEqualResponse(a, b Response) bool {
	if !strictEqualBody(a.Body, b.Body) {
		return false
	}
	if (a.Headers == nil) != (b.Headers == nil) {
		return false
	}
	if a.Headers == nil {
		return true
	}
	canon := func(h map[string][]string) map[string][]string {
		out := make(map[string][]string, len(h))
		for name, values := range h {
			out[strings.ToLower(name)] = values
		}
		return out
	}
	ca, cb := canon(a.Headers), canon(b.Headers)
	if len(ca) != len(cb) {
		return false
	}
	for name, values := range ca {
		other, ok := cb[name]
		if !ok || len(values) != len(other) {
			return false
		}
		for i := range values {
			if values[i] != other[i] {
				return false
			}
		}
	}
	return true
}

// benignHeaders are metadata-only names whose presence does
// not make an empty/redacted body a data response. Anything
// else recorded (Location, ETag, Content-Disposition,
// Set-Cookie, Last-Modified, WWW-Authenticate, custom X-*)
// is data-bearing: an empty body beside it is inconclusive,
// not a false-positive class. Marker search still covers
// benign values, so a marker there confirms first.
var benignHeaders = map[string]bool{
	"content-type": true, "content-length": true, "date": true,
	"server": true, "cache-control": true, "pragma": true,
	"expires": true, "vary": true, "age": true,
	"connection": true, "keep-alive": true,
	"transfer-encoding": true, "accept-ranges": true,
	"x-content-type-options": true, "x-frame-options": true,
	"strict-transport-security": true, "referrer-policy": true,
	"content-security-policy":          true,
	"cross-origin-opener-policy":       true,
	"cross-origin-resource-policy":     true,
	"cross-origin-embedder-policy":     true,
	"access-control-allow-origin":      true,
	"access-control-allow-credentials": true,
	"access-control-allow-methods":     true,
	"access-control-allow-headers":     true,
	"access-control-max-age":           true,
	"access-control-expose-headers":    true,
	"timing-allow-origin":              true,
}

func headersBenign(r Response) bool {
	return headersBenignExcept(r, nil)
}

// refusalHeaders are protocol-expected on a refused record
// and carry no object data beyond a login redirect target,
// the allowed methods, an auth challenge or a retry delay:
// their presence beside a refusal still proves enforcement.
// Any other data-bearing header (ETag, Last-Modified,
// Content-Disposition, Set-Cookie, custom X-*) is
// server-generated object metadata, so a refused record
// carrying one is inconclusive, exactly as an empty body
// beside one is not empty/redacted. Marker search already
// covered every header, so a marker there confirmed or was
// explained before this check.
var refusalHeaders = map[string]bool{
	"location": true, "allow": true,
	"www-authenticate": true, "retry-after": true,
}

func headersBenignExcept(r Response, extra map[string]bool) bool {
	for name, values := range r.Headers {
		lower := strings.ToLower(name)
		if !benignHeaders[lower] && !extra[lower] {
			return false
		}
		if lower == "content-length" {
			// A length that disagrees with the recorded
			// body means the body may be truncated or
			// omitted: emptiness is not proven.
			for _, v := range values {
				n, err := strconv.Atoi(strings.TrimSpace(v))
				if err != nil || n != len(r.Body) {
					return false
				}
			}
		}
	}
	return true
}

// validMarker refuses markers whose substring presence
// proves nothing: too short, whitespace/control/format
// bearing, a single repeated character, or a generic word
// that appears in ordinary bodies.
var genericMarkers = map[string]bool{
	"true": true, "false": true, "null": true, "none": true,
	"admin": true, "user": true, "owner": true, "private": true,
	"public": true, "secret": true, "password": true, "token": true,
	"error": true, "success": true, "redacted": true, "hidden": true,
	"alice": true, "bob": true, "test": true, "data": true,
}

func validMarker(m string) bool {
	// Lane C: the floor is 8 runes (the oracle's
	// MinPrivateValueLen). A 4-7 character marker is a
	// substring of ordinary hashes, years and IDs, so its
	// presence cannot carry a confirmed_leak; an all-digit
	// marker is a number, not a private string.
	if utf8.RuneCountInString(m) < 8 || len(m) > maxMarker ||
		!utf8.ValidString(m) ||
		strings.TrimSpace(m) == "" || genericMarkers[strings.ToLower(m)] {
		return false
	}
	distinct := map[rune]bool{}
	allDigit := true
	for _, r := range m {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || isFormatRune(r) {
			return false
		}
		if r < '0' || r > '9' {
			allDigit = false
		}
		distinct[r] = true
	}
	return len(distinct) >= 4 && !allDigit
}

func validHeaderName(name string) bool {
	if name == "" || len(name) > maxHeaderNameLen {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0 {
			continue
		}
		return false
	}
	return true
}

func validateResponse(name string, r Response) error {
	if r.Status < 100 || r.Status > 599 {
		return fmt.Errorf("fptriage: %s status out of range", name)
	}
	if len(r.Body) > maxBody || !utf8.ValidString(r.Body) {
		return fmt.Errorf("fptriage: %s body too large or not UTF-8", name)
	}
	if len(r.Headers) > maxHeaderNames {
		return fmt.Errorf("fptriage: %s too many headers", name)
	}
	seen := map[string]bool{}
	total, size := 0, 0
	for hname, values := range r.Headers {
		// Error messages never echo a header name/value:
		// either may carry the private marker or a secret.
		if !validHeaderName(hname) || seen[strings.ToLower(hname)] {
			return fmt.Errorf("fptriage: %s header name invalid or duplicate", name)
		}
		seen[strings.ToLower(hname)] = true
		if len(values) == 0 || len(values) > maxHeaderValues {
			return fmt.Errorf("fptriage: %s header needs 1..%d values", name, maxHeaderValues)
		}
		total += len(values)
		size += len(hname)
		for _, v := range values {
			if len(v) > maxHeaderValLen || !utf8.ValidString(v) {
				return fmt.Errorf("fptriage: %s header value too large or not UTF-8", name)
			}
			for _, ru := range v {
				// Tab is legal field whitespace; CR/LF and
				// other controls are injection/ambiguity.
				// Format/zero-width runes stay allowed so
				// an obfuscated marker is still detected.
				if ru != '\t' && (ru < 0x20 || ru >= 0x7f && ru <= 0x9f) {
					return fmt.Errorf("fptriage: %s header value has control characters", name)
				}
			}
			size += len(v)
		}
	}
	if total > maxHeaderTotal || size > maxHeadersBytes {
		return fmt.Errorf("fptriage: %s headers too large", name)
	}
	return nil
}

func Build(in Input, opts Options) (Report, error) {
	if len(in.Cases) == 0 || len(in.Cases) > MaxCases {
		return Report{}, fmt.Errorf("fptriage: cases must be 1..%d", MaxCases)
	}
	if opts.MaxSet && opts.MaxConfirmed < 0 {
		return Report{}, fmt.Errorf("fptriage: max confirmed negative")
	}
	rep := Report{SchemaVersion: 1, Notice: Notice, Total: len(in.Cases),
		Rows: []Row{}, Gate: Gate{Reasons: []string{}}}
	seenID := map[string]bool{}
	for i, c := range in.Cases {
		method := strings.ToUpper(strings.TrimSpace(c.Method))
		vis := strings.ToLower(strings.TrimSpace(c.Visibility))
		if vis == "" {
			vis = "private"
		}
		// An identity/ID that folds to nothing (invisible
		// fillers only) names nobody (lane C wave 2).
		if !cleanLabel(c.ID) || !cleanLabel(c.Owner) || !cleanLabel(c.Attacker) ||
			foldIdentity(c.ID) == "" || foldIdentity(c.Owner) == "" ||
			foldIdentity(c.Attacker) == "" ||
			!cleanLabel(c.Path) || !validPath(c.Path) || seenID[foldIdentity(c.ID)] {
			return Report{}, fmt.Errorf("fptriage: case %d has invalid or duplicate id/labels", i)
		}
		seenID[foldIdentity(c.ID)] = true
		if foldIdentity(c.Owner) == foldIdentity(c.Attacker) {
			return Report{}, fmt.Errorf("fptriage: case %d owner and attacker are the same identity", i)
		}
		switch method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
			"LINK", "UNLINK", "PURGE", "QUERY":
		default:
			return Report{}, fmt.Errorf("fptriage: case %d method not allowed", i)
		}
		if vis != "private" && vis != "public" && vis != "shared" {
			return Report{}, fmt.Errorf("fptriage: case %d visibility invalid", i)
		}
		if len(c.PrivateMarkers) == 0 || len(c.PrivateMarkers) > 64 {
			return Report{}, fmt.Errorf("fptriage: case %d needs 1..64 private markers", i)
		}
		mseen := map[string]bool{}
		for _, m := range c.PrivateMarkers {
			if !validMarker(m) || mseen[foldIdentity(m)] {
				return Report{}, fmt.Errorf("fptriage: case %d marker invalid or duplicate", i)
			}
			mseen[foldIdentity(m)] = true
		}
		// A marker that is a substring of another inflates
		// counts and makes per-marker proof ambiguous.
		for a, m := range c.PrivateMarkers {
			for b, n := range c.PrivateMarkers {
				if a != b && strings.Contains(strings.ToLower(n), strings.ToLower(m)) {
					return Report{}, fmt.Errorf("fptriage: case %d marker is a substring of another marker", i)
				}
			}
		}
		// The marker must not ride into the report via
		// labels/path, where it would leak in render and
		// make a request-echo error page look like a leak.
		for _, label := range []string{c.ID, c.Path, c.Owner, c.Attacker} {
			if containsMarker(label, c.PrivateMarkers) {
				return Report{}, fmt.Errorf("fptriage: case %d private marker appears in id/path/owner/attacker", i)
			}
		}
		for name, r := range map[string]Response{
			"owner": c.OwnerResponse, "attacker": c.AttackerResp} {
			if err := validateResponse(name, r); err != nil {
				return Report{}, err
			}
		}
		for name, r := range map[string]*Response{
			"owner_repeat": c.OwnerRepeat, "attacker_own": c.AttackerOwn,
			"unauthenticated": c.Unauthenticated} {
			if r != nil {
				if err := validateResponse(name, *r); err != nil {
					return Report{}, err
				}
			}
		}
		ownerSet, ownerComplete := responseMarkerSet(c.OwnerResponse, c.PrivateMarkers)
		atkSet, atkComplete := responseMarkerSet(c.AttackerResp, c.PrivateMarkers)
		// Markers disclosed unauthenticated (any status: a
		// refusal body carrying the marker still discloses
		// it) or already present in the attacker's own
		// record cannot prove an owner-object leak.
		unauthSet := map[string]bool{}
		unauthComplete := true
		if c.Unauthenticated != nil {
			unauthSet, unauthComplete = responseMarkerSet(*c.Unauthenticated, c.PrivateMarkers)
		}
		ownSet := map[string]bool{}
		ownComplete := true
		if c.AttackerOwn != nil {
			ownSet, ownComplete = responseMarkerSet(*c.AttackerOwn, c.PrivateMarkers)
		}
		// Per-marker proof: only markers the owner baseline
		// actually showed, that the attacker received, and
		// that neither the unauthenticated nor the
		// attacker-own record explains, confirm a leak.
		shared, leak := 0, 0
		sharedUnauth, sharedOwn := 0, 0
		for m := range atkSet {
			if !ownerSet[m] {
				continue
			}
			shared++
			if unauthSet[m] {
				sharedUnauth++
			}
			if ownSet[m] {
				sharedOwn++
			}
			if !unauthSet[m] && !ownSet[m] {
				leak++
			}
		}
		row := Row{Index: i, ID: c.ID, Method: method, Path: scrubPath(c.Path),
			Owner: c.Owner, Attacker: c.Attacker, StateChanging: stateChanging(method),
			MarkersTotal: len(c.PrivateMarkers),
			MarkersInAtk: shared}
		switch {
		case !success(c.OwnerResponse.Status) || len(ownerSet) == 0:
			row.Verdict = "inconclusive"
			row.Reason = "owner baseline did not return the private markers, so there is no ground truth to compare against"
		case leak > 0 && vis == "public" && !stateChanging(method):
			// Only a declared-public READ is expected
			// cross-identity success. "shared" names no
			// sharee (the attacker may not be one), and
			// public readability does not authorise a
			// write/delete returning the private marker.
			row.Verdict = "false_positive_public"
			row.Reason = "object is declared " + vis + "; cross-identity success is expected, not a leak"
		case leak > 0 && (!unauthComplete || !ownComplete):
			// A truncated control search cannot exclude a
			// public / attacker-own explanation for the
			// marker, so confirmation is not proven.
			row.Verdict = "inconclusive"
			row.Reason = "marker search was truncated by decoding bounds in a control record, so a public or attacker-own explanation cannot be excluded; manual review required, not clean"
		case leak > 0:
			// Marker proof stands at any attacker status:
			// a refusal/redirect/error body carrying the
			// private marker still disclosed it.
			row.Verdict = "confirmed_leak"
			if success(c.AttackerResp.Status) {
				row.Reason = "private marker(s) from the owner baseline appear in the attacker response and not unauthenticated"
			} else {
				row.Reason = fmt.Sprintf("private marker(s) from the owner baseline appear in the attacker response (status %d) and not unauthenticated", c.AttackerResp.Status)
			}
		case !atkComplete || !ownerComplete:
			// Decoy padding / oversized blobs truncated the
			// marker search: absence is not proven, so no
			// enforced / empty / alias / public conclusion.
			row.Verdict = "inconclusive"
			row.Reason = "marker search was truncated by decoding bounds, so absence of the private markers is not proven; manual review required, not clean"
		case refused(c.AttackerResp.Status) && shared == 0 &&
			!headersBenignExcept(c.AttackerResp, refusalHeaders):
			row.Verdict = "inconclusive"
			row.Reason = "attacker replay was refused but the record carries data-bearing headers, so enforcement cannot be concluded from the status alone"
		case refused(c.AttackerResp.Status) && shared == 0:
			row.Verdict = "enforced"
			row.Reason = "attacker replay was refused; no private data in the supplied record"
		case sharedUnauth > 0:
			// At any attacker status (success, refusal,
			// redirect, error): a marker the unauthenticated
			// record also carries is public in these records.
			// Leak cases already returned above, so no
			// unexplained marker remains here.
			row.Verdict = "false_positive_public"
			row.Reason = "unauthenticated response also carries private markers; data is public in these records, not an object-level bypass"
		case refused(c.AttackerResp.Status):
			row.Verdict = "inconclusive"
			row.Reason = "private marker(s) in the attacker response also appear in the attacker-own record, so they do not prove an owner-object leak"
		case !success(c.AttackerResp.Status):
			row.Verdict = "inconclusive"
			row.Reason = "attacker response is neither success nor a refusal status"
		case vis == "public" && !stateChanging(method):
			row.Verdict = "false_positive_public"
			row.Reason = "object is declared " + vis + "; cross-identity success is expected, not a leak"
		case shared > 0:
			// Explained only by the attacker-own record.
			// Alias equality is read semantics: identical
			// write acks prove nothing about the ID.
			if method == "GET" && c.AttackerOwn != nil && success(c.AttackerOwn.Status) &&
				strictEqualResponse(c.AttackerResp, *c.AttackerOwn) {
				row.Verdict = "false_positive_session_alias"
				row.Reason = "attacker response equals the attacker's own-object response and carries no unexplained owner marker; the ID appears ignored (me/current alias)"
			} else {
				row.Verdict = "inconclusive"
				row.Reason = "private marker(s) in the attacker response also appear in the attacker-own record, so they do not prove an owner-object leak"
			}
		case stateChanging(method) || method == "HEAD" || method == "OPTIONS":
			// Success with no shared marker on a write or
			// a no-body method: an empty ack (DELETE/PUT
			// 204, POST 201) is how writes succeed, and
			// HEAD/OPTIONS bodies are empty by protocol,
			// so neither empty/redacted nor session-alias
			// can be concluded from the body alone.
			row.Verdict = "inconclusive"
			row.Reason = "attacker success on a state-changing or no-body method without owner markers cannot be classified empty/redacted or session-alias from the body alone; manual review required, not clean"
		case emptyish(c.AttackerResp.Body) && headersBenign(c.AttackerResp):
			row.Verdict = "false_positive_empty_redacted"
			row.Reason = "attacker got a success status with an empty/redacted body and no owner marker; silent enforcement, not a leak"
		case method == "GET" && c.AttackerOwn != nil && success(c.AttackerOwn.Status) &&
			strictEqualResponse(c.AttackerResp, *c.AttackerOwn):
			row.Verdict = "false_positive_session_alias"
			row.Reason = "attacker response equals the attacker's own-object response and carries no owner marker; the ID appears ignored (me/current alias)"
		case c.OwnerRepeat != nil && success(c.OwnerRepeat.Status) &&
			!differ.Diff(c.OwnerResponse.Body, c.OwnerRepeat.Body).Equal &&
			!differ.Diff(c.OwnerResponse.Body, c.AttackerResp.Body).Equal &&
			sameDiffPaths(c.OwnerResponse.Body, c.OwnerRepeat.Body, c.AttackerResp.Body):
			row.Verdict = "inconclusive"
			row.Reason = "owner repeat differs from owner baseline on the same paths as the attacker response; dynamic content cannot be separated from a leak without a marker"
		default:
			row.Verdict = "inconclusive"
			row.Reason = "attacker succeeded without owner markers and no false-positive class fits; manual review required, not clean"
		}
		switch row.Verdict {
		case "confirmed_leak":
			rep.Confirmed++
			if row.StateChanging {
				rep.StateChanging++
			}
		case "false_positive_public":
			rep.Public++
		case "false_positive_empty_redacted":
			rep.EmptyRedacted++
		case "false_positive_session_alias":
			rep.SessionAlias++
		case "enforced":
			rep.Enforced++
		default:
			rep.Inconclusive++
		}
		rep.Rows = append(rep.Rows, row)
	}
	if opts.FailOnConfirmed && rep.Confirmed > 0 {
		rep.Gate.Reasons = append(rep.Gate.Reasons, "confirmed_leak present")
	}
	if opts.FailOnInconcl && rep.Inconclusive > 0 {
		rep.Gate.Reasons = append(rep.Gate.Reasons, "inconclusive present")
	}
	if opts.MaxSet && rep.Confirmed > opts.MaxConfirmed {
		rep.Gate.Reasons = append(rep.Gate.Reasons,
			fmt.Sprintf("confirmed_leak %d exceeds max %d", rep.Confirmed, opts.MaxConfirmed))
	}
	sort.Strings(rep.Gate.Reasons)
	rep.Gate.Tripped = len(rep.Gate.Reasons) > 0
	return rep, nil
}

func sameDiffPaths(owner, repeat, attacker string) bool {
	a := differ.Diff(owner, repeat)
	b := differ.Diff(owner, attacker)
	if len(a.Differences) == 0 || len(b.Differences) == 0 {
		return false
	}
	pa := map[string]bool{}
	for _, d := range a.Differences {
		pa[d.Path] = true
	}
	for _, d := range b.Differences {
		if !pa[d.Path] {
			return false
		}
	}
	return true
}

var exactKeys = map[string]bool{
	"cases": true, "id": true, "method": true, "path": true,
	"owner": true, "attacker": true, "visibility": true,
	"private_markers": true, "owner_response": true,
	"owner_repeat": true, "attacker_response": true,
	"attacker_own_response": true, "unauthenticated_response": true,
	"status": true, "body": true, "headers": true,
	"schema_version": true,
	"notice":         true, "total_cases": true, "confirmed_leak": true,
	"state_changing_confirmed": true, "false_positive_public": true,
	"false_positive_empty_redacted": true,
	"false_positive_session_alias":  true, "enforced": true,
	"inconclusive": true, "rows": true, "gate": true,
	"index": true, "verdict": true, "state_changing": true,
	"markers_in_attacker": true, "markers_total": true,
	"reason": true, "tripped": true, "reasons": true,
}

// checkSurrogates refuses unpaired \uD800-\uDFFF escapes
// inside JSON strings (parser-ambiguous: Go substitutes
// U+FFFD, other parsers may keep lone surrogates). Valid
// surrogate pairs and literal backslash-u text are fine;
// the scan is string-aware so "\\ud800" is not an escape.
func checkSurrogates(raw []byte) error {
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
				return fmt.Errorf("fptriage: not valid JSON")
			}
			if raw[i+1] != 'u' {
				i++ // skip escaped char (incl. \\ and \")
				continue
			}
			if i+5 >= len(raw) {
				return fmt.Errorf("fptriage: not valid JSON")
			}
			v, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 32)
			if err != nil {
				return fmt.Errorf("fptriage: not valid JSON")
			}
			i += 5
			if v >= 0xdc00 && v <= 0xdfff {
				return fmt.Errorf("fptriage: unpaired surrogate escape is parser-ambiguous")
			}
			if v >= 0xd800 && v <= 0xdbff {
				// Must be immediately followed by a low escape.
				if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
					return fmt.Errorf("fptriage: unpaired surrogate escape is parser-ambiguous")
				}
				v2, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 32)
				if err != nil || v2 < 0xdc00 || v2 > 0xdfff {
					return fmt.Errorf("fptriage: unpaired surrogate escape is parser-ambiguous")
				}
				i += 6
			}
		}
	}
	return nil
}

// rejectNulls refuses JSON null for known keys (except the
// optional response records in input, where null means
// absent), for any header value list, and for any array
// element: Go decoding silently turns "body":null into an
// empty body, "gate":null into a passing gate and a null
// header value into "", which other parsers may read
// differently. Inside "headers", keys are header names,
// not schema keys.
func rejectNulls(raw []byte, allowNull map[string]bool) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return fmt.Errorf("fptriage: not valid JSON")
	}
	var walk func(x any, inHeaders bool) error
	walk = func(x any, inHeaders bool) error {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				if val == nil && (inHeaders || exactKeys[k] && !allowNull[k]) {
					// Never echo k: inside headers it is a
					// header name, which may carry a marker.
					return fmt.Errorf("fptriage: null value is parser-ambiguous")
				}
				if err := walk(val, !inHeaders && k == "headers"); err != nil {
					return err
				}
			}
		case []any:
			for _, e := range t {
				if e == nil {
					return fmt.Errorf("fptriage: null array element is parser-ambiguous")
				}
				if err := walk(e, false); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(v, false)
}

func rejectAmbiguous(raw []byte) error {
	if len(raw) == 0 || len(raw) > maxBytes || !utf8.Valid(raw) {
		return fmt.Errorf("fptriage: document empty, too large or not UTF-8")
	}
	if err := checkSurrogates(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := scan(dec, 0, false); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("fptriage: trailing data")
	}
	return nil
}
func scan(dec *json.Decoder, depth int, inHeaders bool) error {
	if depth > 64 {
		return fmt.Errorf("fptriage: nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("fptriage: not valid JSON")
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("fptriage: not valid JSON")
			}
			key, _ := kt.(string)
			folded := strings.Map(func(r rune) rune {
				if r == 'ſ' {
					return 's'
				}
				if r == 'K' {
					return 'k'
				}
				return unicode.ToLower(r)
			}, key)
			if seen[folded] {
				return fmt.Errorf("fptriage: duplicate or case-variant JSON key")
			}
			seen[folded] = true
			if !inHeaders && !exactKeys[key] && exactKeys[folded] {
				return fmt.Errorf("fptriage: JSON key not spelled exactly")
			}
			if err := scan(dec, depth+1, !inHeaders && key == "headers"); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := scan(dec, depth+1, false); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("fptriage: not valid JSON")
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("fptriage: not valid JSON")
	}
	return nil
}

func ParseInput(raw []byte) (Input, error) {
	if err := rejectAmbiguous(raw); err != nil {
		return Input{}, err
	}
	if err := rejectNulls(raw, map[string]bool{
		"owner_repeat": true, "attacker_own_response": true,
		"unauthenticated_response": true,
	}); err != nil {
		return Input{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in Input
	if err := dec.Decode(&in); err != nil {
		return Input{}, fmt.Errorf("fptriage: invalid input")
	}
	if _, err := Build(in, Options{}); err != nil {
		return Input{}, err
	}
	return in, nil
}

// validReason accepts only reason strings Build can emit
// (schema v1), so a forged report cannot smuggle marker
// text or terminal injection through the reason field.
func validReason(reason string) bool {
	switch reason {
	case "owner baseline did not return the private markers, so there is no ground truth to compare against",
		"attacker replay was refused; no private data in the supplied record",
		"attacker replay was refused but the record carries data-bearing headers, so enforcement cannot be concluded from the status alone",
		"attacker response is neither success nor a refusal status",
		"object is declared public; cross-identity success is expected, not a leak",
		"object is declared shared; cross-identity success is expected, not a leak",
		"unauthenticated response also carries private markers; data is public in these records, not an object-level bypass",
		"private marker(s) from the owner baseline appear in the attacker response and not unauthenticated",
		"private marker(s) in the attacker response also appear in the attacker-own record, so they do not prove an owner-object leak",
		"attacker response equals the attacker's own-object response and carries no unexplained owner marker; the ID appears ignored (me/current alias)",
		"attacker response equals the attacker's own-object response and carries no owner marker; the ID appears ignored (me/current alias)",
		"attacker got a success status with an empty/redacted body and no owner marker; silent enforcement, not a leak",
		"owner repeat differs from owner baseline on the same paths as the attacker response; dynamic content cannot be separated from a leak without a marker",
		"attacker succeeded without owner markers and no false-positive class fits; manual review required, not clean",
		"attacker success on a state-changing or no-body method without owner markers cannot be classified empty/redacted or session-alias from the body alone; manual review required, not clean",
		"marker search was truncated by decoding bounds, so absence of the private markers is not proven; manual review required, not clean",
		"marker search was truncated by decoding bounds in a control record, so a public or attacker-own explanation cannot be excluded; manual review required, not clean":
		return true
	}
	// Confirmed at a non-success status carries the status.
	const pre = "private marker(s) from the owner baseline appear in the attacker response (status "
	const suf = ") and not unauthenticated"
	if strings.HasPrefix(reason, pre) && strings.HasSuffix(reason, suf) {
		n, err := strconv.Atoi(reason[len(pre) : len(reason)-len(suf)])
		return err == nil && n >= 100 && n <= 599 && !success(n)
	}
	return false
}

// reasonMatchesVerdict reports whether reason is one Build
// can emit beside verdict (lane C): ParseReport recounts
// verdicts, so a forged row pairing an enforced verdict
// with a confirmed-leak reason (or the reverse) must not
// pass as a genuine report.
func reasonMatchesVerdict(verdict, reason string) bool {
	if !validReason(reason) {
		return false
	}
	switch verdict {
	case "confirmed_leak":
		return strings.HasPrefix(reason,
			"private marker(s) from the owner baseline appear in the attacker response")
	case "false_positive_public":
		return strings.HasPrefix(reason, "object is declared ") ||
			strings.HasPrefix(reason, "unauthenticated response also carries")
	case "false_positive_empty_redacted":
		return strings.HasPrefix(reason, "attacker got a success status")
	case "false_positive_session_alias":
		return strings.HasPrefix(reason, "attacker response equals")
	case "enforced":
		return reason == "attacker replay was refused; no private data in the supplied record"
	case "inconclusive":
		return !reasonMatchesVerdict("confirmed_leak", reason) &&
			!reasonMatchesVerdict("false_positive_public", reason) &&
			!reasonMatchesVerdict("false_positive_empty_redacted", reason) &&
			!reasonMatchesVerdict("false_positive_session_alias", reason) &&
			!reasonMatchesVerdict("enforced", reason)
	}
	return false
}

func validGateReason(reason string, rep Report) bool {
	switch reason {
	case "confirmed_leak present":
		return rep.Confirmed > 0
	case "inconclusive present":
		return rep.Inconclusive > 0
	}
	var n, max int
	if _, err := fmt.Sscanf(reason, "confirmed_leak %d exceeds max %d", &n, &max); err != nil {
		return false
	}
	return reason == fmt.Sprintf("confirmed_leak %d exceeds max %d", n, max) &&
		n == rep.Confirmed && max >= 0 && n > max
}

func ParseReport(raw []byte) (Report, error) {
	if err := rejectAmbiguous(raw); err != nil {
		return Report{}, err
	}
	if err := rejectNulls(raw, nil); err != nil {
		return Report{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rep Report
	if err := dec.Decode(&rep); err != nil {
		return Report{}, fmt.Errorf("fptriage: invalid report")
	}
	if rep.SchemaVersion != 1 || rep.Notice != Notice {
		return Report{}, fmt.Errorf("fptriage: report schema/notice mismatch")
	}
	if rep.Total != len(rep.Rows) || rep.Total < 1 || rep.Total > MaxCases {
		return Report{}, fmt.Errorf("fptriage: report total does not recount")
	}
	if rep.Rows == nil || rep.Gate.Reasons == nil {
		return Report{}, fmt.Errorf("fptriage: report rows/gate reasons missing")
	}
	counts := map[string]int{}
	sc := 0
	seenID := map[string]bool{}
	for i, r := range rep.Rows {
		if r.Index != i || !verdicts[r.Verdict] || !cleanLabel(r.ID) ||
			!cleanLabel(r.Path) || !cleanLabel(r.Owner) || !cleanLabel(r.Attacker) ||
			!validPath(r.Path) || r.Path != scrubPath(r.Path) ||
			seenID[foldIdentity(r.ID)] ||
			foldIdentity(r.ID) == "" || foldIdentity(r.Owner) == "" ||
			foldIdentity(r.Attacker) == "" ||
			foldIdentity(r.Owner) == foldIdentity(r.Attacker) ||
			r.MarkersTotal < 1 || r.MarkersTotal > 64 ||
			r.MarkersInAtk < 0 || r.MarkersInAtk > r.MarkersTotal ||
			!reasonMatchesVerdict(r.Verdict, r.Reason) {
			return Report{}, fmt.Errorf("fptriage: report row invalid")
		}
		seenID[foldIdentity(r.ID)] = true
		switch r.Method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
			"LINK", "UNLINK", "PURGE", "QUERY":
		default:
			return Report{}, fmt.Errorf("fptriage: report row method invalid")
		}
		if r.StateChanging != stateChanging(r.Method) {
			return Report{}, fmt.Errorf("fptriage: report row state_changing inconsistent with method")
		}
		// Verdict/marker consistency: MarkersInAtk counts
		// owner-baseline markers in the attacker record.
		switch r.Verdict {
		case "confirmed_leak":
			if r.MarkersInAtk == 0 {
				return Report{}, fmt.Errorf("fptriage: confirmed row without markers")
			}
		case "enforced", "false_positive_empty_redacted":
			if r.MarkersInAtk != 0 {
				return Report{}, fmt.Errorf("fptriage: %s row carries owner markers", r.Verdict)
			}
		}
		counts[r.Verdict]++
		if r.Verdict == "confirmed_leak" && r.StateChanging {
			sc++
		}
	}
	if rep.Confirmed != counts["confirmed_leak"] ||
		rep.Public != counts["false_positive_public"] ||
		rep.EmptyRedacted != counts["false_positive_empty_redacted"] ||
		rep.SessionAlias != counts["false_positive_session_alias"] ||
		rep.Enforced != counts["enforced"] ||
		rep.Inconclusive != counts["inconclusive"] ||
		rep.StateChanging != sc {
		return Report{}, fmt.Errorf("fptriage: report counts do not recount")
	}
	if rep.Gate.Tripped != (len(rep.Gate.Reasons) > 0) {
		return Report{}, fmt.Errorf("fptriage: gate inconsistent")
	}
	if !sort.IsSorted(sort.StringSlice(rep.Gate.Reasons)) {
		return Report{}, fmt.Errorf("fptriage: gate reasons not sorted")
	}
	seenReason := map[string]bool{}
	for _, reason := range rep.Gate.Reasons {
		if seenReason[reason] || !validGateReason(reason, rep) {
			return Report{}, fmt.Errorf("fptriage: gate reason invalid")
		}
		seenReason[reason] = true
	}
	return rep, nil
}

// renderSafe strips control/format runes so a report
// field can never inject terminal escapes or fake verdict
// lines into the text rendering.
func renderSafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || isFormatRune(r) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func RenderText(rep Report) string {
	var b strings.Builder
	b.WriteString("B0LA-HUNT3R false-positive triage\n")
	fmt.Fprintf(&b, "cases=%d confirmed_leak=%d state_changing=%d fp_public=%d fp_empty_redacted=%d fp_session_alias=%d enforced=%d inconclusive=%d\n",
		rep.Total, rep.Confirmed, rep.StateChanging, rep.Public, rep.EmptyRedacted, rep.SessionAlias, rep.Enforced, rep.Inconclusive)
	for _, r := range rep.Rows {
		fmt.Fprintf(&b, "%s %s %s owner=%s attacker=%s markers=%d/%d — %s\n",
			renderSafe(r.Verdict), renderSafe(r.Method), renderSafe(r.Path),
			renderSafe(r.Owner), renderSafe(r.Attacker),
			r.MarkersInAtk, r.MarkersTotal, renderSafe(r.Reason))
	}
	if rep.Gate.Tripped {
		reasons := make([]string, len(rep.Gate.Reasons))
		for i, reason := range rep.Gate.Reasons {
			reasons[i] = renderSafe(reason)
		}
		b.WriteString("gate: TRIPPED (" + strings.Join(reasons, "; ") + ")\n")
	} else {
		b.WriteString("gate: PASS\n")
	}
	// Always the constant notice, never a supplied one.
	b.WriteString(Notice + "\n")
	return b.String()
}
