package autorizeimport

// Verdict CSV dialect handling (2026-12-22, extra
// session wave 1B).
//
// Real Autorize verdict sheets do not all arrive as
// comma CSV: Excel in decimal-comma locales exports
// semicolon-delimited, its "Unicode Text" export is
// UTF-16LE tab-delimited, copying a Burp/table view
// pastes TSV, some pipelines emit pipe-delimited, and
// older tools terminate lines with a bare CR. Before
// this file every one of those was refused, so the
// operator hand-converted in a spreadsheet — exactly
// the unaudited step where "Is enforced??" loses a
// question mark.
//
// Detection is header-driven and conservative:
//
//   - Candidate delimiters are comma, semicolon, tab,
//     pipe and the full-width comma/semicolon. A
//     candidate only qualifies if splitting the header
//     row with it yields a recognisable case-ID column
//     and verdict column (tier 1). Delimiters inside
//     data cells (a URL with semicolons, a note with
//     tabs) therefore never flip the dialect: only the
//     header is sniffed.
//   - If no candidate reaches tier 1, weaker tiers
//     (ID/credential, then ID-or-verdict) still pick
//     the dialect so the refusal names the real
//     problem ("credential column", "no verdict
//     column") instead of a misleading comma-shaped
//     error. Two candidates tied at the best tier are
//     refused as ambiguous rather than guessed.
//   - An Excel "sep=<delim>" first line is an explicit
//     operator declaration and wins over sniffing; an
//     unsupported sep= value is refused, not ignored.
//   - UTF-16LE/BE with a BOM is decoded (the Excel
//     Unicode export); UTF-32 and BOM-less UTF-16 are
//     refused rather than guessed at. A lone surrogate
//     is refused: decoding it to U+FFFD would silently
//     merge distinct labels.
//   - Bare-CR line endings are normalised to LF
//     outside quoted fields; a CR inside a quoted note
//     is data and is preserved.
//   - A CSV that is not valid UTF-8 is transcoded
//     from Windows-1252 (Excel's Western-locale "CSV"
//     export: smart quotes around a verdict, NBSP,
//     accented notes) instead of refused whole. The
//     five undefined cp1252 bytes refuse. This is
//     CSV-only: JSON and sealed ground truth stay
//     strict UTF-8, and the columns this importer
//     keeps still pass the strict ASCII case-ID /
//     verdict-vocabulary checks after transcoding, so
//     a mis-decoded extra column can never invent a
//     verdict. Leading blank lines before an Excel
//     sep= directive are skipped (line numbers still
//     count them).

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// cp1252High maps Windows-1252 bytes 0x80-0x9F to
// Unicode; 0 marks the five undefined bytes
// (0x81, 0x8D, 0x8F, 0x90, 0x9D), which refuse.
var cp1252High = [32]rune{
	0x20ac, 0, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021,
	0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017d, 0,
	0, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
	0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0, 0x017e, 0x0178,
}

// transcodeCSVText returns raw unchanged when it is
// valid UTF-8, else transcodes it as Windows-1252.
// Only the CSV path uses this (see the file header):
// an Excel Western-locale export carrying “Bypassed!”
// or an accented note must not refuse the whole
// sheet, while JSON/sealed truth remain strict.
func transcodeCSVText(raw []byte) ([]byte, error) {
	if utf8.Valid(raw) {
		return raw, nil
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, c := range raw {
		switch {
		case c < 0x80:
			b.WriteByte(c)
		case c >= 0xa0:
			b.WriteRune(rune(c)) // cp1252 A0-FF == U+00A0-U+00FF
		default:
			r := cp1252High[c-0x80]
			if r == 0 {
				return nil, fmt.Errorf(
					"autorizeimport: input is neither valid UTF-8 nor Windows-1252; re-export as UTF-8")
			}
			b.WriteRune(r)
		}
	}
	return []byte(b.String()), nil
}

// dialectDelimiters are the sniffed candidates, in
// preference order for the no-signal fallback.
var dialectDelimiters = []rune{',', ';', '\t', '|', '，', '；'}

// decodeUTF16BOM decodes a UTF-16LE/BE input carrying
// a BOM to UTF-8. It reports handled=false for input
// with no UTF-16 BOM (the caller then applies the
// usual UTF-8 path, which refuses the NUL bytes of
// BOM-less UTF-16). UTF-32 BOMs are an explicit error:
// FF FE 00 00 would otherwise decode as UTF-16LE with
// a leading NUL and fail confusingly downstream.
func decodeUTF16BOM(raw []byte) (out []byte, handled bool, err error) {
	if len(raw) >= 4 &&
		((raw[0] == 0xff && raw[1] == 0xfe && raw[2] == 0 && raw[3] == 0) ||
			(raw[0] == 0 && raw[1] == 0 && raw[2] == 0xfe && raw[3] == 0xff)) {
		return nil, true, fmt.Errorf("autorizeimport: UTF-32 input is not supported; re-export as UTF-8 or UTF-16")
	}
	if len(raw) < 2 || !((raw[0] == 0xff && raw[1] == 0xfe) ||
		(raw[0] == 0xfe && raw[1] == 0xff)) {
		return raw, false, nil
	}
	littleEndian := raw[0] == 0xff
	body := raw[2:]
	if len(body)%2 != 0 {
		return nil, true, fmt.Errorf("autorizeimport: truncated UTF-16 input (odd byte count)")
	}
	units := make([]uint16, len(body)/2)
	for i := range units {
		if littleEndian {
			units[i] = uint16(body[2*i]) | uint16(body[2*i+1])<<8
		} else {
			units[i] = uint16(body[2*i])<<8 | uint16(body[2*i+1])
		}
	}
	// utf16.Decode silently replaces lone surrogates
	// with U+FFFD; check pairing first so two distinct
	// labels can never collapse into one.
	for i := 0; i < len(units); i++ {
		u := units[i]
		switch {
		case u >= 0xd800 && u <= 0xdbff: // high surrogate
			if i+1 >= len(units) || units[i+1] < 0xdc00 || units[i+1] > 0xdfff {
				return nil, true, fmt.Errorf("autorizeimport: UTF-16 input contains a lone surrogate")
			}
			i++
		case u >= 0xdc00 && u <= 0xdfff: // lone low surrogate
			return nil, true, fmt.Errorf("autorizeimport: UTF-16 input contains a lone surrogate")
		}
	}
	return []byte(string(utf16.Decode(units))), true, nil
}

// normaliseLineEndings rewrites bare CR (and CRLF) to
// LF outside quoted fields, so CR-only exports parse
// as rows instead of one giant field. Quoted CRs are
// data. Line count is preserved, so error line numbers
// still match the file.
//
// Quote tracking is field-aware: a quote only opens a
// quoted field at a field start (after a candidate
// delimiter or line break, allowing leading spaces).
// A naive toggle would treat the empty quoted field
// in `case-1,"",Bypassed!` as an opening quote and
// swallow every following line ending.
func normaliseLineEndings(raw []byte) []byte {
	if bytes.IndexByte(raw, '\r') < 0 {
		return raw
	}
	out := make([]byte, 0, len(raw))
	inQuotes := false
	atFieldStart := true
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inQuotes {
			out = append(out, c)
			if c == '"' {
				if i+1 < len(raw) && raw[i+1] == '"' {
					out = append(out, raw[i+1]) // escaped quote
					i++
				} else {
					inQuotes = false
				}
			}
			continue
		}
		switch {
		case c == '"' && atFieldStart:
			inQuotes = true
			atFieldStart = false
			out = append(out, c)
		case c == '\r':
			out = append(out, '\n')
			if i+1 < len(raw) && raw[i+1] == '\n' {
				i++ // CRLF is one line ending
			}
			atFieldStart = true
		case c == '\n':
			out = append(out, c)
			atFieldStart = true
		case c == ',' || c == ';' || c == '\t' || c == '|':
			out = append(out, c)
			atFieldStart = true
		case c == ' ':
			out = append(out, c) // leading space keeps field start
		default:
			out = append(out, c)
			// A full-width delimiter also ends a field.
			atFieldStart = bytes.HasSuffix(out, []byte("，")) ||
				bytes.HasSuffix(out, []byte("；"))
		}
	}
	return out
}

// stripSepDirective consumes an Excel "sep=<delim>"
// directive line, returning the declared delimiter,
// the remaining input and how many lines the
// directive occupied (including any leading blank
// lines, which spreadsheet exports sometimes carry
// before it). declared=false means no directive: the
// original input is returned untouched, blank lines
// included, so csv line numbers stay exact. A
// directive naming an unsupported delimiter is an
// error: ignoring it and sniffing anyway could parse
// the file under a dialect the operator explicitly
// ruled out.
//
// Hand-edited directives may space the "="
// ("sep = ;"), and a tab declaration may carry the
// literal tab character instead of the `\t` spelling:
// the value must therefore not be TrimSpace'd before
// the tab check, or "sep=<tab>" trims to an empty,
// unsupported value and a declared TSV export is
// refused for the one character it declared.
func stripSepDirective(raw []byte) (delim rune, rest []byte, lines int, declared bool, err error) {
	// Skip leading blank (empty or spaces/tabs only)
	// lines: they carry no dialect signal, and a
	// directive after them is still the operator's
	// explicit declaration.
	skipped := 0
	body := raw
	for {
		line := body
		tail := []byte(nil)
		if i := bytes.IndexByte(body, '\n'); i >= 0 {
			line, tail = body[:i], body[i+1:]
		}
		if strings.Trim(string(line), " \t") != "" || tail == nil {
			break
		}
		skipped++
		body = tail
	}
	line := body
	rest = nil
	if i := bytes.IndexByte(body, '\n'); i >= 0 {
		line, rest = body[:i], body[i+1:]
	}
	text := strings.TrimLeft(string(line), " ")
	if len(text) < 3 || !strings.EqualFold(text[:3], "sep") {
		return 0, raw, 0, false, nil
	}
	after := strings.TrimLeft(text[3:], " \t")
	if !strings.HasPrefix(after, "=") {
		return 0, raw, 0, false, nil
	}
	lines = skipped + 1
	value := after[1:]
	// A lone tab (spaces around it allowed) declares
	// tab; two tabs are an unsupported value, below.
	if strings.Trim(value, " ") == "\t" {
		return '\t', rest, lines, true, nil
	}
	value = strings.TrimSpace(value)
	// Excel writes the bare character; some writers
	// quote it. Accept one matching quote pair.
	if len(value) >= 2 &&
		((value[0] == '"' && value[len(value)-1] == '"') ||
			(value[0] == '\'' && value[len(value)-1] == '\'')) {
		value = value[1 : len(value)-1]
	}
	if value == `\t` || value == "\t" {
		return '\t', rest, lines, true, nil
	}
	runes := []rune(value)
	if len(runes) == 1 {
		for _, cand := range dialectDelimiters {
			if runes[0] == cand {
				return cand, rest, lines, true, nil
			}
		}
	}
	return 0, nil, lines, true, fmt.Errorf(
		"autorizeimport: unsupported sep= delimiter directive (want comma, semicolon, tab, pipe or a full-width variant)")
}

// headerTier ranks how well a candidate delimiter
// explains the header row: 3 = case-ID and verdict
// columns both recognisable, 2 = one of them plus a
// credential column (so the credential refusal can
// fire), 1 = one of them alone (so the missing-column
// refusal is accurate), 0 = no signal.
func headerTier(header []string) int {
	var id, verdict, credential bool
	for _, name := range header {
		switch classifyField(name) {
		case fieldCaseID:
			id = true
		case fieldVerdict:
			verdict = true
		case fieldCredential:
			credential = true
		}
	}
	switch {
	case id && verdict:
		return 3
	case (id || verdict) && credential:
		return 2
	case (id || verdict) && len(header) >= 2:
		return 1
	default:
		return 0
	}
}

// detectDelimiter sniffs the header row. The best
// tier wins; a tie at a positive tier is ambiguous
// and refused. With no signal at all it falls back to
// comma so the caller's header validation produces
// the usual specific refusal.
func detectDelimiter(raw []byte) (rune, error) {
	best, bestTier, tied := ',', 0, false
	for _, cand := range dialectDelimiters {
		r := csv.NewReader(bytes.NewReader(raw))
		r.Comma = cand
		r.FieldsPerRecord = -1
		r.LazyQuotes = false
		r.TrimLeadingSpace = true
		header, err := r.Read()
		if err != nil {
			continue // unparseable under this dialect; not evidence for it
		}
		tier := headerTier(header)
		switch {
		case tier > bestTier:
			best, bestTier, tied = cand, tier, false
		case tier == bestTier && tier > 0:
			tied = true
		}
	}
	if tied {
		return 0, fmt.Errorf(
			"autorizeimport: %w: header parses as verdict columns under more than one delimiter; re-export with one clear delimiter",
			ErrAmbiguous)
	}
	return best, nil
}

// delimiterName names a delimiter for error messages
// without echoing file content.
func delimiterName(delim rune) string {
	switch delim {
	case ',':
		return "comma"
	case ';':
		return "semicolon"
	case '\t':
		return "tab"
	case '|':
		return "pipe"
	case '，':
		return "full-width comma"
	case '；':
		return "full-width semicolon"
	default:
		return "unknown"
	}
}
