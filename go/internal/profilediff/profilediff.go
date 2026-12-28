// Package profilediff is the CLI-ready adapter over the
// differ package's content-type normalisation profiles
// (differ.DiffAs). It exists so a command-line surface — or
// any caller holding raw response headers — does not have to
// re-implement profile selection or invent its own result
// shape: hand it the headers map and the two bodies, get back
// a verdict, the profile that was actually used, the
// structural differences (if any), and the honesty note that
// must travel with the result wherever it is printed.
//
// Content-Type detection is case-insensitive on the header
// name ("Content-Type", "content-type" and "CONTENT-TYPE" are
// the same header; HTTP header names are case-insensitive and
// recorded exchanges preserve whatever spelling arrived).
// Profile selection itself is differ.ProfileForContentType:
// parameters such as charset are ignored, structured-syntax
// suffixes are honoured (application/vnd.x+json is JSON,
// application/atom+xml is XML), and an empty, missing or
// unrecognised type falls back to ProfileAuto — exactly the
// legacy differ.Diff behaviour, never a guess at a stricter
// (more masking) profile.
//
// Honesty discipline, inherited from differ's profiles: a
// profile equality is TRIAGE ONLY. The profiles mask classes
// that legitimately rotate between two fetches of the same
// object (request IDs, ad slots, tracking parameters, server
// timings, relative times), so "equal" here means "no
// difference survived profile normalisation" — it is never
// identical-private-body proof and must not be fed to a proof
// path as one. Every Result carries HonestyNote verbatim so a
// CLI printing the result cannot quietly drop the caveat, and
// Result.TriageOnly is always true for the same reason.
//
// Pure and offline: inputs are header maps and body strings,
// outputs are values; no network I/O, inputs never mutated.
package profilediff

import (
	"fmt"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

// Verdict is the comparison outcome, spelled for direct CLI /
// JSON display.
type Verdict string

const (
	VerdictEqual     Verdict = "equal"
	VerdictDifferent Verdict = "different"
)

// HonestyNote is the caveat attached to every Result. It is a
// constant, not caller-supplied text, so no surface can soften
// or omit it.
const HonestyNote = "triage only: profile equality means no difference survived " +
	"content-type normalisation (rotating request IDs, ad slots, tracking " +
	"parameters, timings and relative times are masked); it is never proof " +
	"that the two bodies carry identical private data"

// Difference is one structural difference, JSON-tagged for CLI
// output. It mirrors differ.Difference; A and B carry the
// NORMALISED renderings of the two sides (truncated by
// differ), so a masked secret can never land in the output.
type Difference struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	A    string `json:"a,omitempty"`
	B    string `json:"b,omitempty"`
}

// Result is the adapter's outcome: everything a CLI needs to
// print one comparison without reaching back into differ.
type Result struct {
	Verdict         Verdict        `json:"verdict"`
	Equal           bool           `json:"equal"`
	Profile         differ.Profile `json:"profile"`
	ContentType     string         `json:"content_type,omitempty"`
	DifferenceCount int            `json:"difference_count"`
	Differences     []Difference   `json:"differences"`
	// TriageOnly is always true; see the package comment.
	TriageOnly  bool   `json:"triage_only"`
	HonestyNote string `json:"honesty_note"`
}

// ContentType returns the Content-Type value from a headers
// map, matching the header name case-insensitively. The value
// is returned trimmed, exactly as sent otherwise (parameters
// kept; differ.ProfileForContentType ignores them), except
// that a duplicated header recorded as one comma-joined
// value ("application/json, application/json") collapses
// to its first value — the join is how recorders and
// proxies record duplicate headers, and the joined form
// otherwise selects no profile and reads as a bogus type
// (review 2026-12-28 third pass). ok is
// false when no Content-Type header is present or every
// spelling's value is blank. If a map somehow carries
// several spellings of the name, the choice is
// deterministic: a non-blank exact "Content-Type" key wins,
// otherwise the lexicographically first spelling carrying a
// value — a recorded exchange should never carry
// duplicates, and a deterministic pick beats map-iteration
// luck. A blank spelling is absence, not a value, so it
// never shadows a real type recorded under another
// spelling (2026-12-28).
func ContentType(headers map[string]string) (string, bool) {
	if trimmed := strings.TrimSpace(headers["Content-Type"]); trimmed != "" {
		return collapseJoinedContentType(trimmed), true
	}
	// Lexicographically first spelling with a value, found
	// by scan rather than collect-and-sort (Lane F perf;
	// the deterministic pick is unchanged).
	first := ""
	for name, value := range headers {
		if strings.EqualFold(name, "Content-Type") &&
			strings.TrimSpace(value) != "" &&
			(first == "" || name < first) {
			first = name
		}
	}
	if first == "" {
		return "", false
	}
	return collapseJoinedContentType(
		strings.TrimSpace(headers[first])), true
}

// collapseJoinedContentType reduces a comma-joined
// duplicate Content-Type value to its first value, but
// only when that first value is a recognisable media
// type: a bogus first value keeps the whole string, so
// it still falls back to ProfileAuto rather than letting
// a later joined value guess a masking profile. A comma
// inside a quoted parameter value is part of one header,
// not a join, and does not split.
func collapseJoinedContentType(value string) string {
	inQuote := false
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\':
			if inQuote {
				i++ // quoted-pair: next byte is data
			}
		case '"':
			inQuote = !inQuote
		case ',':
			if inQuote {
				continue
			}
			if first := strings.TrimSpace(value[:i]); validEssence(essence(first)) {
				return first
			}
			return value
		}
	}
	return value
}

// ProfileForHeaders selects the normalisation profile for a
// headers map: differ.ProfileForContentType over the detected
// Content-Type, ProfileAuto when there is none.
func ProfileForHeaders(headers map[string]string) differ.Profile {
	contentType, _ := ContentType(headers)
	return differ.ProfileForContentType(contentType)
}

// ParseProfile validates a CLI-supplied profile name
// ("auto", "json", "html", "xml", "form", "text";
// case-insensitive, surrounding space ignored). An empty name
// means "not supplied" and yields ProfileAuto with no error,
// so a CLI flag default can pass straight through. Anything
// else unknown is an error naming the valid set — a typo'd
// flag must fail loudly, not silently compare under auto.
func ParseProfile(name string) (differ.Profile, error) {
	switch differ.Profile(strings.ToLower(strings.TrimSpace(name))) {
	case "", differ.ProfileAuto:
		return differ.ProfileAuto, nil
	case differ.ProfileJSON:
		return differ.ProfileJSON, nil
	case differ.ProfileHTML:
		return differ.ProfileHTML, nil
	case differ.ProfileXML:
		return differ.ProfileXML, nil
	case differ.ProfileForm:
		return differ.ProfileForm, nil
	case differ.ProfileText:
		return differ.ProfileText, nil
	default:
		// The supplied name is not quoted back (wave 3B): a
		// flag value can be a pasted credential, and errors
		// land in logs.
		return differ.ProfileAuto, fmt.Errorf(
			"unknown profile (want auto, json, html, xml, form or text)")
	}
}

// Compare diffs two bodies under the profile detected from
// one headers map (the shared response headers, or either
// side's when both fetches are known to carry the same
// Content-Type). Use CompareResponses when each side has its
// own headers and a Content-Type change between fetches must
// surface as a difference.
func Compare(headers map[string]string, a, b string) Result {
	contentType, _ := ContentType(headers)
	return compare(differ.ProfileForContentType(contentType), contentType, a, b)
}

// CompareAs diffs two bodies under an explicit profile,
// ignoring any Content-Type in headers for selection (the
// detected type is still reported). This is the CLI
// --profile override path; validate the flag with
// ParseProfile first. An unrecognised profile value falls
// back to ProfileAuto inside differ.DiffAs, and Result.Profile
// reports ProfileAuto in that case, never the bogus name.
func CompareAs(profile differ.Profile, headers map[string]string, a, b string) Result {
	contentType, _ := ContentType(headers)
	switch profile {
	case differ.ProfileJSON, differ.ProfileHTML, differ.ProfileXML,
		differ.ProfileForm, differ.ProfileText:
		// recognised: use as given
	default:
		profile = differ.ProfileAuto
	}
	return compare(profile, contentType, a, b)
}

// CompareResponses diffs two responses, each with its own
// headers map.
//
//   - Both sides declare the same Content-Type essence
//     (parameters such as charset may differ): that type's
//     profile is used, as in Compare.
//   - Only one side declares a type: that side's profile is
//     used; the missing header is not itself a difference
//     (a recorder may simply not have kept it).
//   - Neither side declares one: ProfileAuto (legacy Diff).
//   - The essences differ: a Content-Type change between
//     fetches is itself a difference the caller should see,
//     not something to normalise away (differ's own rule).
//     The verdict is different, a "$content-type" difference
//     naming both essences leads the list, and the bodies are
//     additionally compared under ProfileAuto — the legacy,
//     stricter normaliser — so no profile masking hides a
//     body change behind the type change. Result.Profile
//     reports "auto" and Result.ContentType is empty, since
//     no single type describes the pair.
func CompareResponses(headersA, headersB map[string]string, a, b string) Result {
	ctA, okA := ContentType(headersA)
	ctB, okB := ContentType(headersB)
	switch {
	case okA && okB && essence(ctA) != essence(ctB):
		result := compare(differ.ProfileAuto, "", a, b)
		result.Verdict = VerdictDifferent
		result.Equal = false
		result.Differences = append([]Difference{{
			Path: "$content-type", Kind: "changed",
			A: sanitizeEssence(ctA), B: sanitizeEssence(ctB),
		}}, result.Differences...)
		result.DifferenceCount = len(result.Differences)
		return result
	case okA:
		return compare(differ.ProfileForContentType(ctA), ctA, a, b)
	case okB:
		return compare(differ.ProfileForContentType(ctB), ctB, a, b)
	default:
		return compare(differ.ProfileAuto, "", a, b)
	}
}

// essence is a Content-Type without parameters, lowercased:
// "Application/JSON; charset=utf-8" -> "application/json".
func essence(contentType string) string {
	essence := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(essence, ';'); i >= 0 {
		essence = strings.TrimSpace(essence[:i])
	}
	return essence
}

// sanitizeContentType renders a Content-Type for reporting
// (wave 3B): the essence plus a charset parameter, nothing
// else. Other parameters can carry credentials
// ("application/json; token=…") and a bogus essence can be
// a credential outright, so neither is republished in a
// Result or a difference. Wave 13A: the charset value itself
// must be a known encoding label — a charset-shaped secret
// ("charset=fixture-secret-value") is dropped, not echoed.
// Profile selection still uses the raw header value; only
// reporting is sanitised.
func sanitizeContentType(contentType string) string {
	if strings.TrimSpace(contentType) == "" {
		return ""
	}
	e := essence(contentType)
	if !validEssence(e) {
		return "<redacted-content-type>"
	}
	parts := strings.Split(contentType, ";")
	for _, param := range parts[1:] {
		name, value, ok := strings.Cut(param, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "charset") {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if validCharset(value) {
			return e + "; charset=" + value
		}
	}
	return e
}

// sanitizeEssence is sanitizeContentType without parameters,
// for the essence-change difference.
func sanitizeEssence(contentType string) string {
	e := essence(contentType)
	if !validEssence(e) {
		return "<redacted-content-type>"
	}
	return e
}

// validCharset reports a known encoding label (wave 13A).
// The set is the labels real responses carry; anything else
// is dropped from reporting rather than republished, since
// a charset parameter can carry a credential.
func validCharset(value string) bool {
	lower := strings.ToLower(value)
	switch lower {
	case "utf-8", "utf-16", "utf-16le", "utf-16be",
		"utf-32", "utf-32le", "utf-32be",
		"us-ascii", "ascii", "shift_jis", "shift-jis", "sjis",
		"euc-jp", "euc-kr", "gb2312", "gbk", "gb18030",
		"big5", "big5-hkscs", "koi8-r", "koi8-u",
		"macintosh", "x-mac-cyrillic",
		"iso-2022-jp", "iso-2022-kr", "hz-gb-2312":
		return true
	}
	for _, prefix := range []string{"iso-8859-", "windows-", "cp"} {
		if strings.HasPrefix(lower, prefix) {
			suffix := lower[len(prefix):]
			if len(suffix) >= 1 && len(suffix) <= 4 &&
				strings.IndexFunc(suffix, func(r rune) bool {
					return r < '0' || r > '9'
				}) < 0 {
				return true
			}
		}
	}
	return false
}

// validEssence reports a type/subtype shape with token
// characters only — the minimum a real Content-Type essence
// satisfies and a pasted credential usually does not.
// Wave 13A: the top-level type must be a registered media
// type and the essence length-bounded (the longest vendor
// essences in the wild stay well under the bound), so a
// credential with a slash in it is not republished as a
// media type.
func validEssence(e string) bool {
	if len(e) > 96 {
		return false
	}
	typ, subtype, ok := strings.Cut(e, "/")
	if !ok || typ == "" || subtype == "" ||
		strings.Contains(subtype, "/") {
		return false
	}
	switch typ {
	case "application", "audio", "example", "font",
		"haptics", "image", "message", "model",
		"multipart", "text", "video":
	default:
		return false
	}
	for _, part := range []string{typ, subtype} {
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
				strings.IndexByte("!#$&^_.+-", c) >= 0) {
				return false
			}
		}
	}
	return true
}

// compare is the single DiffAs call site: verdict, profile
// used and honesty note are assembled here so no entry point
// can return a result without them.
func compare(profile differ.Profile, contentType, a, b string) Result {
	diff := differ.DiffAs(profile, a, b)
	result := Result{
		Equal:       diff.Equal,
		Profile:     profile,
		ContentType: sanitizeContentType(contentType),
		Differences: make([]Difference, 0, len(diff.Differences)),
		TriageOnly:  true,
		HonestyNote: HonestyNote,
	}
	if diff.Equal {
		result.Verdict = VerdictEqual
	} else {
		result.Verdict = VerdictDifferent
	}
	for _, d := range diff.Differences {
		result.Differences = append(result.Differences, Difference{
			Path: d.Path, Kind: d.Kind, A: d.A, B: d.B,
		})
	}
	result.DifferenceCount = len(result.Differences)
	return result
}
