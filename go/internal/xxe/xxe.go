// Package xxe is the XXE surface inventory over
// recorded traffic: request bodies that hand the server
// an XML document with an external reference to resolve.
//
// A marker is XML with a DOCTYPE declaring an ENTITY
// (plain or parameter, %name) with a SYSTEM or PUBLIC
// identifier, or a DOCTYPE naming an external DTD
// subset — the shapes that make a parser fetch a file
// or URL the sender chose (XXE) when DTD processing is
// on. One percent-decoding pass is tried as well as the
// body as recorded, so a form-encoded XML field is not
// invisible merely for being encoded.
//
// Split note (2026-12-10, wave 7): this module
// previously also carried the unsafe-deserialization
// markers (Java/PHP/.NET/YAML/pickle). Those moved to
// internal/deserial with their own verdict family, CLI
// command and remediation — XML external-reference
// resolution and native object reconstruction are
// different parsers with different fixes. Detection of
// the XML shapes here is unchanged.
//
// Entries are grouped by (method, endpoint template,
// marker kind) — the endpoint is scheme://host/path
// with numeric and UUID path segments folded to {id}
// and the query string and userinfo stripped; a
// recording without a host templates to its path alone
// — and judged, loudest first:
//
//   - external_entity_served: an external entity or
//     external DTD declaration was served 2xx at least
//     once.
//   - marker_inconclusive: no 2xx serve and not only
//     4xx refusals (3xx, 5xx, status 0, a refusal mixed
//     with another failure, …) — cannot be judged from
//     the recording alone.
//   - marker_refused: every recorded attempt was
//     refused with a 4xx — consistent with the marker
//     being rejected, still inventoried.
//
// A verdict is a signal, never a finding. Content-Type
// is not judged here, so nothing shows which parser, if
// any, the body reached; a 2xx does not prove the
// entity was resolved (the server may store, ignore or
// field-reject the body and still answer 200), and a
// 4xx may be unrelated validation. Confirmation needs a
// live probe; the oracle — never this inventory —
// decides.
//
// Limits, stated plainly: internal ENTITY declarations
// alone and bare entity references (&name;) are not
// inventoried — only external SYSTEM/PUBLIC
// declarations are — so internal-entity expansion
// (billion laughs) is out of scope here. Benign XML
// without these markers is ignored.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, and bodies
// never recorded — an entry keeps the marker kind only,
// never any part of the body that carried it.
package xxe

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictExternalEntityServed = "external_entity_served"
	VerdictMarkerInconclusive   = "marker_inconclusive"
	VerdictMarkerRefused        = "marker_refused"
)

// Marker kinds. These are all that is ever kept about a
// body: which kind of marker it carried, never the body.
const (
	MarkerXMLExternalEntity = "xml_external_entity"
	MarkerXMLExternalDTD    = "xml_external_dtd"
)

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)

	// A DOCTYPE must be present before an external entity
	// declaration counts; the declaration itself is
	// <!ENTITY name SYSTEM "…">, <!ENTITY % name SYSTEM
	// "…"> or the PUBLIC forms. Keywords are matched
	// case-insensitively: a lenient parser may accept a
	// spelling a strict one rejects, and the structure
	// required here does not occur in benign XML. The
	// quote may be JSON-escaped (SYSTEM \"…\").
	doctypeRe        = regexp.MustCompile(`(?i)<!DOCTYPE\s`)
	externalEntityRe = regexp.MustCompile(`(?i)<!ENTITY\s+(?:%\s*)?\S+\s+(?:SYSTEM|PUBLIC)\s+\\?["']`)
	externalDTDRe    = regexp.MustCompile(`(?i)<!DOCTYPE\s+\S+\s+(?:SYSTEM|PUBLIC)\s+\\?["']`)
)

// Entry is one (method, endpoint template, marker kind)
// inventory row: who sent the marker, the statuses seen,
// the hit count and the loudest verdict. No part of any
// request body is recorded.
type Entry struct {
	Method     string   // uppercased recorded method
	Endpoint   string   // scheme://host/path template; no query, no userinfo
	Verdict    string   // one of the Verdict* constants
	Marker     string   // one of the Marker* constants; kind only
	Identities []string // every identity that sent it, sorted
	Hits       int      // recorded exchanges in the group carrying this marker
	Statuses   []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: the marker kind only, never any part of
// the body that carried it.
func (e Entry) Detail() string {
	where := fmt.Sprintf("%s %s carried a %s marker", e.Method, e.Endpoint, e.Marker)
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s; body not recorded",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictExternalEntityServed:
		return fmt.Sprintf("%s and was served 2xx (%s) — signal only: a 2xx does not prove the external reference was resolved; confirm live whether the parser fetches it; fix if confirmed: disable DTD processing and external entities in the XML parser",
			where, seen)
	case VerdictMarkerRefused:
		return fmt.Sprintf("%s and every recorded attempt was refused 4xx (%s) — consistent with the marker being rejected",
			where, seen)
	default:
		return fmt.Sprintf("%s with no 2xx serve and not only 4xx refusals (%s) — cannot be judged from the recording alone",
			where, seen)
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories XXE markers in the recorded
// request bodies, loudest verdict first, then method,
// endpoint and marker order. Response bodies are not
// read: a marker the server sent is not a surface the
// client can reach. Deserialization markers are
// internal/deserial's axis, not this module's.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		served     bool
	}
	groups := map[string]*entryAgg{}
	for _, ex := range exchanges {
		markers := detectMarkers(ex.RequestBody)
		if len(markers) == 0 {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		endpoint := endpointTemplate(ex.URL)
		for _, marker := range markers {
			key := method + "\x00" + endpoint + "\x00" + marker
			agg, ok := groups[key]
			if !ok {
				agg = &entryAgg{
					entry:      Entry{Method: method, Endpoint: endpoint, Marker: marker},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
				}
				groups[key] = agg
			}
			agg.entry.Hits++
			agg.identities[ex.IdentityLabel] = true
			agg.statuses[ex.Status] = true
			if ex.Status >= 200 && ex.Status < 300 {
				agg.served = true
			}
		}
	}
	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.Statuses = sortedStatuses(agg.statuses)
		switch {
		case agg.served:
			entry.Verdict = VerdictExternalEntityServed
		case onlyRefused(entry.Statuses):
			entry.Verdict = VerdictMarkerRefused
		default:
			entry.Verdict = VerdictMarkerInconclusive
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		return out[i].Marker < out[j].Marker
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictExternalEntityServed:
		return 0
	case VerdictMarkerInconclusive:
		return 1
	default: // VerdictMarkerRefused
		return 2
	}
}

// onlyRefused reports whether every status is a 4xx
// refusal. A refusal mixed with any other failure is
// inconclusive, not refused.
func onlyRefused(statuses []int) bool {
	if len(statuses) == 0 {
		return false
	}
	for _, status := range statuses {
		if status < 400 || status >= 500 {
			return false
		}
	}
	return true
}

// detectMarkers returns the marker kinds present in one
// request body, in a fixed order, each at most once.
// The body as recorded and one percent-decoded pass are
// both read; the body itself is never retained.
func detectMarkers(body string) []string {
	if body == "" {
		return nil
	}
	found := map[string]bool{}
	scanBody(body, found)
	if strings.Contains(body, "%") {
		for _, unescape := range []func(string) (string, error){
			url.PathUnescape, url.QueryUnescape,
		} {
			if decoded, err := unescape(body); err == nil && decoded != body {
				scanBody(decoded, found)
			}
		}
	}
	out := []string{}
	for _, marker := range []string{
		MarkerXMLExternalEntity,
		MarkerXMLExternalDTD,
	} {
		if found[marker] {
			out = append(out, marker)
		}
	}
	return out
}

func scanBody(body string, found map[string]bool) {
	if loc := doctypeRe.FindStringIndex(body); loc != nil {
		rest := body[loc[0]:]
		if externalEntityRe.MatchString(rest) {
			found[MarkerXMLExternalEntity] = true
		}
		if externalDTDRe.MatchString(rest) {
			found[MarkerXMLExternalDTD] = true
		}
	}
}

// endpointTemplate renders scheme://host/path with
// numeric and UUID segments folded to {id}. The query
// string, fragment and any userinfo are stripped, so no
// credential value can land in an entry; scheme and
// host are lowercased and a trailing slash is dropped
// so spellings of one endpoint group together. A
// recording without a host templates to its path alone,
// and a malformed URL to "/".
func endpointTemplate(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	endpoint := "/" + strings.Join(segments, "/")
	if parsed.Host != "" {
		endpoint = strings.ToLower(parsed.Scheme) + "://" +
			strings.ToLower(parsed.Host) + endpoint
	}
	return endpoint
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for status := range set {
		out = append(out, status)
	}
	sort.Ints(out)
	return out
}
