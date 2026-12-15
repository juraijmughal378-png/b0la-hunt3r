// Package debugpath is the debug/info-disclosure surface
// inventory over recorded traffic: the endpoints that were
// built for operators and developers and left reachable.
//
// This is deliberately not adminpath. That package covers
// privileged routes — functions a low-privilege identity
// should not invoke (BFLA). This package covers disclosure
// surface: runtime and configuration introspection
// (actuator, env, heapdump, pprof, phpinfo, …), API
// documentation and explorers (swagger, openapi, api-docs,
// graphiql), and exposed artefacts (.git, .env, backup).
// The overlap is intentional and the kinds stay distinct:
// a /console here is a debug console that may disclose or
// execute, judged as disclosure surface, not merged into
// adminpath's privileged-route verdicts. A served debug
// endpoint leaks the map — versions, configuration, heap
// contents, the full API schema — that makes every other
// attack cheaper, and some (heapdump, env, .env) leak
// credentials outright.
//
// This package inventories recorded exchanges whose URL
// path carries a debug/info segment (see the Kind*
// constants), grouped by method and endpoint template
// (scheme://host/path, numeric and UUID segments folded to
// {id}, query string, fragment and userinfo stripped), and
// judged, loudest first:
//
//   - debug_served: at least one 2xx response was recorded
//     for the group, even if another identity was refused.
//   - debug_inconclusive: no 2xx, and not only refusals
//     (404, redirects, 5xx, a 403 mixed with a 404, …) —
//     the recording cannot say whether the surface exists.
//   - debug_refused: every recorded attempt was refused
//     with 401 or 403 only — quiet, still inventoried.
//
// Segment matching is exact, never substring: a segment
// must equal a listed name case-insensitively, or be that
// name plus a file extension (phpinfo.php, openapi.json,
// backup.zip, elmah.axd; .env.local likewise). So
// /environmental, /debugger and /api/users are ordinary
// traffic and ignored. When several debug segments appear
// (/actuator/env, /debug/pprof) the first in path order
// names the Kind; the endpoint template keeps the rest.
//
// Limit, stated plainly: models.Exchange records NO
// headers, and this inventory does not inspect bodies. A
// 2xx proves something answered, not that debug content
// was disclosed, and nothing here can tell an
// authenticated operator's legitimate call from an
// unauthenticated serve. debug_served is a signal to
// confirm content and authorisation live — the oracle,
// never this inventory, decides findings.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, values never
// recorded — the query string is stripped from the
// endpoint and Detail carries names, labels and statuses
// only.
package debugpath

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
	VerdictServed       = "debug_served"
	VerdictInconclusive = "debug_inconclusive"
	VerdictRefused      = "debug_refused"
)

// Kinds: the debug/info segment that matched, kept
// distinct per surface so downstream reporting can tell a
// heap dump from API documentation from an exposed .git —
// and distinct from adminpath's privileged segments even
// where a name (console) appears in both inventories.
const (
	KindActuator     = "actuator"
	KindMetrics      = "metrics"
	KindEnv          = "env"
	KindHeapdump     = "heapdump"
	KindThreaddump   = "threaddump"
	KindSwagger      = "swagger"
	KindOpenAPI      = "openapi"
	KindAPIDocs      = "api-docs"
	KindGraphiQL     = "graphiql"
	KindDebug        = "debug"
	KindTrace        = "trace"
	KindPprof        = "pprof"
	KindGit          = ".git"
	KindDotEnv       = ".env"
	KindBackup       = "backup"
	KindPHPInfo      = "phpinfo"
	KindServerStatus = "server-status"
	KindConsole      = "console"
	KindElmah        = "elmah"
	KindDiagnostics  = "diagnostics"
)

// debugSegments is the set of path segments that mark a
// debug/info-disclosure endpoint. Keys are the Kind values.
var debugSegments = map[string]bool{
	KindActuator: true, KindMetrics: true, KindEnv: true,
	KindHeapdump: true, KindThreaddump: true,
	KindSwagger: true, KindOpenAPI: true, KindAPIDocs: true,
	KindGraphiQL: true, KindDebug: true, KindTrace: true,
	KindPprof: true, KindGit: true, KindDotEnv: true,
	KindBackup: true, KindPHPInfo: true, KindServerStatus: true,
	KindConsole: true, KindElmah: true, KindDiagnostics: true,
}

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)
)

// Entry is one (method, endpoint template) inventory row:
// the debug kind that matched, who hit it, the statuses
// seen, and the loudest verdict.
type Entry struct {
	Method     string   // uppercased request method
	Endpoint   string   // scheme://host/path template; no query, no userinfo
	Verdict    string   // one of the Verdict* constants
	Kind       string   // one of the Kind* constants: first debug segment in the path
	Identities []string // every identity that hit it, sorted
	Hits       int      // recorded exchanges in the group
	Statuses   []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: endpoint template, kind, identity labels and
// statuses only, never a query, body or credential value.
func (e Entry) Detail() string {
	subject := strings.TrimSpace(e.Method + " " + e.Endpoint)
	switch e.Verdict {
	case VerdictServed:
		return fmt.Sprintf("%s: debug/info surface (%s) served a 2xx response (%d hit(s), identities %s, statuses %s) — signal only: headers are not judged by this module and bodies are not inspected, so confirm what it discloses and who may reach it live; fix if confirmed: disable it outside development or gate it behind an operator role and network controls",
			subject, e.Kind, e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	case VerdictRefused:
		return fmt.Sprintf("%s: debug/info surface (%s) refused every recorded attempt (%s) — consistent with an authentication/authorisation check being present",
			subject, e.Kind, joinStatuses(e.Statuses))
	default:
		return fmt.Sprintf("%s: debug/info surface (%s) showed no 2xx serve and not only 401/403 refusals in the recordings (statuses %s) — cannot be judged from the recording alone",
			subject, e.Kind, joinStatuses(e.Statuses))
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories debug/info endpoints in the
// recordings, loudest verdict first, then endpoint and
// method order.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		served     bool
	}
	groups := map[string]*entryAgg{}
	for _, ex := range exchanges {
		parsed, kind, ok := parseDebugExchange(ex)
		if !ok {
			continue
		}
		method := ""
		if fields := strings.Fields(ex.Method); len(fields) > 0 {
			method = strings.ToUpper(fields[0])
		}
		method = strings.Map(func(r rune) rune {
			if (r >= 'A' && r <= 'Z') || r == '-' {
				return r
			}
			return -1
		}, method)
		if method == "" {
			continue
		}
		endpoint := endpointTemplate(parsed)
		key := method + "\x00" + endpoint
		agg, ok := groups[key]
		if !ok {
			agg = &entryAgg{
				entry:      Entry{Method: method, Endpoint: endpoint, Kind: kind},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
			}
			groups[key] = agg
		}
		agg.entry.Hits++
		if fields := strings.Fields(ex.IdentityLabel); len(fields) > 0 {
			agg.identities[fields[0]] = true
		}
		agg.statuses[ex.Status] = true
		if ex.Status >= 200 && ex.Status < 300 {
			agg.served = true
		}
	}
	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.Statuses = sortedStatuses(agg.statuses)
		switch {
		case agg.served:
			entry.Verdict = VerdictServed
		case onlyRefused(entry.Statuses):
			entry.Verdict = VerdictRefused
		default:
			entry.Verdict = VerdictInconclusive
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		return out[i].Method < out[j].Method
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictServed:
		return 0
	case VerdictInconclusive:
		return 1
	default: // VerdictRefused
		return 2
	}
}

func onlyRefused(statuses []int) bool {
	if len(statuses) == 0 {
		return false
	}
	for _, status := range statuses {
		if status != 401 && status != 403 {
			return false
		}
	}
	return true
}

// parseDebugExchange reports whether a recorded exchange
// hit a debug/info endpoint, returning its parsed URL and
// the matched kind. Only http(s) URLs with a host count;
// relative or malformed URLs and ordinary paths are
// ignored.
func parseDebugExchange(ex models.Exchange) (*url.URL, string, bool) {
	clean := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimSpace(ex.URL))
	parsed, err := url.Parse(clean)
	if err != nil || parsed.Host == "" {
		return nil, "", false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return nil, "", false
	}
	for _, seg := range canonicalSegments(parsed) {
		if kind, ok := segmentKind(seg); ok {
			return parsed, kind, true
		}
	}
	return nil, "", false
}

// segmentKind matches one path segment against the
// debug/info set. Matching is exact (case-insensitive,
// percent-decoded), with one extension allowance: a listed
// name plus ".<ext>" still counts (phpinfo.php,
// openapi.json, backup.zip), as does a dotted suffix on
// the dotfiles (.env.local). Substrings never match, so
// environmental, debugger and .gitignore stay ordinary.
func segmentKind(segment string) (string, bool) {
	segment = strings.ToLower(segment)
	if debugSegments[segment] {
		return segment, true
	}
	for _, dotfile := range []string{KindGit, KindDotEnv} {
		if strings.HasPrefix(segment, dotfile+".") {
			return dotfile, true
		}
	}
	if segment == "swagger-ui" || strings.HasPrefix(segment, "swagger-ui.") {
		return KindSwagger, true
	}
	if dot := strings.Index(segment, "."); dot > 0 {
		if stem := segment[:dot]; debugSegments[stem] {
			return stem, true
		}
	}
	return "", false
}

// endpointTemplate renders scheme://host/path with numeric
// and UUID segments folded to {id}. The query string,
// fragment and any userinfo are stripped, so no credential
// value can land in an entry; scheme and host are
// lowercased and a trailing slash is dropped so spellings
// of one endpoint group together.
func endpointTemplate(parsed *url.URL) string {
	segments := []string{}
	for _, seg := range canonicalSegments(parsed) {
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) || shortIDSegment(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	host := strings.ToLower(parsed.Host)
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host, "]") {
		if port := host[i+1:]; port == "80" || port == "443" {
			host = host[:i]
		}
	}
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(parsed.Scheme) + "://" + host + "/" + strings.Join(segments, "/")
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

func canonicalSegments(parsed *url.URL) []string {
	out := []string{}
	for _, seg := range strings.Split(parsed.EscapedPath(), "/") {
		if seg == "" {
			continue
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		seg = strings.ReplaceAll(seg, "\\", "/")
		for _, part := range strings.Split(seg, "/") {
			if i := strings.Index(part, ";"); i >= 0 {
				part = part[:i]
			}
			part = strings.ToLower(strings.TrimSpace(part))
			if part == "" || part == "." {
				continue
			}
			if part == ".." {
				if len(out) > 0 {
					out = out[:len(out)-1]
				}
				continue
			}
			out = append(out, part)
		}
	}
	return out
}

func shortIDSegment(seg string) bool {
	if strings.HasPrefix(seg, "-") && len(seg) > 1 {
		return true
	}
	hex := len(seg) == 24
	for _, r := range seg {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			hex = false
		}
	}
	return hex
}
