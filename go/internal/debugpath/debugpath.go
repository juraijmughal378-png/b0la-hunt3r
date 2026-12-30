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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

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
	// Scrub hand-built values too: Analyze output is
	// already clean, but Detail must never print a
	// secret-shaped method, kind, identity or endpoint
	// part (wave 9, mirroring adminpath).
	method := normalizeMethod(e.Method)
	if method == "" {
		method = "{redacted}"
	}
	kind := strings.ToLower(foldLookalikes(e.Kind))
	if !debugSegments[kind] {
		kind = "{redacted}"
	}
	identities := make([]string, 0, len(e.Identities))
	seenID := map[string]bool{}
	for _, id := range e.Identities {
		if label := normalizeLabel(id); label != "" && !seenID[label] {
			seenID[label] = true
			identities = append(identities, label)
		}
	}
	subject := strings.TrimSpace(method + " " + scrubEndpoint(e.Endpoint))
	// Evidence guards (2026-12-26): a hand-built verdict its own
	// statuses refute must not assert the signal.
	served := false
	for _, status := range e.Statuses {
		if status >= 200 && status < 300 {
			served = true
		}
	}
	switch {
	case e.Verdict == VerdictServed && served:
		return fmt.Sprintf("%s: debug/info surface (%s) served a 2xx response (%d hit(s), identities %s, statuses %s) — signal only: headers are not judged by this module and bodies are not inspected, so confirm what it discloses and who may reach it live; fix if confirmed: disable it outside development or gate it behind an operator role and network controls",
			subject, kind, max(e.Hits, 0), strings.Join(identities, ", "), joinStatuses(e.Statuses))
	case e.Verdict == VerdictRefused && onlyRefused(e.Statuses):
		return fmt.Sprintf("%s: debug/info surface (%s) refused every recorded attempt (%s) — consistent with an authentication/authorisation check being present",
			subject, kind, joinStatuses(e.Statuses))
	default:
		return fmt.Sprintf("%s: debug/info surface (%s) showed no 2xx serve and not only 401/403 refusals in the recordings (statuses %s) — cannot be judged from the recording alone",
			subject, kind, joinStatuses(e.Statuses))
	}
}

// scrubEndpoint strips query, fragment and userinfo from a
// (possibly hand-built) endpoint and folds secret/control
// path segments, so Detail stays value-free.
func scrubEndpoint(endpoint string) string {
	endpoint = strings.ReplaceAll(foldLookalikes(endpoint), "\\", "/")
	if i := strings.IndexAny(endpoint, "?#"); i >= 0 {
		endpoint = endpoint[:i]
	}
	scheme, rest := "", endpoint
	if !strings.Contains(endpoint, "://") {
		// A scheme-like prefix without slashes
		// (javascript:<value>/…, data:…) is free text that
		// could carry a secret; a host:port authority
		// (lab.test:8443/…) is structure and survives
		// (wave AK second pass).
		head := endpoint
		if i := strings.Index(head, "/"); i >= 0 {
			head = head[:i]
		}
		if i := strings.Index(head, ":"); i > 0 {
			prefix, suffix := head[:i], head[i+1:]
			schemeLike := !strings.Contains(prefix, ".")
			for _, r := range prefix {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
					r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.') {
					schemeLike = false
				}
			}
			if schemeLike && strings.Trim(suffix, "0123456789") != "" {
				return "{redacted}"
			}
		}
	}
	if i := strings.Index(endpoint, "://"); i >= 0 {
		// Only http(s) schemes print: a hand-built scheme
		// is a free-text field that could carry a secret
		// or a newline injection (wave 37).
		if lower := strings.ToLower(endpoint[:i]); lower == "http" || lower == "https" {
			scheme = lower + "://"
		} else {
			scheme = "{redacted}://"
		}
		rest = endpoint[i+3:]
	}
	authority, path := rest, ""
	if i := strings.Index(rest, "/"); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	if containsSecretShape(authority) || hasControlOrInvalid(authority) {
		authority = "{redacted}"
	}
	segments := strings.Split(path, "/")
	for i, seg := range segments {
		if hasControlOrInvalid(seg) {
			segments[i] = "{redacted}"
			continue
		}
		segments[i] = foldSegment(seg)
	}
	return scheme + authority + strings.Join(segments, "/")
}

func hasControlOrInvalid(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '�' {
			return true
		}
	}
	return false
}

// foldLookalikes folds fullwidth and Cyrillic/Greek
// lookalike letters to the Latin letter they imitate and
// drops format/bidi characters, so a debug segment,
// identity, method or host cannot dodge aggregation or
// spoof a report behind a swapped code point (wave 9,
// mirroring adminpath).
func foldLookalikes(s string) string {
	s = foldSeparatorVariants(foldExtraLetters(s))
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.Is(unicode.Cf, r):
			// Format characters incl. tag characters
			// (U+E0001–U+E007F) are invisible (wave J).
			return -1
		case r == 0x2044 || r == 0x2215 || r == 0x29f8:
			// Unicode slash spellings (fraction/division/
			// big solidus) are separators to folding
			// frameworks, like the fullwidth slash (wave 37).
			return '/'
		case r == 0x29f5:
			return '\\'
		case r == 0x3002 || r == 0xff61:
			// Ideographic full stop is a dot to IDNA host
			// resolution and dotted-suffix matching.
			return '.'
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x00ad || r == 0x061c || r == 0x180e ||
			r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
			r >= 0x2060 && r <= 0x2064 || r >= 0x2066 && r <= 0x206f ||
			r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f:
			return -1
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return r
	}, s)
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
	'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
}

// credentialNames are assignment names whose value is a
// credential whatever its shape (password=…, token:…).
var credentialNames = []string{
	"password", "passwd", "pwd", "token", "access_token",
	"refresh_token", "secret", "api_key", "apikey",
	"api-key", "auth", "authorization", "session",
	"session_id", "cookie", "private_key",
}

// secretSegment reports credential material riding in one
// path segment: a provider-prefixed key however short
// (sk-liveSHORT, ghp_SHORT — FoldPathSegment's length/
// entropy rule lets both print), a credential assignment
// (password=hunter2, token:short), or a full-length
// AKIA/ASIA/AIza key id (a renderer may already have
// lowercased it, so the check is case-folded but
// length- and boundary-bound: asia-pacific-region and
// risk-management/task-force, whose "sk-" is mid-word,
// stay route structure) (lane AE).
func secretSegment(seg string) bool {
	lower := strings.ToLower(strings.TrimLeft(seg, "([{<\"'"))
	// An Authorization scheme plus its value (Bearer <value>,
	// Basic <value>) is credential material (wave AK second pass).
	for _, scheme := range []string{"bearer ", "basic "} {
		if rest, ok := strings.CutPrefix(lower, scheme); ok && strings.TrimSpace(rest) != "" {
			return true
		}
	}
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_", "pypi-", "xoxe-",
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
		"gsk_", "xai-", "sg.", "shpat_", "shpca_", "shppa_", "shpss_",
		"ya29.", "dop_v1_", "doo_v1_", "dor_v1_", "r8_", "pplx-",
		"sq0atp-", "sq0csp-", "hvs.", "hvb.", "gocspx-", "glrt-", "xapp-",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
		for _, sep := range []string{"-", "_", ".", "=", ":", "|", ","} {
			if strings.Contains(lower, sep+prefix) {
				return true
			}
		}
	}
	for _, name := range credentialNames {
		for _, sep := range []string{"=", ":"} {
			if rest, ok := strings.CutPrefix(lower, name+sep); ok && rest != "" {
				return true
			}
		}
	}
	for _, prefix := range []string{"akia", "asia"} {
		if strings.HasPrefix(lower, prefix) && len(lower) >= 20 &&
			isAlnumRun(lower[:20]) &&
			(len(lower) == 20 || !isAlnumByte(lower[20])) {
			return true
		}
	}
	if strings.HasPrefix(lower, "aiza") && len(lower) >= 12 &&
		isAlnumRun(strings.ReplaceAll(strings.ReplaceAll(lower[:12], "-", ""), "_", "")) {
		return true
	}
	// A provider key as an assignment/custom-method value
	// (foo=AKIA…, user:sk-…) is still the credential.
	// Bounded: a hostile "a=a=a=…" segment must not
	// recurse per separator; longer segments are folded
	// by the token/length rules anyway.
	if i := strings.IndexAny(lower, "=:"); i > 0 && i < len(lower)-1 && len(lower) <= 512 {
		return secretSegment(lower[i+1:])
	}
	// A percent-encoded secret (%73k-…, double-encoded
	// %2573k%252d…) is still the secret (wave J).
	if strings.Contains(lower, "%") && len(lower) <= 512 {
		if decoded, err := url.PathUnescape(lower); err == nil && decoded != lower {
			return secretSegment(decoded)
		}
	}
	return false
}

func isAlnumByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isAlnumRun(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isAlnumByte(s[i]) {
			return false
		}
	}
	return s != ""
}

// foldSegment is the template rendering of one surviving
// segment: secret-shaped segments redact, the rest go
// through the shared token/ID folding.
func foldSegment(seg string) string {
	// An assignment segment carries a value whatever its
	// name (x=<value>), mirroring sensitivefile
	// (wave AK second pass).
	if strings.Contains(seg, "=") {
		return "{redacted}"
	}
	if strings.Contains(seg, "@") {
		return "{redacted}"
	}
	if idLikeSegment(seg) {
		return "{id}"
	}
	if secretSegment(seg) {
		return "{redacted}"
	}
	return models.FoldPathSegment(seg)
}

// containsSecretShape reports credential material glued
// anywhere in a label/method: known provider prefixes as
// substrings, or a token/email-shaped field.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	// A colon credential assignment (password:hunter2)
	// is secret-shaped like the "=" form; the field split
	// below would cut it in half and judge neither half
	// (lane AE).
	for _, name := range credentialNames {
		if i := strings.Index(lower, name+":"); i >= 0 &&
			i+len(name)+1 < len(lower) &&
			(i == 0 || !isAlnumByte(lower[i-1])) {
			return true
		}
	}
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_", "pypi-", "xoxe-",
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
		"gsk_", "xai-", "sg.", "shpat_", "shpca_", "shppa_", "shpss_",
		"ya29.", "dop_v1_", "doo_v1_", "dor_v1_", "r8_", "pplx-",
		"sq0atp-", "sq0csp-", "hvs.", "hvb.", "gocspx-", "glrt-", "xapp-",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '/' || r == ':' || r == '\\' || r == '|' || r == ',' || r == ';'
	}) {
		// A credential assignment is secret-shaped whatever
		// the value: password=hunter2 must not print just
		// because the value carries no provider prefix
		// (wave 37).
		if eq := strings.Index(field, "="); eq > 0 && eq < len(field)-1 {
			switch strings.ToLower(strings.Trim(field[:eq], "([{<\"'")) {
			case "password", "passwd", "pwd", "token", "access_token",
				"refresh_token", "secret", "api_key", "apikey",
				"api-key", "auth", "authorization", "session",
				"session_id", "cookie", "private_key":
				return true
			}
		}
		// Provider prefixes glued behind punctuation or an
		// assignment name ((AKIA…, user=AKIA…) are still
		// the credential (wave 37).
		candidates := []string{field, strings.TrimLeft(field, "([{<\"'")}
		if eq := strings.Index(field, "="); eq >= 0 {
			candidates = append(candidates, field[eq+1:])
		}
		for _, candidate := range candidates {
			if strings.HasPrefix(candidate, "AKIA") || strings.HasPrefix(candidate, "ASIA") ||
				strings.HasPrefix(candidate, "AIza") || models.IsTokenPathSegment(candidate) {
				return true
			}
		}
		if at := strings.Index(field, "@"); at > 0 && at < len(field)-1 {
			return true
		}
	}
	// Percent-encoded secret/email (alice%40…, %73k-…) (wave J).
	if strings.Contains(s, "%") && len(s) <= 512 {
		if decoded, err := url.PathUnescape(s); err == nil && decoded != s {
			return containsSecretShape(decoded)
		}
	}
	return false
}

func joinStatuses(statuses []int) string {
	seen := map[int]bool{}
	distinct := []int{}
	for _, status := range statuses {
		if !seen[status] {
			seen[status] = true
			distinct = append(distinct, status)
		}
	}
	sort.Ints(distinct)
	parts := make([]string, 0, len(distinct))
	for _, status := range distinct {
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
		method := normalizeMethod(ex.Method)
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
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			agg.identities[label] = true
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
	parsed, err := parseBrowserURL(ex.URL)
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
	// Shareable .env templates (.env.example, .env.sample,
	// .env.template, incl. under a backup suffix or colon
	// tail) are meant to be shared, exactly as
	// sensitivefile judges them; .env.local and friends
	// stay debug surface (lane AE).
	if base, _, _ := strings.Cut(segment, ":"); strings.HasPrefix(base, ".env.") {
		for _, part := range strings.Split(base[len(".env."):], ".") {
			if part == "example" || part == "sample" || part == "template" {
				return "", false
			}
		}
	}
	// Colon custom-method shape (actuator:env,
	// debug:trace) still invokes the debug surface,
	// mirroring adminpath's admin:reset (wave 37).
	if i := strings.Index(segment, ":"); i > 0 {
		if kind, ok := segmentKind(segment[:i]); ok {
			return kind, true
		}
	}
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
	stem := segment
	if dot := strings.Index(segment, "."); dot > 0 {
		stem = segment[:dot]
	}
	if debugSegments[stem] {
		return stem, true
	}
	if kind, ok := aliasKind(stem); ok {
		return kind, true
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
			segments = append(segments, foldSegment(seg))
		}
	}
	return strings.ToLower(parsed.Scheme) + "://" +
		canonicalHostPort(parsed.Scheme, parsed.Host) +
		"/" + strings.Join(segments, "/")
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
		seg = normalizeLegacyEncoding(seg)
		// Lookalike spellings (fullwidth/Cyrillic segment,
		// fullwidth slash separator) reach the same
		// handler on folding frameworks (wave 9).
		seg = strings.ReplaceAll(foldLookalikes(seg), "\\", "/")
		for _, part := range strings.Split(seg, "/") {
			if i := strings.Index(part, ";"); i >= 0 {
				part = part[:i]
			}
			if i := strings.Index(part, "::$"); i >= 0 {
				part = part[:i]
			}
			// Control/invalid bytes truncate the segment
			// (actuator%01evil, %0aFAKE-LINE): what follows
			// never reaches a report line.
			if i := strings.IndexFunc(part, func(r rune) bool {
				return r < 0x20 || r == 0x7f || r == '�'
			}); i >= 0 {
				part = part[:i]
			}
			part = strings.ToLower(strings.TrimSpace(part))
			// Trailing dots/spaces are stripped by
			// Windows/IIS (actuator., .env.): fold to the
			// plain segment. Pure dot segments keep
			// their meaning.
			if trimmed := strings.TrimRight(part, " ."); trimmed != "" {
				part = trimmed
			}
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

// normalizeLabel folds an identity label to its first
// field, dropping zero-width/format characters and turning
// controls into field breaks, so padded spellings of one
// identity aggregate and a label cannot inject lines into
// a rendered detail (wave-34 sibling pattern). Lookalike
// spellings fold (case stays distinct, as before);
// secret/email-shaped labels render {redacted}~hash so
// distinct labels stay distinct without printing the
// value, and length is bounded (wave 9).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, foldLookalikes(label))
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = fields[0]
	if containsSecretShape(label) || strings.ContainsAny(label, ",;") {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	if runes := []rune(label); len(runes) > 128 {
		label = string(runes[:128])
	}
	return label
}

// normalizeMethod takes the first field of a method,
// upper-cases it and keeps token characters only. Digits
// stay: GET2 is a different method from GET, not a padded
// spelling of it. Lookalike spellings fold first, so a
// fullwidth GET is not dropped; secret-shaped or
// oversized values redact instead of printing (wave 9).
func normalizeMethod(method string) string {
	fields := strings.Fields(foldLookalikes(method))
	if len(fields) == 0 {
		return ""
	}
	if containsSecretShape(fields[0]) {
		return "{redacted}"
	}
	cleaned := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - ('a' - 'A')
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-':
			return r
		}
		return -1
	}, fields[0])
	if cleaned == "" {
		return ""
	}
	if containsSecretShape(cleaned) || len(cleaned) > 16 {
		return "{redacted}"
	}
	return cleaned
}

// parseBrowserURL parses a recorded URL the way a browser
// resolves it for the host: tab/newline bytes are stripped,
// backslashes are slashes for http(s), and percent-encoded
// host characters decode before resolution (Go's parser
// rejects escapes in the host). The decoded host must be
// plain host characters.
func parseBrowserURL(raw string) (*url.URL, error) {
	// Browsers strip leading C0 controls and spaces
	// (wave AK second pass, mirroring sensitivefile).
	raw = strings.TrimLeft(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	clean := foldHostName(foldExtraLetters(strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))))
	clean = normalizeLegacyURLEscapes(clean)
	// A special scheme without its slashes
	// (https:example.test/actuator, https:/example.test/…,
	// excess slashes) still resolves to that host in a
	// browser (wave AK second pass).
	if i := strings.Index(clean, ":"); i > 0 {
		if scheme := strings.ToLower(clean[:i]); scheme == "http" || scheme == "https" {
			rest := strings.TrimLeft(clean[i+1:], "/\\")
			authority := rest
			if end := strings.IndexAny(rest, "/?#\\"); end >= 0 {
				authority = rest[:end]
			}
			if authority != "" && !strings.HasPrefix(authority, ".") {
				clean = scheme + "://" + rest
			}
		}
	}
	if i := strings.Index(clean, ":"); i > 0 {
		scheme := strings.ToLower(clean[:i])
		if scheme == "http" || scheme == "https" {
			clean = scheme + strings.ReplaceAll(clean[i:], "\\", "/")
		}
	}
	parsed, err := url.Parse(clean)
	if err == nil {
		return parsed, nil
	}
	i := strings.Index(clean, "://")
	if i < 0 {
		return nil, err
	}
	rest := clean[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return nil, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return nil, err
		}
	}
	return url.Parse(clean[:i+3] + userinfo + decoded + suffix)
}

// canonicalHostPort renders a host[:port] authority in
// canonical form: lower case, trailing dot dropped, IP
// spellings folded (WHATWG IPv4 forms and IPv6), and the
// port dropped only when it is the scheme's default —
// http://host:443 is a different service from
// http://host, and must not merge with it.
func canonicalHostPort(scheme, hostport string) string {
	host, port := hostport, ""
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host, port = h, p
	} else {
		host = strings.Trim(hostport, "[]")
	}
	host = strings.ToLower(strings.TrimRight(foldHostName(host), "."))
	host, zone := splitZone(host)
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else if v4, ok := parseWHATWGIPv4(host); ok {
		host = v4
	} else {
		// A secret/token label anywhere in the host (not
		// only the first label: x.AKIA….test, a token
		// subdomain) must not print; the hash keeps
		// distinct hosts distinct rows (waves 37, J).
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if secretSegment(label) || containsSecretShape(label) ||
				models.IsTokenPathSegment(label) ||
				(len(label) >= 16 && models.FoldPathSegment(label) != label) {
				labels[i] = redactedHash(label)
			}
		}
		host = strings.Join(labels, ".")
	}
	host += zone
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	// Leading-zero ports spell the same service
	// (:0443 is https default, :08443 is :8443).
	if n, err := strconv.Atoi(port); err == nil {
		port = strconv.Itoa(n)
	}
	defaultPort := map[string]string{"http": "80", "https": "443"}[strings.ToLower(scheme)]
	if port == "" || port == defaultPort {
		return host
	}
	return host + ":" + port
}

// parseWHATWGIPv4 folds WHATWG IPv4 spellings (127.1,
// 0x7f000001, 0177.0.0.1, 2130706433) to dotted decimal.
func parseWHATWGIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 || len(parts) > 4 {
		return "", false
	}
	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return "", false
		}
		n, ok := parseIPv4Part(part)
		if !ok {
			return "", false
		}
		nums[i] = n
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return "", false
		}
	}
	last := nums[len(nums)-1]
	if last >= uint64(1)<<(8*(5-len(nums))) {
		return "", false
	}
	var addr uint32
	for i := 0; i < len(nums)-1; i++ {
		addr |= uint32(nums[i]) << (8 * (3 - i))
	}
	addr |= uint32(last)
	return strconv.Itoa(int(addr>>24)) + "." +
		strconv.Itoa(int(addr>>16&0xff)) + "." +
		strconv.Itoa(int(addr>>8&0xff)) + "." +
		strconv.Itoa(int(addr&0xff)), true
}

func parseIPv4Part(part string) (uint64, bool) {
	base := 10
	digits := part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	if digits == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}
