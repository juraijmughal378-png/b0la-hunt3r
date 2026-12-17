// Package sensitivefile is the sensitive-file inventory
// over recorded traffic: requests for files that were
// never meant to be web-readable at all.
//
// A served .env, .git/config, database dump, private key
// or application config hands an attacker credentials
// outright; a served backup or editor swap file hands
// them the source those credentials protect. Lockfiles
// sit lower: they disclose exact dependency versions,
// which prices known-vulnerability attacks but carries no
// secret by itself, so they are inventoried and sorted
// below the other kinds within a verdict.
//
// This package inventories recorded exchanges whose URL
// path ends in a sensitive file name (see the Kind*
// constants): .env and its environment variants,
// .git/config and .git/HEAD, backup.sql and dump.sql,
// any *.bak, *.old or *.swp file, wp-config.php and
// config.php, a credentials file, private.key and
// id_rsa, .aws/credentials, docker-compose.yml (and the
// modern compose.yml spelling), dependency lockfiles
// (composer.lock and friends), .DS_Store, web.config
// and appsettings.json (including per-environment
// appsettings.<name>.json). Entries are grouped by
// method and endpoint template (scheme://host/path,
// numeric and UUID segments folded to {id}, query
// string, fragment and userinfo stripped) and judged,
// loudest first:
//
//   - sensitive_file_served: at least one 2xx response
//     was recorded for the group, even if another
//     identity was refused.
//   - sensitive_file_inconclusive: no 2xx, and not only
//     refusals (404, redirects, 5xx, a 403 mixed with a
//     404, …) — the recording cannot say whether the
//     file exists.
//   - sensitive_file_refused: every recorded attempt was
//     refused with 401 or 403 only — quiet, still
//     inventoried.
//
// Matching is on the final path segment, exact and
// case-insensitive, never substring: /environment,
// /.gitignore, /file.bakery and /backup are ordinary
// traffic. Files meant to be shared stay ordinary too:
// .env.example (and .sample/.template), id_rsa.pub and
// wp-config-sample.php are ignored. A backup or archive
// suffix on a named file keeps the named kind
// (config.php.bak is php_config, backup.sql.gz is
// sql_dump); the suffix alone is the backup kind.
//
// Limit, stated plainly: models.Exchange records NO
// headers, and this inventory does not inspect bodies.
// A 2xx proves something answered, not that the file's
// contents were disclosed — a single-page-app fallback
// returns its index page with a 200 for /.env — and
// nothing here can tell an authenticated operator's
// legitimate fetch from an unauthenticated serve.
// sensitive_file_served is a signal to confirm content
// and authorisation live; the oracle, never this
// inventory, decides findings.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated, values never
// recorded — the query string is stripped from the
// endpoint and Detail carries the kind, identity labels
// and statuses only, never a body.
package sensitivefile

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts, in reporting (severity) order.
const (
	VerdictServed       = "sensitive_file_served"
	VerdictInconclusive = "sensitive_file_inconclusive"
	VerdictRefused      = "sensitive_file_refused"
)

// Kinds: the sensitive-file group that matched, kept
// distinct per group so downstream reporting can tell a
// leaked private key from a lockfile.
const (
	KindDotEnv         = "dotenv"
	KindGit            = "git"
	KindSQLDump        = "sql_dump"
	KindBackup         = "backup"
	KindPHPConfig      = "php_config"
	KindCredentials    = "credentials"
	KindPrivateKey     = "private_key"
	KindAWSCredentials = "aws_credentials"
	KindDockerCompose  = "docker_compose"
	KindLockfile       = "lockfile"
	KindDSStore        = "ds_store"
	KindWebConfig      = "web_config"
	KindAppSettings    = "appsettings"
)

// lockfiles are the dependency lockfile names inventoried
// at lower sensitivity: exact versions, no secrets.
var lockfiles = map[string]bool{
	"composer.lock": true, "package-lock.json": true,
	"yarn.lock": true, "pnpm-lock.yaml": true,
	"gemfile.lock": true, "pipfile.lock": true,
	"poetry.lock": true, "cargo.lock": true,
}

// backupSuffixes mark editor/backup copies of any file.
var backupSuffixes = []string{".bak", ".old", ".swp"}

// archiveSuffixes may wrap a named file (backup.sql.gz);
// the wrapped name still names the kind.
var archiveSuffixes = []string{".gz", ".zip"}

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^\d+$`)
)

// Entry is one (method, endpoint template) inventory row:
// the sensitive-file kind that matched, who hit it, the
// statuses seen, and the loudest verdict.
type Entry struct {
	Method     string   // uppercased request method
	Endpoint   string   // scheme://host/path template; no query, no userinfo
	Verdict    string   // one of the Verdict* constants
	Kind       string   // one of the Kind* constants
	Identities []string // every identity that hit it, sorted
	Hits       int      // recorded exchanges in the group
	Statuses   []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: endpoint template, kind, identity labels
// and statuses only, never a query, body or file content.
func (e Entry) Detail() string {
	subject := strings.TrimSpace(e.Method + " " + e.Endpoint)
	lower := ""
	if e.Kind == KindLockfile {
		lower = " (lower sensitivity: exact dependency versions, no secret by itself)"
	}
	switch e.Verdict {
	case VerdictServed:
		return fmt.Sprintf("%s: sensitive file (%s)%s served a 2xx response (%d hit(s), identities %s, statuses %s) — signal only: headers are not judged by this module and bodies are not inspected, so confirm the file content was disclosed and who may reach it live; fix if confirmed: remove the file from the web root or deny it at the server, and rotate anything it contained",
			subject, e.Kind, lower, e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	case VerdictRefused:
		return fmt.Sprintf("%s: sensitive file (%s)%s refused every recorded attempt (%s) — consistent with the file being denied or gated",
			subject, e.Kind, lower, joinStatuses(e.Statuses))
	case VerdictInconclusive:
		return fmt.Sprintf("%s: sensitive file (%s)%s showed no 2xx serve and not only 401/403 refusals in the recordings (statuses %s) — cannot be judged from the recording alone",
			subject, e.Kind, lower, joinStatuses(e.Statuses))
	default:
		return fmt.Sprintf("%s: sensitive file (%s)%s unknown shape (statuses %s) could not be judged from the recording",
			subject, e.Kind, lower, joinStatuses(e.Statuses))
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories sensitive-file requests in the
// recordings, loudest verdict first (lockfiles below the
// other kinds within a verdict), then endpoint and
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
		parsed, segments, kind, ok := parseSensitiveFileExchange(ex)
		if !ok {
			continue
		}
		method := normalizeMethod(ex.Method)
		if method == "" {
			continue
		}
		endpoint := endpointTemplate(parsed, segments)
		key := method + "\x00" + endpoint + "\x00" + kind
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
		if lowerKind(out[i].Kind) != lowerKind(out[j].Kind) {
			return !lowerKind(out[i].Kind)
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

// lowerKind reports whether a kind is inventoried at
// lower sensitivity and so sorts below the other kinds
// within a verdict.
func lowerKind(kind string) bool {
	return kind == KindLockfile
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

// parseSensitiveFileExchange reports whether a recorded
// exchange requested a sensitive file, returning its
// parsed URL, its decoded path segments and the matched
// kind. Only http(s) URLs with a host count; relative or
// malformed URLs and ordinary file names are ignored.
// The query string is never consulted, so a sensitive
// name riding in a parameter value does not count.
func parseSensitiveFileExchange(ex models.Exchange) (*url.URL, []string, string, bool) {
	parsed, err := parseBrowserURL(ex.URL)
	if err != nil || parsed.Host == "" {
		return nil, nil, "", false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return nil, nil, "", false
	}
	segments := decodedSegments(parsed)
	kind, ok := fileKind(segments)
	if !ok {
		return nil, nil, "", false
	}
	return parsed, segments, kind, true
}

// decodedSegments splits the escaped path and
// percent-decodes each segment, splitting again on any
// decoded slash, so /.git%2Fconfig and /%2Eenv are seen
// as the paths they name. Empty segments (leading,
// trailing or doubled slashes) are dropped.
func decodedSegments(parsed *url.URL) []string {
	segments := []string{}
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
			if i := strings.Index(part, "::$"); i >= 0 {
				part = part[:i]
			}
			if i := strings.Index(part, "\x00"); i >= 0 {
				part = part[:i]
			}
			part = strings.TrimSpace(part)
			if part == "." {
				continue
			}
			if part == ".." {
				if len(segments) > 0 {
					segments = segments[:len(segments)-1]
				}
				continue
			}
			if part != "" {
				segments = append(segments, part)
			}
		}
	}
	return segments
}

// fileKind classifies the final path segment (with its
// parent segment where the parent is part of the name:
// .git/config, .aws/credentials). Matching is exact,
// case-insensitive and never substring. Shareable
// templates and public halves (.env.example, id_rsa.pub,
// wp-config-sample.php) are not sensitive and never
// match, even under a backup suffix.
func fileKind(segments []string) (string, bool) {
	if len(segments) == 0 {
		return "", false
	}
	base := strings.ToLower(segments[len(segments)-1])
	parent := ""
	if len(segments) >= 2 {
		parent = strings.ToLower(segments[len(segments)-2])
	}
	if isShareable(base) {
		return "", false
	}
	// A backup/archive suffix on a named file keeps the
	// named kind; strip one suffix and classify the core,
	// remembering the suffix for the generic backup kind.
	core, suffixed := base, false
	for {
		next, ok := stripSuffix(core)
		if !ok {
			break
		}
		core, suffixed = next, true
	}
	if kind, ok := namedKind(parent, core); ok {
		return kind, true
	}
	if suffixed && hasBackupSuffix(base) {
		return KindBackup, true
	}
	return "", false
}

// isShareable reports whether a file name is a template
// or public half meant to be shared, including under a
// backup/archive suffix (.env.example.bak).
func isShareable(base string) bool {
	core := base
	for {
		next, ok := stripSuffix(core)
		if !ok {
			break
		}
		core = next
	}
	if strings.HasPrefix(core, "id_") && strings.HasSuffix(core, ".pub") ||
		core == "wp-config-sample.php" {
		return true
	}
	for _, marker := range []string{".example", ".sample", ".template"} {
		if strings.HasSuffix(core, marker) {
			return true
		}
	}
	return false
}

// stripSuffix removes one trailing backup or archive
// suffix, reporting whether one was present.
func stripSuffix(base string) (string, bool) {
	for _, suffix := range backupSuffixes {
		if strings.HasSuffix(base, suffix) && len(base) > len(suffix) {
			return base[:len(base)-len(suffix)], true
		}
	}
	for _, suffix := range archiveSuffixes {
		if strings.HasSuffix(base, suffix) && len(base) > len(suffix) {
			return base[:len(base)-len(suffix)], true
		}
	}
	return base, false
}

func hasBackupSuffix(base string) bool {
	for {
		next, ok := stripSuffix(base)
		if !ok {
			return false
		}
		for _, suffix := range backupSuffixes {
			if strings.HasSuffix(base, suffix) {
				return true
			}
		}
		base = next
	}
}

// namedKind classifies a lowercased file name (backup or
// archive suffix already stripped) with its parent
// segment.
func namedKind(parent, base string) (string, bool) {
	switch {
	case parent == ".git" && (base == "config" || base == "head" || base == "credentials"):
		return KindGit, true
	case parent == ".aws" && base == "credentials":
		return KindAWSCredentials, true
	case base == ".env" || strings.HasPrefix(base, ".env.") || base == ".envrc":
		return KindDotEnv, true
	case base == "backup.sql" || base == "dump.sql":
		return KindSQLDump, true
	case base == "wp-config.php" || base == "config.php":
		return KindPHPConfig, true
	case base == "credentials" || base == "credentials.json" || base == ".htpasswd" ||
		base == ".npmrc" || base == ".pypirc":
		return KindCredentials, true
	case base == "private.key" || base == "id_rsa" || base == "id_ed25519" ||
		base == "id_ecdsa" || base == "id_dsa" ||
		base == "id_ed25519_sk" || base == "id_ecdsa_sk":
		return KindPrivateKey, true
	case base == "docker-compose.yml" || base == "docker-compose.yaml" ||
		base == "compose.yml" || base == "compose.yaml" ||
		base == "docker-compose.override.yml" || base == "docker-compose.override.yaml" ||
		base == "compose.override.yml" || base == "compose.override.yaml":
		return KindDockerCompose, true
	case lockfiles[base]:
		return KindLockfile, true
	case base == ".ds_store":
		return KindDSStore, true
	case base == "web.config":
		return KindWebConfig, true
	case base == "appsettings.json" ||
		(strings.HasPrefix(base, "appsettings.") && strings.HasSuffix(base, ".json") &&
			len(base) > len("appsettings..json")):
		return KindAppSettings, true
	}
	return "", false
}

// endpointTemplate renders scheme://host/path from the
// decoded segments, with numeric and UUID segments
// folded to {id}. The query string, fragment and any
// userinfo are stripped, so no credential value can land
// in an entry; scheme and host are lowercased and a
// trailing slash is dropped so spellings of one endpoint
// group together. Path case is preserved (.DS_Store,
// .git/HEAD).
func endpointTemplate(parsed *url.URL, segments []string) string {
	parts := make([]string, 0, len(segments))
	for _, seg := range segments {
		lower := strings.ToLower(seg)
		switch {
		case models.IsTokenPathSegment(seg) || tokenInName(lower):
			parts = append(parts, "{redacted}")
		case numericRe.MatchString(seg) || uuidRe.MatchString(seg) || shortIDSegment(seg):
			parts = append(parts, "{id}")
		default:
			parts = append(parts, url.PathEscape(models.FoldPathSegment(seg)))
		}
	}
	return strings.ToLower(parsed.Scheme) + "://" +
		canonicalHostPort(parsed.Scheme, parsed.Host) +
		"/" + strings.Join(parts, "/")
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

func shortIDSegment(seg string) bool {
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	if !hasDigit {
		return false
	}
	if strings.HasPrefix(seg, "-") || (strings.ContainsAny(seg, "_.") && hasLetter) {
		return true
	}
	return hasLetter && len(seg) >= 5
}

func tokenInName(lower string) bool {
	for _, part := range strings.FieldsFunc(lower, func(r rune) bool { return r == '.' || r == '-' || r == '_' }) {
		if len(part) >= 24 {
			hex := true
			for _, r := range part {
				if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
					hex = false
				}
			}
			if hex {
				return true
			}
		}
	}
	return false
}

// normalizeLabel folds an identity label to its first
// field, dropping zero-width/format characters and turning
// controls into field breaks, so padded spellings of one
// identity aggregate and a label cannot inject lines into
// a rendered detail (wave-34 sibling pattern).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
			r == 0xfeff {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod takes the first field of a method,
// upper-cases it and keeps token characters only. Digits
// stay: GET2 is a different method from GET, not a padded
// spelling of it.
func normalizeMethod(method string) string {
	fields := strings.Fields(method)
	if len(fields) == 0 {
		return ""
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - ('a' - 'A')
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-':
			return r
		}
		return -1
	}, fields[0])
}

// parseBrowserURL parses a recorded URL the way a browser
// resolves it for the host: tab/newline bytes are stripped,
// backslashes are slashes for http(s), and percent-encoded
// host characters decode before resolution (Go's parser
// rejects escapes in the host). The decoded host must be
// plain host characters.
func parseBrowserURL(raw string) (*url.URL, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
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
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else if v4, ok := parseWHATWGIPv4(host); ok {
		host = v4
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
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
