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
	"unicode/utf8"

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
	"bun.lockb": true, "bun.lock": true, "uv.lock": true,
	"deno.lock": true, "flake.lock": true, "mix.lock": true,
	"pubspec.lock": true, "podfile.lock": true, "pdm.lock": true,
	"cartfile.resolved": true,
}

// backupSuffixes mark editor/backup copies of any file.
var backupSuffixes = []string{".bak", ".old", ".swp", ".swo", ".orig", ".backup", ".save", ".tmp", "~"}

// archiveSuffixes may wrap a named file (backup.sql.gz);
// the wrapped name still names the kind.
var archiveSuffixes = []string{".gz", ".zip", ".tar", ".tgz", ".bz2", ".xz", ".rar", ".7z", ".zst", ".br", ".lz4", ".cab"}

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
	// Sanitise every rendered component, not only entries
	// Analyze built: a hand-built Entry must not print a
	// query secret, userinfo, injected lines or a
	// token-shaped identity (wave9).
	subject := strings.TrimSpace(normalizeMethod(e.Method) + " " + safeEndpoint(e.Endpoint))
	kind := e.Kind
	switch kind {
	case KindDotEnv, KindGit, KindSQLDump, KindBackup, KindPHPConfig,
		KindCredentials, KindPrivateKey, KindAWSCredentials,
		KindDockerCompose, KindLockfile, KindDSStore, KindWebConfig,
		KindAppSettings:
	default:
		kind = "unknown"
	}
	identities := []string{}
	seen := map[string]bool{}
	for _, label := range e.Identities {
		if clean := normalizeLabel(label); clean != "" && !seen[clean] {
			seen[clean] = true
			identities = append(identities, clean)
		}
	}
	sort.Strings(identities)
	lower := ""
	if kind == KindLockfile {
		lower = " (lower sensitivity: exact dependency versions, no secret by itself)"
	}
	served := false
	for _, status := range e.Statuses {
		if normalizeMethod(e.Method) != "OPTIONS" &&
			status >= 200 && status < 300 {
			served = true
		}
	}
	switch {
	case e.Verdict == VerdictServed && served:
		return fmt.Sprintf("%s: sensitive file (%s)%s served a 2xx response (%d hit(s), identities %s, statuses %s) — signal only: headers are not judged by this module and bodies are not inspected, so confirm the file content was disclosed and who may reach it live; fix if confirmed: remove the file from the web root or deny it at the server, and rotate anything it contained",
			subject, kind, lower, max(e.Hits, 0), strings.Join(identities, ", "), joinStatuses(e.Statuses))
	case e.Verdict == VerdictRefused && onlyRefused(e.Statuses):
		return fmt.Sprintf("%s: sensitive file (%s)%s refused every recorded attempt (%s) — consistent with the file being denied or gated",
			subject, kind, lower, joinStatuses(e.Statuses))
	case e.Verdict == VerdictServed || e.Verdict == VerdictRefused || e.Verdict == VerdictInconclusive:
		return fmt.Sprintf("%s: sensitive file (%s)%s showed no 2xx serve and not only 401/403 refusals in the recordings (statuses %s) — cannot be judged from the recording alone",
			subject, kind, lower, joinStatuses(e.Statuses))
	default:
		return fmt.Sprintf("%s: sensitive file (%s)%s unknown shape (statuses %s) could not be judged from the recording",
			subject, kind, lower, joinStatuses(e.Statuses))
	}
}

// safeEndpoint re-renders an endpoint for Detail through
// the same template rule Analyze uses, so query, fragment
// and userinfo never print and token segments fold. An
// unparseable or non-http(s) endpoint renders {redacted}.
func safeEndpoint(endpoint string) string {
	parsed, err := parseBrowserURL(endpoint)
	if err != nil || parsed.Host == "" {
		return "{redacted}"
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return "{redacted}"
	}
	return endpointTemplate(parsed, decodedSegments(parsed))
}

func joinStatuses(statuses []int) string {
	// Distinct and sorted, on a copy: a hand-built Entry
	// must render canonically without mutating its slice
	// (wave38).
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
		// An OPTIONS preflight 2xx is protocol machinery
		// that never returns the file (lane AL wave5):
		// inventoried, but never a serve. HEAD still
		// counts — it discloses existence and headers.
		if method != "OPTIONS" && ex.Status >= 200 && ex.Status < 300 {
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
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		// Two kinds can fold to one endpoint template
		// (long final segments redact); without this the
		// order is map-iteration noise (wave38).
		return out[i].Kind < out[j].Kind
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
		seg = foldSeparatorVariants(normalizeLegacyEncoding(seg))
		seg = strings.ReplaceAll(seg, "\\", "/")
		for _, part := range strings.Split(seg, "/") {
			if i := strings.Index(part, ";"); i >= 0 {
				part = part[:i]
			}
			// NTFS alternate data stream (name:stream,
			// name::$DATA): the stream half is not the
			// file name (wave9).
			if i := strings.Index(part, ":"); i >= 0 {
				part = part[:i]
			}
			// Control/invalid bytes truncate the segment
			// (.env%01evil, config.php%ff), mirroring
			// debugpath: the plain prefix is the file the
			// handler serves, and the tail must neither
			// dodge the inventory nor ride into the
			// template (lane AE).
			if i := strings.IndexFunc(part, func(r rune) bool {
				return r < 0x20 || r == 0x7f || r == '\ufffd'
			}); i >= 0 {
				part = part[:i]
			}
			part = strings.TrimSpace(part)
			if part != "." && part != ".." {
				// Windows strips trailing dots and spaces
				// from a component, repeatedly:
				// "config.php . ." is config.php (wave38).
				part = strings.TrimRight(part, ". \t")
			}
			part = foldSegmentLookalikes(part)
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
	parent, grandparent := "", ""
	if len(segments) >= 2 {
		parent = strings.ToLower(segments[len(segments)-2])
	}
	if len(segments) >= 3 {
		grandparent = strings.ToLower(segments[len(segments)-3])
	}
	// Emacs autosave spellings (#config.php#,
	// .#config.php) are backup copies of the named file.
	base = strings.TrimPrefix(base, ".#")
	if strings.HasPrefix(base, "#") && strings.HasSuffix(base, "#") && len(base) > 2 {
		base = base[1 : len(base)-1]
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
	if kind, ok := namedKind(parent, grandparent, core); ok {
		return kind, true
	}
	// An archive-wrapped backup/dump (backup.zip,
	// dump.tar.gz) is a backup file; plain /backup and
	// generic archives (site.zip) stay ordinary
	// (wave AK second pass).
	if suffixed && (core == "backup" || core == "dump") {
		return KindBackup, true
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
		core == "wp-config-sample.php" || strings.HasPrefix(core, "public.") {
		return true
	}
	for _, marker := range []string{".example", ".sample", ".template"} {
		if strings.HasSuffix(core, marker) || strings.Contains(core, marker+".") {
			return true
		}
	}
	return false
}

// stripSuffix removes one trailing backup or archive
// suffix, reporting whether one was present.
func stripSuffix(base string) (string, bool) {
	// Rotated backups: config.php.bak.1, dump.sql.old.2.
	for _, suffix := range []string{".bak", ".old", ".save", ".orig"} {
		if i := strings.LastIndex(base, suffix+"."); i > 0 {
			tail := base[i+len(suffix)+1:]
			if tail != "" && len(tail) <= 3 && strings.Trim(tail, "0123456789") == "" {
				return base[:i], true
			}
		}
	}
	// Numbered backups: config.php.bak2, dump.sql.old1.
	for _, suffix := range []string{".bak", ".old"} {
		if i := strings.LastIndex(base, suffix); i > 0 {
			tail := base[i+len(suffix):]
			numbered := tail != ""
			for _, r := range tail {
				if r < '0' || r > '9' {
					numbered = false
				}
			}
			if numbered {
				return base[:i], true
			}
		}
	}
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
		// Rotated backup (.bak.1) stripped above.
		if i := strings.LastIndex(base, "."); i > 0 &&
			strings.Trim(base[i+1:], "0123456789") == "" && base[i+1:] != "" {
			for _, suffix := range []string{".bak", ".old", ".save", ".orig"} {
				if strings.HasSuffix(base[:i], suffix) {
					return true
				}
			}
		}
		// Numbered backup (.bak2) stripped above.
		if trimmed := strings.TrimRight(base, "0123456789"); trimmed != base &&
			(strings.HasSuffix(trimmed, ".bak") || strings.HasSuffix(trimmed, ".old")) {
			return true
		}
		base = next
	}
}

// namedKind classifies a lowercased file name (backup or
// archive suffix already stripped) with its parent
// segment.
func namedKind(parent, grandparent, base string) (string, bool) {
	switch {
	case parent == ".git" && (base == "config" || base == "head" || base == "credentials" ||
		base == "index" || base == "packed-refs"):
		return KindGit, true
	case grandparent == ".git" && parent == "logs" && base == "head":
		return KindGit, true
	case parent == ".aws" && (base == "credentials" || base == "config"):
		return KindAWSCredentials, true
	case parent == ".svn" && base == "entries":
		return KindGit, true
	case parent == ".hg" && base == "hgrc":
		return KindGit, true
	case (parent == ".docker" && base == "config.json") ||
		(parent == ".kube" && base == "config"):
		return KindCredentials, true
	case base == ".env" || strings.HasPrefix(base, ".env.") || base == ".envrc":
		return KindDotEnv, true
	case base == "backup.sql" || base == "dump.sql" || base == "db.sql" ||
		base == "database.sql" || base == "mysqldump.sql" ||
		strings.HasSuffix(base, ".sqlite") || strings.HasSuffix(base, ".sqlite3"):
		return KindSQLDump, true
	case base == "wp-config.php" || base == "config.php":
		return KindPHPConfig, true
	case base == "credentials" || base == "credentials.json" ||
		base == "credentials.yaml" || base == "credentials.yml" ||
		base == "secrets.json" || base == ".htpasswd" ||
		base == ".npmrc" || base == ".pypirc" || base == ".git-credentials" ||
		base == ".netrc" || base == ".credentials" ||
		base == "database.yml" || base == "database.yaml" ||
		base == "secrets.yml" || base == "secrets.yaml" ||
		// Credential stores by their canonical names
		// (2026-12-29 second pass): a KeePass database,
		// a Vault token file, a GCP service-account key.
		strings.HasSuffix(base, ".kdbx") ||
		base == ".vault-token" ||
		base == "service-account.json" ||
		base == "service_account.json" ||
		// More canonical credential stores (2026-12-29
		// third pass): a bare kubeconfig, a Bitcoin
		// wallet.dat, an OpenVPN profile with inline
		// keys, Composer's auth.json.
		base == "kubeconfig" ||
		base == "wallet.dat" ||
		strings.HasSuffix(base, ".ovpn") ||
		base == "auth.json" ||
		strings.HasSuffix(base, ".tfstate") ||
		strings.HasSuffix(base, ".tfvars") || strings.HasSuffix(base, ".tfvars.json"):
		return KindCredentials, true
	case strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".pem") ||
		strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx") ||
		strings.HasSuffix(base, ".ppk") || strings.HasSuffix(base, ".jks") ||
		strings.HasSuffix(base, ".keytab") ||
		strings.HasSuffix(base, ".keystore") ||
		base == "id_rsa" || base == "id_ed25519" ||
		base == "id_ecdsa" || base == "id_dsa" ||
		base == "id_ed25519_sk" || base == "id_ecdsa_sk":
		return KindPrivateKey, true
	case isComposeName(base):
		return KindDockerCompose, true
	case lockfiles[base]:
		return KindLockfile, true
	case base == ".ds_store":
		return KindDSStore, true
	case base == "web.config" || base == ".htaccess":
		return KindWebConfig, true
	case base == "appsettings.json" ||
		(strings.HasPrefix(base, "appsettings.") && strings.HasSuffix(base, ".json") &&
			len(base) > len("appsettings..json")):
		return KindAppSettings, true
	}
	return "", false
}

// isComposeName matches compose.yml and per-environment
// spellings (docker-compose.prod.yml) (wave9).
func isComposeName(base string) bool {
	for _, prefix := range []string{"docker-compose", "compose"} {
		rest, ok := strings.CutPrefix(base, prefix)
		if !ok {
			continue
		}
		if rest == ".yml" || rest == ".yaml" {
			return true
		}
		if strings.HasPrefix(rest, ".") &&
			(strings.HasSuffix(rest, ".yml") || strings.HasSuffix(rest, ".yaml")) &&
			len(rest) > len(".yml")+1 {
			return true
		}
	}
	return false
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
		case seg == "{id}" || seg == "{redacted}":
			parts = append(parts, seg)
		case strings.Contains(seg, "@") || secretSegment(seg) || models.IsTokenPathSegment(seg) || tokenInName(lower) ||
			strings.Contains(seg, "=") || len(seg) > 64 || !utf8.ValidString(seg):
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
	// A route word with a single trailing digit
	// (oauth2, html5) or a version spelling (v2, api2026)
	// is structure, not an identifier value (wave38).
	lower := strings.ToLower(seg)
	digits := 0
	for _, r := range seg {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	if digits == 1 && seg[len(seg)-1] >= '0' && seg[len(seg)-1] <= '9' &&
		!strings.ContainsAny(seg, "_.") {
		return false
	}
	for _, prefix := range []string{"v", "api"} {
		if rest, ok := strings.CutPrefix(lower, prefix); ok && rest != "" &&
			strings.Trim(rest, "0123456789") == "" {
			return false
		}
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
var confusableLatin = map[rune]rune{
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041d': 'H',
	'\u041a': 'K', '\u041c': 'M', '\u041e': 'O', '\u0420': 'P',
	'\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
	'\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
	'\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
	'\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H',
	'\u0399': 'I', '\u039a': 'K', '\u039c': 'M', '\u039d': 'N',
	'\u039f': 'O', '\u03a1': 'P', '\u03a4': 'T', '\u03a7': 'X',
	'\u03b1': 'a', '\u03b5': 'e', '\u03b9': 'i', '\u03bf': 'o',
	'\u03c1': 'p', '\u03c4': 't', '\u03c7': 'x',
}

// foldLookalikes maps fullwidth/confusable spellings to
// the ASCII they render as and drops format characters,
// so an obfuscated label or method is judged as the text
// it spells (wave9).
func foldLookalikes(s string) string {
	s = foldSeparatorVariants(foldExtraLetters(s))
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.Is(unicode.Cf, r) || r == utf8.RuneError:
			return -1
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		default:
			if mapped, ok := confusableLatin[r]; ok {
				return mapped
			}
			return r
		}
	}, s)
}

// foldSegmentLookalikes folds a path segment spelled
// with fullwidth/confusable/zero-width characters to the
// ASCII it renders as (．ｅｎｖ, .еnv, .e<zwsp>nv), so it
// classifies and groups with the plain spelling. A
// segment carrying genuine non-Latin letters keeps its
// spelling — only an obfuscated ASCII name folds
// (wave38).
func foldSegmentLookalikes(part string) string {
	folded := foldLookalikes(part)
	if folded == part {
		return part
	}
	for _, r := range part {
		if r < 0x80 || unicode.Is(unicode.Cf, r) ||
			(r >= 0xff01 && r <= 0xff5e) || r == 0x3000 {
			continue
		}
		if _, ok := confusableLatin[r]; ok {
			continue
		}
		if _, ok := extraFoldRune(r); ok {
			continue
		}
		if isSeparatorVariant(r) {
			continue
		}
		return part
	}
	return folded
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
		"dop_v1_", "shpat_",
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
	if strings.HasPrefix(lower, "aiza") && len(lower) >= 35 &&
		isAlnumRun(strings.ReplaceAll(strings.ReplaceAll(lower[:35], "-", ""), "_", "")) {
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

// secretShapedLabel reports credential material used as
// an identity label: known provider prefixes, a token
// shape, or an email address (wave9).
func secretShapedLabel(label string) bool {
	lower := strings.ToLower(label)
	// A colon credential assignment (password:hunter2)
	// is secret-shaped like the "=" form (lane AE).
	for _, name := range credentialNames {
		for _, sep := range []string{"=", ":"} {
			if i := strings.Index(lower, name+sep); i >= 0 &&
				i+len(name)+1 < len(lower) &&
				(i == 0 || !isAlnumByte(lower[i-1])) {
				return true
			}
		}
	}
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_", "pypi-", "xoxe-",
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-",
		"xoxr-", "xoxs-", "akia", "asia", "aiza",
		"dop_v1_", "shpat_",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if models.IsTokenPathSegment(label) {
		return true
	}
	if at := strings.Index(label, "@"); at > 0 && at < len(label)-1 {
		return true
	}
	// Percent-encoded secret/email label (alice%40…) (wave J).
	if strings.Contains(label, "%") && len(label) <= 512 {
		if decoded, err := url.PathUnescape(label); err == nil && decoded != label {
			return secretShapedLabel(decoded)
		}
	}
	return false
}

func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, foldLookalikes(label))
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = fields[0]
	if secretShapedLabel(label) || strings.ContainsAny(label, ",;") {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	if runes := []rune(label); len(runes) > 64 {
		label = string(runes[:64]) + "…"
	}
	return label
}

// normalizeMethod takes the first field of a method,
// upper-cases it and keeps token characters only. Digits
// stay: GET2 is a different method from GET, not a padded
// spelling of it.
func normalizeMethod(method string) string {
	fields := strings.Fields(foldLookalikes(method))
	if len(fields) == 0 {
		return ""
	}
	if fields[0] == "{redacted}" {
		return "{redacted}"
	}
	// Credential material recorded as a method must not
	// print uppercased in the entry or Detail (wave38).
	if secretShapedLabel(fields[0]) || models.FoldPathSegment(fields[0]) != fields[0] {
		return "{redacted}"
	}
	method = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - ('a' - 'A')
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-':
			return r
		}
		return -1
	}, fields[0])
	if len(method) > 32 {
		method = method[:32]
	}
	return method
}

// parseBrowserURL parses a recorded URL the way a browser
// resolves it for the host: tab/newline bytes are stripped,
// backslashes are slashes for http(s), and percent-encoded
// host characters decode before resolution (Go's parser
// rejects escapes in the host). The decoded host must be
// plain host characters.
func parseBrowserURL(raw string) (*url.URL, error) {
	// Browsers strip leading C0 controls and spaces.
	raw = strings.TrimLeft(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	clean := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	clean = normalizeLegacyURLEscapes(clean)
	// A special scheme without its slashes
	// (https:example.test/.env, https:/example.test/.env)
	// still resolves to that host in a browser (wave9).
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
	host = foldHostName(strings.ToLower(strings.TrimRight(host, ".")))
	host, zone := splitZone(host)
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else if v4, ok := parseWHATWGIPv4(host); ok {
		host = v4
	} else {
		// A token riding in a subdomain label is a value,
		// not host structure (wave9).
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if secretSegment(label) || models.IsTokenPathSegment(label) ||
				(len(label) >= 16 && models.FoldPathSegment(label) != label) {
				labels[i] = redactedHash(label)
			}
		}
		host = strings.Join(labels, ".")
	}
	host += zone
	if n, err := strconv.Atoi(port); err == nil {
		port = strconv.Itoa(n)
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
