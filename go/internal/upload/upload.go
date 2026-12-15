// Package upload is the file-upload surface inventory over
// recorded traffic: the endpoints where a client-supplied
// filename reaches the server, and what the server answered.
//
// File upload is where a filename becomes a path, a stored
// object and — in the worst case — code. The classic shapes
// are an executable extension accepted by the server
// (shell.php and friends), an SVG accepted and later served
// inline from the application origin (stored XSS wearing an
// image's clothes), and a traversal or absolute filename
// (../../, ..\, /etc/…, C:\…) accepted, which asks the
// server to write outside the upload directory. A benign
// extension served is still surface worth inventorying, and
// an upload that was only ever refused is evidence a check
// exists.
//
// This package inventories recorded mutating exchanges
// (POST, PUT, PATCH) that look like uploads, from the
// request body and URL only:
//
//   - multipart filename= markers in the request body
//     (quoted, unquoted and RFC 5987 filename*= forms);
//   - JSON string fields named filename, file_name, avatar
//     or document (case/underscore variants normalised)
//     whose value carries a file extension, at any nesting
//     depth — the base64/JSON upload APIs;
//   - upload-ish paths: an upload, import, avatar,
//     attachment or media path segment (plurals and
//     hyphen/underscore/camelCase compounds included), even
//     when no filename is recorded.
//
// Entries are grouped by method, endpoint template
// (scheme://host/path, numeric and UUID segments folded to
// {id}, file-like segments folded to {file}, query string
// and userinfo stripped) and extension, and judged,
// loudest first:
//
//   - executable_upload_served: a 2xx answer to an upload
//     whose extension is php, phtml, asp, aspx, jsp, exe,
//     sh or bat.
//   - svg_upload_served: a 2xx answer to an .svg upload.
//   - traversal_filename_served: a 2xx answer to an upload
//     whose filename contained ../ or ..\ (percent-encoded
//     forms included) or was an absolute path.
//   - upload_served: a 2xx answer to any other upload.
//   - upload_inconclusive: no 2xx and not only 4xx
//     (redirects, 5xx, unrecorded status, …).
//   - upload_refused: every recorded attempt was refused
//     with a 4xx — quiet, still inventoried.
//
// Limit, stated plainly: models.Exchange records NO
// headers. There is no Content-Type, so a filename= marker
// cannot be proven to be a real multipart part, and no
// authentication material, so an authenticated serve cannot
// be told from an unauthenticated one. A 2xx also does not
// prove the file was stored under the supplied name, is
// retrievable, or executes: the server may have renamed,
// re-encoded or quarantined it. Every "served" verdict here
// is therefore a signal to confirm live — retrieval,
// content type and execution — and the oracle, never this
// inventory, decides. The response body is not consulted:
// this is an inventory of what clients sent and what status
// came back.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated, and filenames are
// never recorded — only the lowercased extension survives
// into an entry, so no client-supplied name can land in a
// report.
package upload

import (
	"encoding/json"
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
	VerdictExecutableUploadServed  = "executable_upload_served"
	VerdictSVGUploadServed         = "svg_upload_served"
	VerdictTraversalFilenameServed = "traversal_filename_served"
	VerdictUploadServed            = "upload_served"
	VerdictUploadInconclusive      = "upload_inconclusive"
	VerdictUploadRefused           = "upload_refused"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	versionRe  = regexp.MustCompile(`(?i)^v?\d+(\.\d+)+$`)
	driveRe    = regexp.MustCompile(`^[a-zA-Z]:([\\/]|$)`)

	// multipartFilenameRe matches a filename= marker with a
	// double-quoted, single-quoted or bare value, including
	// the RFC 5987 filename*= spelling.
	multipartFilenameRe = regexp.MustCompile(`(?i)filename\*?\s*=\s*(?:"([^"]*)"|'([^']*)'|([^;\s\r\n]+))`)
)

// executableExtensions are the extensions whose acceptance
// can turn an upload into code execution or a runnable
// payload. SVG is deliberately not here: it is judged
// separately, as stored XSS rather than execution.
var executableExtensions = map[string]bool{
	"php": true, "phtml": true, "asp": true, "aspx": true,
	"jsp": true, "exe": true, "sh": true, "bat": true,
	"php3": true, "php4": true, "php5": true, "php7": true,
	"phar": true, "jspx": true, "ashx": true, "asmx": true,
	"cfm": true, "cfc": true, "pl": true, "py": true, "rb": true,
	"html": true, "htm": true, "xhtml": true, "shtml": true,
	"svgz": true, "cgi": true, "dll": true, "so": true,
}

// uploadSegments are the path-segment tokens that suggest
// an upload endpoint. Matching is per token (segments are
// split on non-alphanumerics and camelCase transitions),
// so /important does not match "import" and /mediator does
// not match "media", while /file-upload, /uploadFile and
// /uploads do match.
var uploadSegments = map[string]bool{
	"upload": true, "uploads": true,
	"import": true, "imports": true,
	"avatar": true, "avatars": true,
	"attachment": true, "attachments": true,
	"media": true,
}

// jsonFilenameFields are normalised JSON field names whose
// string value is a client-supplied filename. Normalisation
// lowercases and drops "_" and "-", so filename, file_name
// and fileName all land on "filename".
var jsonFilenameFields = map[string]bool{
	"filename": true, "avatar": true, "document": true,
	"file": true, "attachment": true, "image": true,
	"photo": true, "upload": true, "name": true,
}

func normaliseField(name string) string {
	lowered := strings.ToLower(name)
	lowered = strings.ReplaceAll(lowered, "_", "")
	lowered = strings.ReplaceAll(lowered, "-", "")
	return lowered
}

// Entry is one method/endpoint/extension inventory row:
// who uploaded, the statuses seen, and the loudest verdict.
// Extension is the lowercased file extension without the
// dot, empty when no filename or file-like path segment was
// recorded. The filename itself is never stored.
type Entry struct {
	Method     string   // uppercased HTTP method
	Endpoint   string   // scheme://host/path template; no query, no userinfo
	Verdict    string   // one of the Verdict* constants
	Extension  string   // lowercased extension, no dot; "" when none recorded
	Identities []string // every identity that hit it, sorted
	Hits       int      // recorded exchanges in the group
	Statuses   []int    // distinct statuses seen, sorted
}

// Detail explains the entry in one sentence. It is
// value-free: the extension and identity labels only, never
// a filename.
func (e Entry) Detail() string {
	ext := "no recorded extension"
	if e.Extension != "" {
		ext = "." + e.Extension
	}
	switch e.Verdict {
	case VerdictExecutableUploadServed:
		return fmt.Sprintf("%s %s: executable-extension upload (%s) answered 2xx (%d hit(s), identities %s) — signal only: a 2xx does not prove the file was stored under that name, is retrievable or executes, so confirm live; fix if confirmed: allowlist extensions and content types, store outside the web root under a server-generated name, and disable script execution in the upload location",
			e.Method, e.Endpoint, ext, e.Hits, strings.Join(e.Identities, ", "))
	case VerdictSVGUploadServed:
		return fmt.Sprintf("%s %s: .svg upload answered 2xx (%d hit(s), identities %s) — signal only: confirm whether it is served inline from the application origin, where script inside an SVG is stored XSS; fix if confirmed: sanitise SVGs, or serve them as attachments / with a sandboxing Content-Security-Policy from a separate origin",
			e.Method, e.Endpoint, e.Hits, strings.Join(e.Identities, ", "))
	case VerdictTraversalFilenameServed:
		return fmt.Sprintf("%s %s: upload whose filename contained a traversal or absolute path (%s) answered 2xx (%d hit(s), identities %s) — signal only: the server may have stripped the path, so confirm the stored location live; fix if confirmed: reduce every filename to its basename, allowlist the extension, and store under a server-generated name inside the upload directory",
			e.Method, e.Endpoint, ext, e.Hits, strings.Join(e.Identities, ", "))
	case VerdictUploadServed:
		return fmt.Sprintf("%s %s: upload (%s) answered 2xx (%d hit(s), identities %s) — inventoried for coverage; check the extension/content-type allowlist and where the file is stored and served from",
			e.Method, e.Endpoint, ext, e.Hits, strings.Join(e.Identities, ", "))
	case VerdictUploadRefused:
		return fmt.Sprintf("%s %s: every recorded upload attempt (%s) was refused (%s) — consistent with validation being present",
			e.Method, e.Endpoint, ext, joinStatuses(e.Statuses))
	case VerdictUploadInconclusive:
		return fmt.Sprintf("%s %s: no 2xx serve and not only 4xx refusals for this upload (%s, statuses %s) — cannot be judged from the recording alone",
			e.Method, e.Endpoint, ext, joinStatuses(e.Statuses))
	default:
		return fmt.Sprintf("%s %s: upload shape (%s, statuses %s) could not be judged from the recording",
			e.Method, e.Endpoint, ext, joinStatuses(e.Statuses))
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// candidate is one upload shape extracted from a single
// exchange: an extension and whether the filename it came
// from carried a traversal or absolute path. The filename
// itself is discarded here and never travels further.
type candidate struct {
	extension string
	traversal bool
}

// Analyze inventories upload-shaped traffic in the
// recordings, loudest verdict first, then endpoint, method
// and extension order.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry           Entry
		identities      map[string]bool
		statuses        map[int]bool
		served          bool // any 2xx
		traversalServed bool // traversal filename answered 2xx
	}
	groups := map[string]*entryAgg{}
	for _, ex := range exchanges {
		parsed, candidates, ok := parseUploadExchange(ex)
		if !ok {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		endpoint := endpointTemplate(parsed)
		for _, cand := range candidates {
			key := method + "\x00" + endpoint + "\x00" + cand.extension
			agg, ok := groups[key]
			if !ok {
				agg = &entryAgg{
					entry:      Entry{Method: method, Endpoint: endpoint, Extension: cand.extension},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
				}
				groups[key] = agg
			}
			agg.entry.Hits++
			if label := strings.TrimSpace(ex.IdentityLabel); label != "" {
				agg.identities[label] = true
			}
			agg.statuses[ex.Status] = true
			if ex.Status >= 200 && ex.Status <= 299 {
				agg.served = true
				if cand.traversal {
					agg.traversalServed = true
				}
			}
		}
	}
	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.Statuses = sortedStatuses(agg.statuses)
		switch {
		case agg.served && executableExtensions[entry.Extension]:
			entry.Verdict = VerdictExecutableUploadServed
		case agg.served && entry.Extension == "svg":
			entry.Verdict = VerdictSVGUploadServed
		case agg.traversalServed:
			entry.Verdict = VerdictTraversalFilenameServed
		case agg.served:
			entry.Verdict = VerdictUploadServed
		case onlyRefused(entry.Statuses):
			entry.Verdict = VerdictUploadRefused
		default:
			entry.Verdict = VerdictUploadInconclusive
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
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].Extension < out[j].Extension
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictExecutableUploadServed:
		return 0
	case VerdictSVGUploadServed:
		return 1
	case VerdictTraversalFilenameServed:
		return 2
	case VerdictUploadServed:
		return 3
	case VerdictUploadInconclusive:
		return 4
	default: // VerdictUploadRefused
		return 5
	}
}

// onlyRefused reports whether every status is a 4xx.
func onlyRefused(statuses []int) bool {
	if len(statuses) == 0 {
		return false
	}
	for _, status := range statuses {
		if status < 400 || status > 499 {
			return false
		}
	}
	return true
}

// parseUploadExchange reports whether a recorded exchange
// is upload-shaped, returning its parsed URL and the upload
// candidates it carries. Only mutating methods count: a GET
// of /media/photo.jpg is a download and a GET of /upload is
// a form page, neither is an upload. Everything else —
// other schemes, relative or malformed URLs, ordinary REST
// traffic with no filename and no upload-ish path — is
// ignored.
func parseUploadExchange(ex models.Exchange) (*url.URL, []candidate, bool) {
	switch strings.ToUpper(strings.TrimSpace(ex.Method)) {
	case "POST", "PUT", "PATCH":
	default:
		return nil, nil, false
	}
	parsed, err := url.Parse(ex.URL)
	if err != nil || parsed.Host == "" {
		return nil, nil, false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return nil, nil, false
	}

	// Filenames from the body, deduplicated by extension so
	// one exchange carrying the same file twice is one hit,
	// while two different files in one multipart body are
	// one hit on each extension's entry.
	byExtension := map[string]bool{} // extension -> traversal seen
	for _, name := range multipartFilenames(ex.RequestBody) {
		ext := extensionOf(name)
		byExtension[ext] = byExtension[ext] || isTraversalFilename(name)
	}
	for _, name := range jsonFilenames(ex.RequestBody) {
		ext := extensionOf(name)
		byExtension[ext] = byExtension[ext] || isTraversalFilename(name)
	}
	if len(byExtension) > 0 {
		candidates := make([]candidate, 0, len(byExtension))
		for ext, traversal := range byExtension {
			candidates = append(candidates, candidate{extension: ext, traversal: traversal})
		}
		sort.Slice(candidates, func(i, j int) bool {
			return candidates[i].extension < candidates[j].extension
		})
		return parsed, candidates, true
	}

	// No filename recorded: an upload-ish path alone is
	// still surface. The extension, if any, comes from a
	// file-like final segment (PUT /media/shell.php).
	if pathSuggestsUpload(parsed.Path) {
		return parsed, []candidate{{extension: extensionOf(lastSegment(parsed.Path))}}, true
	}
	return nil, nil, false
}

// multipartFilenames extracts the values of filename=
// markers from a request body. An RFC 5987 value
// (UTF-8”shell.php) has its charset prefix stripped. The
// values are used only to derive extension and traversal
// shape; they are never stored on an entry.
func multipartFilenames(body string) []string {
	var names []string
	for _, match := range multipartFilenameRe.FindAllStringSubmatch(body, -1) {
		name := match[1]
		if name == "" {
			name = match[2]
		}
		if name == "" {
			name = match[3]
		}
		if idx := strings.Index(name, "''"); idx >= 0 {
			name = name[idx+2:]
		}
		if strings.TrimSpace(name) != "" {
			names = append(names, name)
		}
	}
	return names
}

// jsonFilenames extracts string values of filename-shaped
// JSON fields at any nesting depth. A value counts when it
// carries a file extension — so {"avatar": "alice"} is not
// an upload — or when it is traversal-shaped, so a
// "../../etc/passwd" filename is not lost for lacking one.
func jsonFilenames(body string) []string {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return nil
	}
	var decoded any
	if err := json.Unmarshal([]byte(trimmed), &decoded); err != nil {
		return nil
	}
	var names []string
	var walk func(value any)
	walk = func(value any) {
		switch node := value.(type) {
		case map[string]any:
			for key, child := range node {
				if jsonFilenameFields[normaliseField(key)] {
					switch v := child.(type) {
					case string:
						if extensionOf(v) != "" || isTraversalFilename(v) {
							names = append(names, v)
						}
					case []any:
						for _, item := range v {
							if name, ok := item.(string); ok &&
								(extensionOf(name) != "" || isTraversalFilename(name)) {
								names = append(names, name)
							}
						}
					}
				}
				walk(child)
			}
		case []any:
			for _, child := range node {
				walk(child)
			}
		}
	}
	walk(decoded)
	return names
}

// extensionOf returns the lowercased extension (no dot) of
// a filename or file-like path segment, or "" when there is
// none. Query and fragment suffixes, percent-encoding and
// trailing dots/spaces (the Windows "shell.php." spelling)
// are normalised away; an all-digit suffix is a version or
// a number, not an extension.
func extensionOf(name string) string {
	name = strings.TrimSpace(decodeRepeatedly(name))
	if idx := strings.IndexByte(name, 0); idx >= 0 {
		name = name[:idx]
	}
	if idx := strings.Index(name, "::$DATA"); idx >= 0 {
		name = name[:idx]
	}
	if idx := strings.Index(name, ";"); idx >= 0 {
		name = name[:idx]
	}
	if idx := strings.IndexAny(name, "?#"); idx >= 0 {
		name = name[:idx]
	}
	if idx := strings.LastIndexAny(name, `/\`); idx >= 0 {
		base := name[idx+1:]
		if strings.HasPrefix(base, ".") && idx > 0 {
			name = name[:idx]
			if j := strings.LastIndexAny(name, `/\`); j >= 0 {
				name = name[j+1:]
			}
		} else {
			name = base
		}
	}
	name = strings.TrimRight(name, ". ")
	dot := strings.LastIndex(name, ".")
	if dot < 0 || dot == len(name)-1 {
		return ""
	}
	ext := strings.ToLower(name[dot+1:])
	if len(ext) > 10 {
		return ""
	}
	hasLetter := false
	for _, r := range ext {
		switch {
		case r >= 'a' && r <= 'z':
			hasLetter = true
		case r >= '0' && r <= '9':
		default:
			return ""
		}
	}
	if !hasLetter {
		return ""
	}
	return ext
}

// isTraversalFilename reports whether a filename contains
// a ../ or ..\ step (percent-encoded forms included, via
// repeated decoding) or is an absolute path: /…, \…,
// \\server\share or a Windows drive path.
func isTraversalFilename(name string) bool {
	decoded := strings.TrimSpace(decodeRepeatedly(name))
	decoded = strings.ReplaceAll(decoded, "\xc0\xaf", "/")
	decoded = strings.ReplaceAll(decoded, "\xc0\x9c", `\`)
	if strings.Contains(decoded, "../") || strings.Contains(decoded, `..\`) ||
		strings.Contains(decoded, "..;/") || strings.Contains(decoded, `..;\`) ||
		strings.HasSuffix(decoded, "/..") || strings.HasSuffix(decoded, `\..`) ||
		decoded == ".." {
		return true
	}
	return strings.HasPrefix(decoded, "/") ||
		strings.HasPrefix(decoded, `\`) ||
		strings.HasPrefix(decoded, "~/") ||
		(len(decoded) >= 2 && decoded[1] == ':' &&
			((decoded[0] >= 'a' && decoded[0] <= 'z') || (decoded[0] >= 'A' && decoded[0] <= 'Z'))) ||
		driveRe.MatchString(decoded)
}

// decodeRepeatedly percent-decodes up to three times, so
// double-encoded traversal (%252e%252e%252f) is seen for
// what it is. A malformed escape stops decoding and the
// last good form is used.
func decodeRepeatedly(value string) string {
	for i := 0; i < 3; i++ {
		decoded, err := url.PathUnescape(value)
		if err != nil || decoded == value {
			break
		}
		value = decoded
	}
	return value
}

// pathSuggestsUpload reports whether any path segment has
// an upload-ish token.
func pathSuggestsUpload(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		for _, token := range segmentTokens(seg) {
			if uploadSegments[token] {
				return true
			}
		}
	}
	return false
}

// segmentTokens splits a path segment into lowercased
// tokens on non-alphanumerics and camelCase transitions:
// "file-upload" -> file, upload; "uploadFile" -> upload,
// file; "important" stays one token and matches nothing.
func segmentTokens(segment string) []string {
	var tokens []string
	var current []rune
	flush := func() {
		if len(current) > 0 {
			tokens = append(tokens, strings.ToLower(string(current)))
			current = nil
		}
	}
	var prev rune
	for _, r := range segment {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !isAlnum {
			flush()
			prev = 0
			continue
		}
		if len(current) > 0 && prev >= 'a' && prev <= 'z' && r >= 'A' && r <= 'Z' {
			flush()
		}
		current = append(current, r)
		prev = r
	}
	flush()
	return tokens
}

func lastSegment(path string) string {
	segments := strings.Split(path, "/")
	for i := len(segments) - 1; i >= 0; i-- {
		if segments[i] != "" {
			return segments[i]
		}
	}
	return ""
}

// endpointTemplate renders scheme://host/path with numeric
// and UUID segments folded to {id} and file-like segments
// folded to {file}, so a filename carried in the URL path
// cannot land in an entry either. The query string,
// fragment and any userinfo are stripped; scheme and host
// are lowercased and a trailing slash is dropped so
// spellings of one endpoint group together.
func endpointTemplate(parsed *url.URL) string {
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		seg = strings.ToLower(seg)
		switch {
		case numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
			objectIDRe.MatchString(seg) || shortIDSegment(seg):
			segments = append(segments, "{id}")
		case !versionRe.MatchString(seg) && extensionOf(seg) != "":
			segments = append(segments, "{file}")
		default:
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return strings.ToLower(parsed.Scheme) + "://" +
		normaliseHost(parsed.Host) + "/" + strings.Join(segments, "/")
}

func normaliseHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host, "]") {
		if port := host[i+1:]; port == "80" || port == "443" {
			host = host[:i]
		}
	}
	return strings.TrimSuffix(host, ".")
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
	if strings.HasPrefix(seg, "-") || strings.ContainsAny(seg, "_") && hasLetter {
		return true
	}
	return hasLetter && len(seg) >= 5 && extensionOf(seg) == ""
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
