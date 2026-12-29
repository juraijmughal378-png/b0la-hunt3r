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
//   - XML elements named filename, file_name, avatar or
//     document (namespaces and CDATA included) whose text
//     carries a file extension — the XML upload APIs;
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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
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
	multipartFilenameRe = regexp.MustCompile(`(?i)filename(?:\*(\d+)\*?|\*)?\s*=\s*(?:"([^"]*)"|'([^']*)'|([^;\s\r\n&]+))`)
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
	// Server config/credential files: uploading one into a
	// web root reconfigures the server or exposes hashes.
	"htaccess": true, "htpasswd": true,
	// .env / web.config class (wave 6): secrets and IIS
	// configuration riding an upload into a served tree.
	"env": true, "config": true,
	// Deployable archives and further server-handler
	// spellings (wave 32).
	"war": true, "jar": true, "ear": true, "jhtml": true,
	"shtm": true, "asa": true, "cer": true, "cfml": true,
	"pht": true, "fcgi": true,
	// Further server-handler and runnable spellings
	// (2026-12-23 adversarial review): ASP.NET
	// application/control/Razor handlers, JSP fragments,
	// ERB templates and Windows runnable scripts.
	"asax": true, "ascx": true, "cshtml": true,
	"vbhtml": true, "jspf": true, "jsw": true,
	"erb": true, "hta": true, "cmd": true, "ps1": true,
	"vbs": true,
	// Runnable installers/scripts, macro-enabled Office
	// formats, shortcuts and further handler spellings
	// (review 2026-12-28).
	"msi": true, "com": true, "scr": true, "pif": true,
	"cpl": true, "msc": true, "msp": true, "jse": true,
	"vbe": true, "wsf": true, "wsh": true, "lnk": true,
	"url": true, "scf": true, "docm": true, "xlsm": true,
	"pptm": true, "dotm": true, "xltm": true, "bash": true,
	"zsh": true, "ksh": true, "wsgi": true, "rhtml": true,
	"mht": true, "mhtml": true, "xht": true, "stm": true,
	"htx": true, "apk": true, "dmg": true, "pkg": true,
	"deb": true, "rpm": true,
	// Plugin payloads, macro add-ins and script modules
	// (review 2026-12-28b).
	"swf": true, "xap": true, "psm1": true, "reg": true,
	"inf": true, "gadget": true, "application": true,
	"xbap": true, "xlam": true, "ppam": true,
	"sldm": true, "potm": true,
}

// knownBenignExtensions are final extensions a server
// recognises as a non-executable type. An executable
// component before one of these (shell.php.png) is judged
// by the final extension; before anything else
// (shell.php.zzzunknown, shell.php.123) Apache-style
// handler fallback can still route it to the executable
// handler (wave 41).
var knownBenignExtensions = map[string]bool{
	"png": true, "jpg": true, "jpeg": true, "gif": true,
	"webp": true, "bmp": true, "ico": true, "tif": true,
	"tiff": true, "svg": true, "txt": true, "md": true,
	"pdf": true, "zip": true, "gz": true, "tar": true,
	"bz2": true, "xz": true, "7z": true, "rar": true,
	"mp4": true, "mp3": true, "wav": true, "ogg": true,
	"webm": true, "mov": true, "avi": true, "doc": true,
	"docx": true, "xls": true, "xlsx": true, "ppt": true,
	"pptx": true, "csv": true, "json": true, "xml": true,
	"log": true, "bin": true, "dat": true, "bak": true,
	"tmp": true,
	// Further handler-known types: shell.php.js is routed
	// to the JS handler, not the PHP one (wave 32).
	"js": true, "css": true, "map": true, "avif": true,
	"heic": true, "heif": true, "mkv": true, "flac": true,
	"opus": true, "woff": true, "woff2": true, "ttf": true,
	"otf": true, "eot": true, "wasm": true, "mpg": true,
	"mpeg": true, "epub": true, "ics": true, "vcf": true,
}

// uploadSegments are the path-segment tokens that suggest
// an upload endpoint. Matching is per token (segments are
// split on non-alphanumerics and camelCase transitions),
// so /important does not match "import" and /mediator does
// not match "media", while /file-upload, /uploadFile and
// /uploads do match.
var uploadSegments = map[string]bool{
	"upload": true, "uploads": true,
	// Lowercase compounds tokenisation cannot split
	// (wave 6): /fileupload, /uploadfile, /uploader.
	"fileupload": true, "uploadfile": true,
	"uploader": true, "uploaders": true,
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
	// Framework spellings (wave 32): multer's
	// originalname, originalFilename, filepath.
	"originalname": true, "originalfilename": true,
	"uploadfilename": true, "filepath": true,
}

func normaliseField(name string) string {
	// PHP array spelling filename[]=… is the same field
	// (wave 6).
	name = strings.TrimSuffix(strings.TrimSpace(name), "[]")
	lowered := strings.ToLower(foldDisguisedLetters(foldDisguised(name)))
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
// a filename. Hand-built entries are scrubbed the same way
// Analyze scrubs recorded ones (wave 6): a secret-shaped
// method, endpoint, extension or identity never prints
// verbatim.
func (e Entry) Detail() string {
	method, endpoint := displayMethod(e.Method), displayEndpoint(e.Endpoint)
	identities := strings.Join(displayIdentities(e.Identities), ", ")
	ext := "no recorded extension"
	if e.Extension != "" {
		ext = "." + displayExtension(e.Extension)
	}
	// A verdict the extension/statuses contradict is
	// not repeated as fact (review 2026-12-26).
	verdict := e.Verdict
	extLower := strings.ToLower(strings.TrimSpace(e.Extension))
	served := false
	for _, status := range e.Statuses {
		if status >= 200 && status <= 299 {
			served = true
		}
	}
	switch {
	case verdict == VerdictExecutableUploadServed &&
		!executableExtensions[extLower]:
		verdict = VerdictUploadServed
	case verdict == VerdictSVGUploadServed && extLower != "svg":
		verdict = VerdictUploadServed
	}
	if len(e.Statuses) > 0 && !served {
		switch verdict {
		case VerdictExecutableUploadServed, VerdictSVGUploadServed,
			VerdictTraversalFilenameServed, VerdictUploadServed:
			verdict = VerdictUploadInconclusive
		}
	}
	if verdict == VerdictUploadRefused && !onlyRefused(e.Statuses) {
		verdict = VerdictUploadInconclusive
	}
	switch verdict {
	case VerdictExecutableUploadServed:
		return fmt.Sprintf("%s %s: executable-extension upload (%s) answered 2xx (%d hit(s), identities %s) — signal only: a 2xx does not prove the file was stored under that name, is retrievable or executes, so confirm live; fix if confirmed: allowlist extensions and content types, store outside the web root under a server-generated name, and disable script execution in the upload location",
			method, endpoint, ext, clampHits(e.Hits), identities)
	case VerdictSVGUploadServed:
		return fmt.Sprintf("%s %s: .svg upload answered 2xx (%d hit(s), identities %s) — signal only: confirm whether it is served inline from the application origin, where script inside an SVG is stored XSS; fix if confirmed: sanitise SVGs, or serve them as attachments / with a sandboxing Content-Security-Policy from a separate origin",
			method, endpoint, clampHits(e.Hits), identities)
	case VerdictTraversalFilenameServed:
		return fmt.Sprintf("%s %s: upload whose filename contained a traversal or absolute path (%s) answered 2xx (%d hit(s), identities %s) — signal only: the server may have stripped the path, so confirm the stored location live; fix if confirmed: reduce every filename to its basename, allowlist the extension, and store under a server-generated name inside the upload directory",
			method, endpoint, ext, clampHits(e.Hits), identities)
	case VerdictUploadServed:
		return fmt.Sprintf("%s %s: upload (%s) answered 2xx (%d hit(s), identities %s) — inventoried for coverage; check the extension/content-type allowlist and where the file is stored and served from",
			method, endpoint, ext, clampHits(e.Hits), identities)
	case VerdictUploadRefused:
		return fmt.Sprintf("%s %s: every recorded upload attempt (%s) was refused (%s) — consistent with validation being present",
			method, endpoint, ext, joinStatuses(dedupeStatuses(e.Statuses)))
	case VerdictUploadInconclusive:
		return fmt.Sprintf("%s %s: no 2xx serve and not only 4xx refusals for this upload (%s, statuses %s) — cannot be judged from the recording alone",
			method, endpoint, ext, joinStatuses(dedupeStatuses(e.Statuses)))
	default:
		return fmt.Sprintf("%s %s: upload shape (%s, statuses %s) could not be judged from the recording",
			method, endpoint, ext, joinStatuses(dedupeStatuses(e.Statuses)))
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
	// executable marks a handler-fallback shape: an
	// executable component before an unrecognised final
	// extension (shell.php.zzzunknown).
	executable bool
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
		execServed      bool // handler-fallback shape answered 2xx
	}
	groups := map[string]*entryAgg{}
	for _, ex := range exchanges {
		parsed, candidates, ok := parseUploadExchange(ex)
		if !ok {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(
			foldDisguisedLetters(foldDisguised(ex.Method))))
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
			if label := cleanIdentity(ex.IdentityLabel); label != "" {
				agg.identities[label] = true
			}
			agg.statuses[ex.Status] = true
			if ex.Status >= 200 && ex.Status <= 299 {
				agg.served = true
				if cand.traversal {
					agg.traversalServed = true
				}
				if cand.executable {
					agg.execServed = true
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
		case agg.served && (executableExtensions[entry.Extension] || agg.execServed):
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
	switch strings.ToUpper(strings.TrimSpace(
		foldDisguisedLetters(foldDisguised(ex.Method)))) {
	case "POST", "PUT", "PATCH":
	default:
		return nil, nil, false
	}
	parsed, err := parseRecordedURL(ex.URL)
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
	byExtension := map[string]*candidate{}
	addName := func(name string) {
		ext := extensionOf(name)
		cand, ok := byExtension[ext]
		if !ok {
			cand = &candidate{extension: ext}
			byExtension[ext] = cand
		}
		cand.traversal = cand.traversal || isTraversalFilename(name)
		cand.executable = cand.executable || hasExecutableComponent(name)
	}
	for _, name := range multipartFilenames(ex.RequestBody) {
		addName(name)
	}
	for _, name := range jsonFilenames(ex.RequestBody) {
		addName(name)
	}
	for _, name := range formFilenames(ex.RequestBody) {
		addName(name)
	}
	for _, name := range xmlFilenames(ex.RequestBody) {
		addName(name)
	}
	// A filename carried in the query string
	// (POST /upload?filename=shell.php) is the same shape.
	if values, err := url.ParseQuery(strings.ReplaceAll(parsed.RawQuery, ";", "&")); err == nil {
		for key, list := range values {
			if !jsonFilenameFields[normaliseField(key)] {
				continue
			}
			for _, value := range list {
				if extensionOf(value) != "" || isTraversalFilename(value) {
					addName(value)
				}
			}
		}
	}
	if len(byExtension) > 0 {
		candidates := make([]candidate, 0, len(byExtension))
		for _, cand := range byExtension {
			candidates = append(candidates, *cand)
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
		last := lastSegment(parsed.Path)
		return parsed, []candidate{{
			extension:  extensionOf(last),
			executable: hasExecutableComponent(last),
		}}, true
	}
	return nil, nil, false
}

// multipartFilenames extracts the values of filename=
// markers from a request body. An RFC 5987 value
// (UTF-8”shell.php) has its charset prefix stripped. The
// values are used only to derive extension and traversal
// shape; they are never stored on an entry.
func multipartFilenames(body string) []string {
	// A disguised filename marker (fullwidth, math-bold,
	// homoglyph) names the same multipart part (review
	// 2026-12-26).
	body = foldDisguisedLetters(foldDisguised(body))
	var names []string
	// RFC 2231 continuations (filename*0="shell.";
	// filename*1="php") are one filename split across
	// parameters; joined in index order (wave 32).
	parts := map[int]string{}
	for _, loc := range multipartFilenameRe.FindAllStringSubmatchIndex(body, -1) {
		// A field whose name merely ends in "filename"
		// (xfilename=, data-filename=) is not a multipart
		// filename part (wave 41).
		if loc[0] > 0 {
			prev := body[loc[0]-1]
			if prev == '_' || prev == '-' ||
				(prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') ||
				(prev >= '0' && prev <= '9') {
				continue
			}
		}
		match := make([]string, 5)
		for i := 0; i < 5; i++ {
			if loc[2*i] >= 0 {
				match[i] = body[loc[2*i]:loc[2*i+1]]
			}
		}
		name := match[2]
		if name == "" {
			name = match[3]
		}
		if name == "" {
			name = match[4]
		}
		if idx := strings.Index(name, "''"); idx >= 0 {
			name = name[idx+2:]
		}
		if match[1] != "" {
			if n, err := strconv.Atoi(match[1]); err == nil {
				parts[n] = name
				continue
			}
		}
		if strings.TrimSpace(name) != "" {
			names = append(names, name)
		}
	}
	if len(parts) > 0 {
		indexes := make([]int, 0, len(parts))
		for n := range parts {
			indexes = append(indexes, n)
		}
		sort.Ints(indexes)
		var joined strings.Builder
		for _, n := range indexes {
			joined.WriteString(parts[n])
		}
		if strings.TrimSpace(joined.String()) != "" {
			names = append(names, joined.String())
		}
	}
	return names
}

// formFilenames extracts filename-shaped fields from a
// urlencoded request body (filename=shell.php&…), the
// non-multipart form spelling of the same shape
// (wave 32). Multipart and JSON bodies are left to their
// own extractors.
func formFilenames(body string) []string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || strings.HasPrefix(trimmed, "{") ||
		strings.HasPrefix(trimmed, "[") ||
		strings.Contains(strings.ToLower(trimmed), "content-disposition") ||
		// A quoted filename="…" is the multipart spelling,
		// already read by multipartFilenames; reading it
		// again as a form field double-counts the upload
		// under a second, extension-less entry (2026-12-23).
		strings.Contains(strings.ToLower(trimmed), `filename="`) ||
		strings.Contains(strings.ToLower(trimmed), "filename='") {
		return nil
	}
	values, err := url.ParseQuery(strings.ReplaceAll(trimmed, ";", "&"))
	if err != nil {
		return nil
	}
	var names []string
	for key, list := range values {
		if !jsonFilenameFields[normaliseField(key)] {
			continue
		}
		for _, value := range list {
			if extensionOf(value) != "" || isTraversalFilename(value) {
				names = append(names, value)
			}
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
	trimmed := strings.TrimPrefix(strings.TrimSpace(body), "\ufeff")
	trimmed = strings.TrimSpace(trimmed)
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

// xmlFilenameRe matches an element open tag plus its text
// or CDATA content: <ns:filename a="b">shell.php</...> and
// <filename><![CDATA[shell.php]]></...>. The field name is
// judged after the match, so only filename-shaped elements
// count.
var xmlFilenameRe = regexp.MustCompile(
	`(?is)<(?:[A-Za-z_][\w.-]*:)?([A-Za-z_][\w.-]*)((?:\s[^>]*)?)>(?:<!\[CDATA\[(.*?)\]\]>|([^<]*))`)

// xmlFilenames extracts the text of filename-shaped XML
// elements (2026-12-29): an XML upload API carries the
// client-supplied filename as element text, the same shape
// the JSON field extractor inventories. A value counts
// under the same gate as JSON — it carries a file
// extension or is traversal-shaped — so a <filename>alice
// element is not an upload. Attribute spellings
// (filename="...") are already read by multipartFilenames.
func xmlFilenames(body string) []string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(
		strings.TrimSpace(body), "\ufeff"))
	if !strings.HasPrefix(trimmed, "<") {
		return nil
	}
	var names []string
	for _, m := range xmlFilenameRe.FindAllStringSubmatch(trimmed, -1) {
		if !jsonFilenameFields[normaliseField(m[1])] {
			continue
		}
		if strings.HasSuffix(strings.TrimSpace(m[2]), "/") {
			continue // self-closing element carries no text
		}
		value := m[3]
		if value == "" {
			value = html.UnescapeString(m[4])
		}
		value = strings.TrimSpace(value)
		if extensionOf(value) != "" || isTraversalFilename(value) {
			names = append(names, value)
		}
	}
	return names
}

// hasExecutableComponent reports the Apache handler-
// fallback shape: an executable extension component before
// a final component that is neither executable itself nor
// a known benign type (shell.php.zzzunknown, shell.php.123).
func hasExecutableComponent(name string) bool {
	base := strings.TrimSpace(foldDisguised(decodeRepeatedly(name)))
	if idx := strings.IndexByte(base, 0); idx >= 0 {
		base = base[:idx]
	}
	base = strings.TrimRight(base, `/\. :`)
	if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
		base = base[idx+1:]
	}
	// .user.ini is PHP's per-directory config file, the
	// .htaccess/web.config class (2026-12-29b); a plain
	// .ini name is not.
	if strings.ToLower(base) == ".user.ini" {
		return true
	}
	parts := strings.Split(strings.ToLower(base), ".")
	if len(parts) < 3 {
		return false
	}
	final := parts[len(parts)-1]
	if executableExtensions[final] || knownBenignExtensions[final] {
		return false
	}
	for _, part := range parts[1 : len(parts)-1] {
		if executableExtensions[part] {
			return true
		}
	}
	return false
}

// extensionOf returns the lowercased extension (no dot) of
// a filename or file-like path segment, or "" when there is
// none. Query and fragment suffixes, percent-encoding and
// trailing dots/spaces (the Windows "shell.php." spelling)
// are normalised away; an all-digit suffix is a version or
// a number, not an extension.
func extensionOf(name string) string {
	// Fullwidth/homoglyph/format-padded spellings
	// (shell\uff0e\uff50\uff48\uff50, shell.p\u04bbp,
	// shell.php\u200b) name the same file to a
	// normalising server (2026-12-25).
	name = strings.TrimSpace(foldDisguised(decodeRepeatedly(name)))
	if idx := strings.IndexByte(name, 0); idx >= 0 {
		name = name[:idx]
	}
	// NTFS alternate data stream spellings, any case:
	// shell.php::$data and shell.php:$DATA both name the
	// shell.php stream (wave 41).
	if idx := strings.Index(strings.ToLower(name), ":$"); idx >= 0 {
		name = strings.TrimRight(name[:idx], ":")
	}
	if idx := strings.Index(name, ";"); idx >= 0 {
		name = name[:idx]
	}
	if idx := strings.IndexAny(name, "?#"); idx >= 0 {
		name = name[:idx]
	}
	// Trailing separators (shell.php/, shell.php//) do not
	// change the file the name denotes (wave 41).
	name = strings.TrimRight(name, `/\`)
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
	// NTFS named stream (shell.php:evil) names the
	// shell.php file; a colon before any dot is a drive
	// spelling (C:evil.png), not a stream (wave 32).
	if idx := strings.Index(name, ":"); idx > 0 &&
		strings.Contains(name[:idx], ".") {
		name = name[:idx]
	}
	name = strings.TrimRight(name, ". :")
	dot := strings.LastIndex(name, ".")
	if dot < 0 || dot == len(name)-1 {
		return ""
	}
	ext := strings.ToLower(name[dot+1:])
	if len(ext) > 10 && !executableExtensions[ext] {
		// .application (ClickOnce) is a known runnable
		// extension past the length cap (review
		// 2026-12-28b); unknown long suffixes stay "".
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
	// A control byte wedged between ".." and its
	// separator (..%00/, ..%0d/) is stripped by some
	// stacks before path resolution (2026-12-23).
	// Byte-wise, so overlong UTF-8 sequences the
	// replacements below read are not mangled first.
	var kept strings.Builder
	kept.Grow(len(decoded))
	for i := 0; i < len(decoded); i++ {
		if decoded[i] >= 0x20 && decoded[i] != 0x7f {
			kept.WriteByte(decoded[i])
		}
	}
	decoded = kept.String()
	decoded = strings.ReplaceAll(decoded, "\xc0\xaf", "/")
	decoded = strings.ReplaceAll(decoded, "\xc0\x9c", `\`)
	// Further overlong UTF-8 spellings (wave 32):
	// %c1%9c is a backslash and %c0%ae a dot to a
	// decoder that does not reject overlong forms.
	decoded = strings.ReplaceAll(decoded, "\xc1\x9c", `\`)
	decoded = strings.ReplaceAll(decoded, "\xc0\xae", ".")
	// Fullwidth and unicode slash spellings some servers
	// normalise to separators (wave 6).
	decoded = perfReplacer1.Replace(decoded)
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
		value = decodePercentU(value)
		decoded, err := url.PathUnescape(value)
		if err != nil || decoded == value {
			break
		}
		value = decoded
	}
	return value
}

// decodePercentU decodes the IIS %uXXXX spelling
// (%u002e%u002e%u002f is ../ to an IIS server, wave 6).
// Malformed sequences are left untouched.
func decodePercentU(value string) string {
	if !strings.Contains(value, "%u") && !strings.Contains(value, "%U") {
		return value
	}
	var b strings.Builder
	for i := 0; i < len(value); {
		if value[i] == '%' && i+5 < len(value) &&
			(value[i+1] == 'u' || value[i+1] == 'U') {
			if n, err := strconv.ParseInt(value[i+2:i+6], 16, 32); err == nil {
				b.WriteRune(rune(n))
				i += 6
				continue
			}
		}
		b.WriteByte(value[i])
		i++
	}
	return b.String()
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
	segment = foldDisguisedLetters(foldDisguised(segment))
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
		seg = stripControl(seg)
		if seg == "" {
			continue
		}
		seg = strings.ToLower(seg)
		switch {
		case containsSecretShape(seg):
			// A credential-prefixed segment (ghp_…,
			// sk-…) is short enough to slip past the
			// token fold; it never prints verbatim
			// (2026-12-23).
			segments = append(segments, "{redacted}")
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
		normaliseHost(parsed.Scheme, parsed.Host) + "/" + strings.Join(segments, "/")
}

// normaliseHost lowercases the host, drops trailing dots,
// folds a token/secret-shaped label (a credential riding
// in a subdomain) to "{redacted}", numeric-normalises a
// leading-zero port and drops the port only when it is
// the scheme's default: https://host:80 is a distinct
// origin from https://host (wave 41; label/port wave 6).
func normaliseHost(scheme, host string) string {
	host = strings.ToLower(strings.TrimSpace(stripControl(host)))
	port := ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		host, port = h, p
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	host = strings.TrimRight(host, ".")
	if ip := parseLooseIPv4(host); ip != nil {
		host = ip.String()
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else if ip4 := ip.To4(); ip4 != nil {
			host = ip4.String()
		} else {
			host = "[" + ip.String() + "]"
		}
	} else {
		// Punycode and unicode spellings of one host
		// group together (review 2026-12-26).
		host = decodePunycodeHosts(host)
		labels := strings.Split(host, ".")
		for i, label := range labels {
			judged := label
			if decoded, err := url.PathUnescape(label); err == nil {
				judged = decoded
			}
			if label != "{redacted}" &&
				(containsSecretShape(judged) || models.IsTokenPathSegment(judged) ||
					(len(judged) >= 16 && models.FoldPathSegment(judged) != judged)) {
				labels[i] = "{redacted}"
			}
		}
		host = strings.Join(labels, ".")
	}
	if port != "" {
		if !isAllDigits(port) {
			port = "{redacted}"
		} else {
			port = strings.TrimLeft(port, "0")
			if port == "" {
				port = "0"
			}
			if (strings.EqualFold(scheme, "http") && port == "80") ||
				(strings.EqualFold(scheme, "https") && port == "443") {
				port = ""
			}
		}
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled (signedurl house rule,
// wave 6).
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
	"whsec_", "npm_", "hf_", "glpat-", "pypi-",
	"dop_v1_", "shpat_", "xoxe-",
}

func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, prefix := range []string{"akia", "asia", "aiza"} {
		for i := strings.Index(lowered, prefix); i >= 0; {
			rest := s[i+len(prefix):]
			run := 0
			for run < len(rest) && isAlnumByte(rest[run]) {
				run++
			}
			if len(prefix)+run >= 16 {
				return true
			}
			next := strings.Index(lowered[i+1:], prefix)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\|,;@`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isAlnumByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func redactedWithHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "{redacted}~" + hex.EncodeToString(sum[:4])
}

// displayMethod scrubs a method for Detail: letters,
// digits and hyphen only, credential-shaped or over-long
// methods redact whole.
func displayMethod(raw string) string {
	if raw == "{redacted}" {
		return raw
	}
	if containsSecretShape(raw) {
		return "{redacted}"
	}
	fields := strings.Fields(foldFullwidth(stripControl(raw)))
	if len(fields) == 0 {
		return ""
	}
	method := strings.Map(func(r rune) rune {
		r = unicode.ToUpper(r)
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return -1
	}, fields[0])
	if len(method) > 16 {
		return "{redacted}"
	}
	return method
}

// displayExtension scrubs an extension for Detail: the
// shape extensionOf produces (short alphanumeric) only.
func displayExtension(ext string) string {
	ext = strings.ToLower(strings.TrimSpace(stripControl(ext)))
	if ext == "" || (len(ext) > 10 && !executableExtensions[ext]) || containsSecretShape(ext) {
		return "{redacted}"
	}
	for _, r := range ext {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return "{redacted}"
		}
	}
	return ext
}

// displayEndpoint scrubs an endpoint for Detail: scheme
// validated, userinfo/query/fragment stripped, host
// labels and path segments folded as Analyze folds them.
func displayEndpoint(endpoint string) string {
	endpoint = strings.TrimSpace(stripControl(endpoint))
	if endpoint == "{redacted}" {
		return endpoint
	}
	scheme, rest, found := strings.Cut(endpoint, "://")
	if !found {
		if containsSecretShape(endpoint) {
			return "{redacted}"
		}
		return endpoint
	}
	scheme = strings.ToLower(scheme)
	if scheme == "" || containsSecretShape(scheme) {
		return "{redacted}"
	}
	for i, r := range scheme {
		ok := (r >= 'a' && r <= 'z') || (i > 0 && ((r >= '0' && r <= '9') || r == '+' || r == '-' || r == '.'))
		if !ok {
			return "{redacted}"
		}
	}
	host, path, _ := strings.Cut(rest, "/")
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	out := scheme + "://" + normaliseHost(scheme, host)
	if path != "" {
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		segments := []string{}
		for _, seg := range strings.Split(path, "/") {
			if seg == "" {
				continue
			}
			seg = strings.ToLower(seg)
			if seg == "{id}" || seg == "{file}" || seg == "{redacted}" {
				segments = append(segments, seg)
			} else if containsSecretShape(seg) {
				segments = append(segments, "{redacted}")
			} else if extensionOf(seg) != "" {
				segments = append(segments, "{file}")
			} else {
				segments = append(segments, models.FoldPathSegment(seg))
			}
		}
		if len(segments) > 0 {
			out += "/" + strings.Join(segments, "/")
		}
	}
	return out
}

func displayIdentities(identities []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, identity := range identities {
		cleaned := cleanIdentity(identity)
		if cleaned == "" || seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		out = append(out, cleaned)
	}
	return out
}

// stripControl removes control characters so a smuggled
// %0a cannot forge report lines via an endpoint segment.
func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) ||
			(r >= 0xfe00 && r <= 0xfe0f) || r == 0x034f {
			return -1
		}
		return r
	}, s)
}

// cleanIdentity normalises an identity label for grouping
// and display: padding and control/format characters never
// split one identity or forge report lines (wave 41);
// secret-shaped or over-long labels display redacted with
// a hash suffix so distinct labels stay distinct (wave 6).
func cleanIdentity(label string) string {
	if strings.HasPrefix(label, "{redacted}") {
		return label
	}
	cleaned := strings.ToLower(strings.Join(
		strings.Fields(foldDisguised(stripControl(label))), " "))
	if cleaned == "" {
		return ""
	}
	if containsSecretShape(cleaned) || utf8.RuneCountInString(cleaned) > 64 ||
		identityLeakShaped(cleaned) || isEmailShaped(cleaned) {
		return redactedWithHash(cleaned)
	}
	return cleaned
}

// isEmailShaped reports an email-address identity label:
// a name is inventoried, an address is PII and redacts
// (2026-12-23, xxe sibling rule).
func isEmailShaped(s string) bool {
	i := strings.Index(s, "@")
	return i > 0 && strings.Contains(s[i:], ".")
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

// foldDisguised folds fullwidth and homoglyph letters
// to ASCII and drops format characters, so a disguised
// field name, filename or identity judges/groups like
// the plain spelling (2026-12-25).
func foldDisguised(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || (r >= 0xfe00 && r <= 0xfe0f) {
			return -1
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		if r >= '\uff01' && r <= '\uff5e' {
			return r - 0xfee0
		}
		if r == '\u3000' {
			return ' '
		}
		if r == '\u3002' {
			// Ideographic full stop: a dot spelling
			// normalising servers fold like the
			// fullwidth full stop (2026-12-29c).
			return '.'
		}
		return r
	}, s)
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'һ': 'h',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w', 'ο': 'o', 'ρ': 'p',
}

// foldFullwidth folds fullwidth spellings to ASCII so
// identity/method variants group together (wave 32).
func foldFullwidth(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '\uff01' && r <= '\uff5e' {
			return r - 0xfee0
		}
		if r == '\u3000' {
			return ' '
		}
		return r
	}, s)
}

// parseLooseIPv4 reads inet_aton spellings browsers and
// servers accept (2130706433, 0177.0.0.1, 0x7f.1,
// 127.1) so they group with the canonical address
// (wave 32). A single small decimal label stays a
// hostname.
func parseLooseIPv4(host string) net.IP {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil
	}
	values := make([]uint64, len(parts))
	loose := len(parts) > 1
	for i, part := range parts {
		if part == "" || strings.Contains(part, "_") {
			return nil
		}
		v, err := strconv.ParseUint(part, 0, 64)
		if err != nil {
			// ParseUint base 0 rejects leading-zero
			// decimals containing 8/9; inet_aton
			// reads those as octal up to the bad
			// digit, which no canonical form needs.
			return nil
		}
		values[i] = v
		if strings.HasPrefix(strings.ToLower(part), "0x") ||
			(len(part) > 1 && part[0] == '0') {
			loose = true
		}
	}
	if !loose && values[0] <= 255 {
		return nil
	}
	for _, v := range values[:len(values)-1] {
		if v > 255 {
			return nil
		}
	}
	last := values[len(values)-1]
	if last >= uint64(1)<<(8*(5-len(values))) {
		return nil
	}
	ip := make(net.IP, 4)
	for i, v := range values[:len(values)-1] {
		ip[i] = byte(v)
	}
	for i := 3; i >= len(values)-1; i-- {
		ip[i] = byte(last)
		last >>= 8
	}
	return ip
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

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\uff0f", "/", "\u2215", "/", "\u29f8", "/",
	"\uff3c", `\`, "\u29f5", `\`)
