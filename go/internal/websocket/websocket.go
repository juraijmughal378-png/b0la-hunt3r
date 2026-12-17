// Package websocket is the WebSocket surface inventory over
// recorded traffic: the realtime channel the REST-shaped
// inventories cannot see.
//
// A WebSocket endpoint is a second path to the same data.
// The REST handler checks ownership, the socket handler
// authorises the handshake once and then trusts every
// subscribe/join/message frame on the connection — or
// checks nothing at all because the browser client "only
// ever joins its own room". Two further shapes ride along:
// credentials in the URL query string (?token=…), because
// browser WebSocket clients cannot set an Authorization
// header, and plaintext ws://, which exposes the whole
// channel — credentials included — to anyone on path.
//
// This package inventories recorded exchanges that look
// like WebSocket traffic: ws:// or wss:// URLs, http(s)
// URLs answered 101 Switching Protocols, and http(s) GETs
// whose path suggests a socket endpoint (a ws, websocket,
// socket.io, sockjs, cable or hub path segment). Entries
// are grouped by endpoint template
// (scheme://host/path, numeric and UUID path segments
// folded to {id}, query string and userinfo stripped) and
// judged, loudest first:
//
//   - plaintext_ws: ws:// to a non-loopback host.
//   - token_in_url: a credential-shaped query parameter
//     name (token, access_token, auth, jwt, session,
//     api_key, …) was present. Names only, never values.
//   - cross_identity_served: the same endpoint was served
//     (101 or 200) to two or more identities — a signal to
//     check per-identity authorisation on channels and
//     messages, never a finding: shared/public channels
//     produce exactly this shape.
//   - served: served (101 or 200) to a single identity.
//   - inconclusive: neither served nor only refused
//     (404, 426, 5xx, redirects, …).
//   - refused: every recorded attempt was refused with
//     401 or 403 — quiet, still inventoried.
//
// The verdict is the loudest signal only; the quieter ones
// stay visible on the entry (TokenParams, ServedTo,
// Statuses) so a plaintext endpoint carrying a token is
// not reduced to just "plaintext".
//
// Limit, stated plainly: models.Exchange records NO
// headers. There is no Upgrade, Connection,
// Sec-WebSocket-Key/Protocol, Origin, Cookie or
// Authorization in the recording, so this module cannot
// prove a handshake was attempted on a path-shaped http(s)
// URL, cannot check Origin validation (CSWSH), cannot see
// subprotocol authentication, and cannot tell an
// authenticated serve from an unauthenticated one. That is
// why the multi-identity verdict is cross_identity_served
// and not "unauthenticated": confirmation needs a live
// probe, and the oracle — never this inventory — decides.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated, credential values
// never recorded — the query string is stripped from the
// endpoint and only sensitive parameter names are kept.
package websocket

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
	VerdictPlaintextWS         = "plaintext_ws"
	VerdictTokenInURL          = "token_in_url"
	VerdictCrossIdentityServed = "cross_identity_served"
	VerdictServed              = "served"
	VerdictInconclusive        = "inconclusive"
	VerdictRefused             = "refused"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// socketSegments are the path segments that suggest a
// WebSocket endpoint on an http(s) URL: the conventional
// mounts for raw sockets (/ws, /websocket), Socket.IO,
// SockJS, Rails ActionCable (/cable) and SignalR (/hub,
// /hubs/<name>).
var socketSegments = map[string]bool{
	"ws": true, "websocket": true, "websockets": true,
	"socket.io": true, "sockjs": true,
	"cable": true, "hub": true, "hubs": true,
}

// assetExtensions mark static files served from under a
// socket mount (the Socket.IO client script at
// /socket.io/socket.io.js is the classic case): a GET for
// one is not socket traffic.
var assetExtensions = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true,
	".html": true, ".htm": true, ".json": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".svg": true, ".ico": true, ".woff": true, ".woff2": true,
	".ttf": true, ".txt": true,
}

// sensitiveParams are normalised query parameter names that
// carry credential material. Normalisation lowercases and
// drops "_", "-" and ".", so access_token, accessToken and
// Access-Token all land on "accesstoken". Only the name as
// sent is ever recorded, never the value.
var sensitiveParams = map[string]bool{
	"token": true, "accesstoken": true, "refreshtoken": true,
	"idtoken": true, "authtoken": true, "sessiontoken": true,
	"auth": true, "authkey": true, "authorization": true,
	"bearer": true, "jwt": true,
	"session": true, "sessionid": true,
	"apikey": true, "apisecret": true, "clientsecret": true,
	"secret": true, "password": true, "passwd": true,
	"credential": true, "credentials": true,
	"xapikey": true, "bearertoken": true, "ticket": true,
	"sig": true, "signature": true,
}

func normaliseParam(name string) string {
	// access_token, accessToken, "access token",
	// token[] and auth[token] all land on one name.
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return -1
	}, name)
}

// Entry is one endpoint-template inventory row: who hit
// it, who it was served to, the statuses seen, any
// credential-shaped query parameter names, and the
// loudest verdict.
type Entry struct {
	Endpoint    string   // scheme://host/path template; no query, no userinfo
	Verdict     string   // one of the Verdict* constants
	Identities  []string // every identity that hit it, sorted
	ServedTo    []string // identities served 101/200, sorted
	Hits        int      // recorded exchanges in the group
	Statuses    []int    // distinct statuses seen, sorted
	TokenParams []string // sensitive query parameter names, sorted; never values
}

// Detail explains the entry in one sentence. It is
// value-free: parameter names and identity labels only,
// never a credential value.
func (e Entry) Detail() string {
	switch e.Verdict {
	case VerdictPlaintextWS:
		detail := fmt.Sprintf("%s: plaintext ws:// to a non-loopback host (%d hit(s), identities %s) — the channel and anything in it are readable on path; serve it over wss://",
			e.Endpoint, e.Hits, strings.Join(e.Identities, ", "))
		if len(e.TokenParams) > 0 {
			detail += fmt.Sprintf("; credential-shaped query parameter(s) %s also ride in the URL (names only, values not recorded)", strings.Join(e.TokenParams, ", "))
		}
		return detail
	case VerdictTokenInURL:
		return fmt.Sprintf("%s: credential-shaped query parameter(s) %s in the URL (names only, values not recorded) — URLs land in logs, history and Referer headers; prefer subprotocol or first-message authentication, or a short-lived single-use ticket",
			e.Endpoint, strings.Join(e.TokenParams, ", "))
	case VerdictCrossIdentityServed:
		return fmt.Sprintf("%s: served (101/200) to multiple identities (%s) — signal only: shared/public channels look identical and headers are not judged by this module, so check per-identity authorisation on channel joins and messages live; fix if confirmed: authorise every subscribe/join and message against the identity, not only the handshake",
			e.Endpoint, strings.Join(e.ServedTo, ", "))
	case VerdictServed:
		return fmt.Sprintf("%s: served (101/200) to a single identity (%s) — inventoried for coverage; no cross-identity serve observed",
			e.Endpoint, strings.Join(e.ServedTo, ", "))
	case VerdictRefused:
		return fmt.Sprintf("%s: every recorded attempt was refused (%s) — consistent with an authentication/authorisation check being present",
			e.Endpoint, joinStatuses(e.Statuses))
	case VerdictInconclusive:
		return fmt.Sprintf("%s: no 101/200 serve and not only 401/403 refusals in the recordings (statuses %s) — cannot be judged from the recording alone",
			e.Endpoint, joinStatuses(e.Statuses))
	default:
		return fmt.Sprintf("%s: socket shape (statuses %s) could not be judged from the recording",
			e.Endpoint, joinStatuses(e.Statuses))
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, status := range statuses {
		parts = append(parts, strconv.Itoa(status))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories WebSocket-shaped traffic in the
// recordings, loudest verdict first, then endpoint order.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry       Entry
		identities  map[string]bool
		servedTo    map[string]bool
		statuses    map[int]bool
		tokenParams map[string]bool
		plaintext   bool
	}
	groups := map[string]*entryAgg{}
	for _, ex := range exchanges {
		parsed, ok := parseWebSocketExchange(ex)
		if !ok {
			continue
		}
		endpoint := endpointTemplate(parsed)
		agg, ok := groups[endpoint]
		if !ok {
			agg = &entryAgg{
				entry:       Entry{Endpoint: endpoint},
				identities:  map[string]bool{},
				servedTo:    map[string]bool{},
				statuses:    map[int]bool{},
				tokenParams: map[string]bool{},
			}
			groups[endpoint] = agg
		}
		agg.entry.Hits++
		label := normalizeLabel(ex.IdentityLabel)
		if label != "" {
			agg.identities[label] = true
		}
		agg.statuses[ex.Status] = true
		if (ex.Status == 101 || ex.Status == 200) && label != "" {
			agg.servedTo[label] = true
		}
		if strings.EqualFold(parsed.Scheme, "ws") && !isLoopbackHost(parsed.Hostname()) {
			agg.plaintext = true
		}
		query := strings.ReplaceAll(parsed.RawQuery, ";", "&")
		// ParseQuery returns parseable pairs even when
		// one pair is malformed; keep them.
		if values, _ := url.ParseQuery(query); values != nil {
			for name, list := range values {
				if !sensitiveParams[normaliseParam(name)] {
					continue
				}
				for _, value := range list {
					if strings.TrimSpace(value) != "" {
						agg.tokenParams[normaliseParam(name)] = true
					}
				}
			}
		}
	}
	out := []Entry{}
	for _, agg := range groups {
		entry := agg.entry
		entry.Identities = sortedKeys(agg.identities)
		entry.ServedTo = sortedKeys(agg.servedTo)
		entry.TokenParams = sortedKeys(agg.tokenParams)
		entry.Statuses = sortedStatuses(agg.statuses)
		switch {
		case agg.plaintext:
			entry.Verdict = VerdictPlaintextWS
		case len(entry.TokenParams) > 0:
			entry.Verdict = VerdictTokenInURL
		case len(entry.ServedTo) >= 2:
			entry.Verdict = VerdictCrossIdentityServed
		case len(entry.ServedTo) == 1:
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
		return out[i].Endpoint < out[j].Endpoint
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictPlaintextWS:
		return 0
	case VerdictTokenInURL:
		return 1
	case VerdictCrossIdentityServed:
		return 2
	case VerdictServed:
		return 3
	case VerdictInconclusive:
		return 4
	default: // VerdictRefused
		return 5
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

// parseWebSocketExchange reports whether a recorded
// exchange is WebSocket-shaped, returning its parsed URL.
// ws/wss URLs always count; http(s) counts when answered
// 101 (an upgrade happened, whatever the path) or when a
// GET hits a socket-suggesting path. Everything else —
// other schemes, relative or malformed URLs, ordinary
// REST traffic — is ignored.
func parseWebSocketExchange(ex models.Exchange) (*url.URL, bool) {
	parsed, err := url.Parse(decodePercentHost(ex.URL))
	if err != nil || parsed.Host == "" {
		return nil, false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "ws", "wss":
		return parsed, true
	case "http", "https":
		if ex.Status == 101 || hasHeaderTrimmed(ex.RequestHeaders, "sec-websocket-key") ||
			hasHeaderTrimmed(ex.RequestHeaders, "sec-websocket-version") {
			return parsed, true
		}
		if strings.EqualFold(parsed.Query().Get("transport"), "websocket") {
			return parsed, true
		}
		if strings.EqualFold(strings.TrimSpace(ex.Method), "GET") && pathSuggestsSocket(parsed.Path) {
			return parsed, true
		}
	}
	return nil, false
}

// pathSuggestsSocket reports whether any path segment is a
// conventional socket mount. A trailing static-asset
// segment (the client script under the mount) does not
// count.
func pathSuggestsSocket(path string) bool {
	segments := strings.Split(path, "/")
	last := ""
	for _, seg := range segments {
		if seg != "" {
			last = strings.ToLower(seg)
		}
	}
	if dot := strings.LastIndex(last, "."); dot >= 0 && assetExtensions[last[dot:]] {
		return false
	}
	for _, seg := range segments {
		seg = strings.ToLower(seg)
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if decoded, err := url.PathUnescape(seg); err == nil {
			seg = decoded
		}
		if socketSegments[seg] {
			return true
		}
	}
	return false
}

// endpointTemplate renders scheme://host/path with numeric
// and UUID segments folded to {id}. The query string,
// fragment and any userinfo are stripped, so no credential
// value can land in an entry; scheme and host are
// lowercased and a trailing slash is dropped so spellings
// of one endpoint group together.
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
		if numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
			objectIDRe.MatchString(seg) || shortIDSegment(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme == "https" {
		scheme = "wss"
	} else if scheme == "http" {
		scheme = "ws"
	}
	return scheme + "://" + normaliseHost(scheme, parsed.Host) + "/" + strings.Join(segments, "/")
}

// normaliseHost lowercases the host and drops the
// scheme's default port (only that scheme's), including
// bracketed IPv6 spellings.
func normaliseHost(scheme, host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	defaultPort := ""
	switch scheme {
	case "ws":
		defaultPort = "80"
	case "wss":
		defaultPort = "443"
	}
	if defaultPort != "" {
		if strings.HasSuffix(host, "]:"+defaultPort) {
			host = host[:len(host)-len(defaultPort)-1]
		} else if i := strings.LastIndex(host, ":"); i >= 0 &&
			!strings.Contains(host[i:], "]") && host[i+1:] == defaultPort {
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
	if strings.HasPrefix(seg, "-") || strings.ContainsAny(seg, "_.") && hasLetter {
		return true
	}
	return hasLetter && len(seg) >= 5
}

// isLoopbackHost reports whether a hostname is loopback:
// localhost (or a *.localhost name) or a loopback IP
// (127.0.0.0/8, ::1). A public name that merely resolves
// to loopback is not loopback here — offline, the name is
// all the recording proves.
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return isAtonLoopback(host)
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

func isAtonLoopback(host string) bool {
	parsePart := func(s string) (uint64, bool) {
		base := 10
		if strings.HasPrefix(s, "0x") {
			base, s = 16, s[2:]
		} else if len(s) > 1 && s[0] == '0' {
			base = 8
		}
		if s == "" {
			return 0, false
		}
		n, err := strconv.ParseUint(s, base, 64)
		return n, err == nil
	}
	parts := strings.Split(host, ".")
	if len(parts) == 1 {
		n, ok := parsePart(parts[0])
		return ok && n>>24 == 127
	}
	if len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if _, ok := parsePart(part); !ok {
			return false
		}
	}
	first, _ := parsePart(parts[0])
	return first == 127
}

func hasHeaderTrimmed(headers []models.HeaderRecord, name string) bool {
	for _, h := range headers {
		if h.Present && strings.EqualFold(strings.TrimSpace(h.Name), name) {
			return true
		}
	}
	return false
}

// normalizeLabel folds identity padding: control and
// zero-width characters drop, first field wins, so a
// padded spelling aggregates with the clean one and can
// never inject a detail line.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// decodePercentHost percent-decodes plain host
// characters in the authority of a raw URL, as browsers
// do; Go's url.Parse rejects percent-encoded hosts
// outright, which would drop the exchange entirely.
func decodePercentHost(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw
	}
	rest := raw[i+3:]
	end := len(rest)
	for j := 0; j < len(rest); j++ {
		if rest[j] == '/' || rest[j] == '?' || rest[j] == '#' {
			end = j
			break
		}
	}
	authority := rest[:end]
	at := strings.LastIndex(authority, "@")
	hostport := authority[at+1:]
	decoded := ""
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decoded += string(rune(n))
				j += 2
				continue
			}
		}
		decoded += string(hostport[j])
	}
	if decoded == hostport {
		return raw
	}
	return raw[:i+3] + authority[:at+1] + decoded + rest[end:]
}
