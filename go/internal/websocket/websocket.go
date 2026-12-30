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
//     api_key, reset_token, JSESSIONID, …), a credential
//     in the fragment, or a credential value segment
//     (/ws/token/<value>) was present. Names only, never
//     values. A segment after a topic-collection segment
//     (/ws/room/<name>, /ws/users/<name>) is an object
//     reference and folds to {id} in the template, so one
//     endpoint is not split per room or user.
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
	"crypto/sha256"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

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
	"socket": true, "socket.io": true, "sockjs": true,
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
	"sig": true, "signature": true, "xsignature": true,
	"xauthtoken": true, "jwttoken": true, "secretkey": true,
	"privatetoken": true, "personalaccesstoken": true,
	"apitoken": true, "sessionkey": true, "csrftoken": true,
	"pwd": true, "passphrase": true, "privatekey": true,
	"accesskey": true, "authcode": true, "key": true,
	"jsessionid": true, "phpsessid": true, "connectsid": true,
	"otp": true, "totp": true,
	"tokenid": true, "csrf": true, "xsrf": true,
}

// isSensitiveParam reports whether a normalised parameter
// name carries credential material: the curated list, or
// a compound name ending in token/secret/password
// (reset_token, remember_token, app_secret,
// user_password) — the exact list alone missed every
// compound a client invented after it was written.
// Pagination cursors (page_token, next_token, …) are not
// credentials and stay quiet.
func isSensitiveParam(normalised string) bool {
	if sensitiveParams[normalised] {
		return true
	}
	switch normalised {
	case "pagetoken", "nexttoken", "prevtoken",
		"previoustoken", "continuationtoken":
		return false
	}
	return (strings.HasSuffix(normalised, "token") && len(normalised) > len("token")) ||
		(strings.HasSuffix(normalised, "secret") && len(normalised) > len("secret")) ||
		(strings.HasSuffix(normalised, "password") && len(normalised) > len("password"))
}

// recordedTokenParam is the name kept for a sensitive
// parameter: curated names and short letter-only
// compounds (reset_token) whole, anything else collapsed
// to the credential suffix it matched. A secret glued
// into the name itself (<secret>_token) must not ride
// into the entry: normalisation strips the separators
// secret-shape checks key on (2026-12-30).
func recordedTokenParam(normalised string) string {
	if sensitiveParams[normalised] {
		return normalised
	}
	for _, suffix := range []string{"token", "secret", "password"} {
		if strings.HasSuffix(normalised, suffix) {
			prefix := strings.TrimSuffix(normalised, suffix)
			nameShaped := len(prefix) <= 16
			for _, r := range prefix {
				if r < 'a' || r > 'z' {
					nameShaped = false
				}
			}
			if nameShaped && !containsSecretShape(normalised) {
				return normalised
			}
			return suffix
		}
	}
	return normalised
}

// unescapeName percent-decodes a parameter name up to
// three times, so a double-encoded credential name
// (%2574oken) judges as the name a twice-decoding
// stack reads. A malformed escape stops decoding.
func unescapeName(name string) string {
	for i := 0; i < 3; i++ {
		decoded, err := url.QueryUnescape(name)
		if err != nil || decoded == name {
			break
		}
		name = decoded
	}
	return name
}

func normaliseParam(name string) string {
	// access_token, accessToken, "access token",
	// token[] and auth[token] all land on one name;
	// fullwidth/homoglyph spellings fold first.
	name = foldLookalikes(name)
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
	// A hand-built entry gets the same treatment Analyze
	// gives a recorded one: no control/format characters
	// and no secret-shaped token reaches the sentence.
	e.Endpoint = scrubDetailText(e.Endpoint)
	e.Identities = reviewDedupeStrings(scrubDetailList(e.Identities))
	e.ServedTo = reviewDedupeStrings(scrubDetailList(e.ServedTo))
	e.TokenParams = reviewDedupeStrings(scrubDetailList(e.TokenParams))
	e.Statuses = reviewDedupeInts(e.Statuses)
	e.Hits = reviewClampHits(e.Hits)
	// A hand-built verdict its own fields refute claims
	// nothing (2026-12-26).
	switch e.Verdict {
	case VerdictCrossIdentityServed:
		if len(e.ServedTo) < 2 {
			e.Verdict = VerdictServed
		}
	case VerdictRefused:
		if !onlyRefused(e.Statuses) {
			e.Verdict = VerdictInconclusive
		}
	case VerdictTokenInURL:
		if len(e.TokenParams) == 0 {
			e.Verdict = VerdictInconclusive
		}
	case VerdictPlaintextWS:
		if !strings.HasPrefix(e.Endpoint, "ws://") {
			e.Verdict = VerdictInconclusive
		}
	}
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
		if len(e.ServedTo) == 0 {
			return fmt.Sprintf("%s: served (101/200) with no identity recorded — inventoried for coverage; an unlabelled serve cannot be told from an anonymous one in the recording",
				e.Endpoint)
		}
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
		served      bool // any 101/200, labelled identity or not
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
		if ex.Status == 101 || ex.Status == 200 {
			// A serve with no identity recorded is still
			// a serve, not inconclusive: an unlabelled
			// 101 is exactly the anonymous-serve shape.
			agg.served = true
			if label != "" {
				agg.servedTo[label] = true
			}
		}
		if strings.EqualFold(parsed.Scheme, "ws") && !isLoopbackHost(parsed.Hostname()) {
			agg.plaintext = true
		}
		// Credentials in the authority (user:pass@host, or
		// a bare token as the username) ride in the URL
		// exactly like a ?token= parameter; the template
		// strips them, so record the shape, never a value.
		if parsed.User != nil && parsed.User.String() != "" {
			agg.tokenParams["userinfo"] = true
		}
		// Matrix parameters (;token=…) ride in the path
		// and are read by some frameworks exactly like
		// query parameters; the template strips them, so
		// judge the names here or they vanish silently.
		for _, seg := range strings.Split(parsed.Path, "/") {
			_, matrix, ok := strings.Cut(seg, ";")
			if !ok {
				continue
			}
			for _, pair := range strings.FieldsFunc(matrix, func(r rune) bool {
				return r == ';' || r == '&'
			}) {
				name, value, _ := strings.Cut(pair, "=")
				if isSensitiveParam(normaliseParam(unescapeName(name))) &&
					strings.TrimSpace(value) != "" {
					agg.tokenParams[recordedTokenParam(normaliseParam(unescapeName(name)))] = true
				}
			}
		}
		// A credential as a path segment (/ws/token/<value>,
		// /ws/session/<value>) rides in the URL exactly like
		// ?token=; the template redacts the value segment,
		// so record the credential segment's name here.
		pathSegs := strings.Split(parsed.Path, "/")
		for i := 0; i+1 < len(pathSegs); i++ {
			if credentialValueSegment(pathSegs[i], pathSegs[i+1]) {
				agg.tokenParams[recordedTokenParam(normaliseParam(pathSegs[i]))] = true
			}
		}
		// A credential in the fragment (#access_token=…,
		// the OAuth implicit-flow shape) never reaches the
		// server, but the recorded URL still carries it into
		// logs and history; judge the names, never values.
		fragment := parsed.Fragment
		if i := strings.Index(fragment, "?"); i >= 0 {
			fragment = fragment[i+1:]
		}
		for _, pair := range strings.FieldsFunc(fragment, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, found := strings.Cut(pair, "=")
			if !found {
				continue
			}
			name = unescapeName(name)
			if unescaped, err := url.QueryUnescape(value); err == nil {
				value = unescaped
			}
			if isSensitiveParam(normaliseParam(name)) &&
				strings.TrimSpace(value) != "" {
				agg.tokenParams[recordedTokenParam(normaliseParam(name))] = true
			}
		}
		query := strings.ReplaceAll(parsed.RawQuery, ";", "&")
		// ParseQuery returns parseable pairs even when
		// one pair is malformed; keep them.
		if values, _ := url.ParseQuery(query); values != nil {
			for name, list := range values {
				// A double-encoded name (%2574oken)
				// reaches a stack that decodes twice
				// as "token"; judge the decoded name
				// (2026-12-25).
				name = unescapeName(name)
				if !isSensitiveParam(normaliseParam(name)) {
					continue
				}
				for _, value := range list {
					if strings.TrimSpace(value) != "" {
						agg.tokenParams[recordedTokenParam(normaliseParam(name))] = true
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
	parsed, err := url.Parse(decodePercentHost(cleanRawURL(ex.URL)))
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
		for name, values := range parsed.Query() {
			if normaliseParam(name) != "transport" {
				continue
			}
			for _, value := range values {
				for _, part := range strings.Split(value, ",") {
					if strings.EqualFold(strings.TrimSpace(part), "websocket") {
						return parsed, true
					}
				}
			}
		}
		if strings.EqualFold(foldExtraLetters(strings.TrimSpace(ex.Method)), "GET") && pathSuggestsSocket(parsed.Path) {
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
	path = perfReplacer1.Replace(path)
	segments := strings.Split(path, "/")
	last := ""
	for _, seg := range segments {
		if seg != "" {
			last = strings.ToLower(seg)
		}
	}
	if i := strings.Index(last, ";"); i >= 0 {
		last = last[:i]
	}
	last = strings.TrimSuffix(last, ".")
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
		for _, part := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '/' || r == '\\' || r == '\uFF0F'
		}) {
			if socketSegments[foldLookalikes(strings.ToLower(part))] {
				return true
			}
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
	prev := ""
	flatPath := perfReplacer1.Replace(parsed.Path)
	for _, seg := range strings.Split(flatPath, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			prev = ""
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		seg = foldLookalikes(strings.ToLower(seg))
		switch {
		case len([]rune(seg)) > 128:
			segments = append(segments, "{redacted}")
		case credentialValueSegment(prev, seg):
			// /ws/token/<value>: the value is a credential,
			// never route structure, however plain it looks.
			segments = append(segments, "{redacted}")
		case topicObjectSegment(prev, seg):
			// /ws/room/<name>, /ws/users/<name>: a
			// subscription topic / object reference. The
			// name itself is object data (a private room
			// or user slug), and keeping it splits one
			// endpoint per object, hiding the
			// cross-identity serve.
			segments = append(segments, "{id}")
		case numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
			objectIDRe.MatchString(seg) || shortIDSegment(seg) ||
			reviewIDSegment(seg):
			segments = append(segments, "{id}")
		default:
			segments = append(segments, models.FoldPathSegment(seg))
		}
		prev = seg
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme == "https" {
		scheme = "wss"
	} else if scheme == "http" {
		scheme = "ws"
	}
	return scheme + "://" + normaliseHost(scheme, parsed.Host) + "/" + strings.Join(segments, "/")
}

// routeWords are segment spellings that are route
// structure after a credential or collection segment
// (/auth/login, /rooms/list, /users/me), never an object
// reference or credential value.
var routeWords = map[string]bool{
	"login": true, "logout": true, "callback": true,
	"refresh": true, "verify": true, "register": true,
	"signup": true, "signin": true, "connect": true,
	"disconnect": true, "handshake": true, "check": true,
	"validate": true, "renew": true, "exchange": true,
	"info": true, "status": true, "health": true,
	"ping": true, "list": true, "search": true,
	"new": true, "create": true, "join": true,
	"leave": true, "subscribe": true, "unsubscribe": true,
	"me": true, "self": true, "current": true,
}

// credentialValueSegment reports whether seg is a
// credential value riding after a credential-named
// segment (/ws/token/<value>). A short or route-word
// segment is structure, not a value.
func credentialValueSegment(prev, seg string) bool {
	if i := strings.Index(seg, ";"); i >= 0 {
		seg = seg[:i]
	}
	seg = foldLookalikes(strings.ToLower(seg))
	if len([]rune(seg)) < 6 || routeWords[seg] {
		return false
	}
	return isSensitiveParam(normaliseParam(prev))
}

// topicCollections are collection segments whose next
// segment names the subscribed object: a room, channel,
// topic, user, tenant, conversation and the like.
var topicCollections = map[string]bool{
	"room": true, "rooms": true, "channel": true,
	"channels": true, "topic": true, "topics": true,
	"user": true, "users": true, "account": true,
	"accounts": true, "tenant": true, "tenants": true,
	"conversation": true, "conversations": true,
	"chat": true, "chats": true, "group": true,
	"groups": true, "team": true, "teams": true,
	"workspace": true, "workspaces": true,
	"subscription": true, "subscriptions": true,
	"stream": true, "streams": true, "board": true,
	"boards": true, "project": true, "projects": true,
	"document": true, "documents": true,
	"customer": true, "customers": true,
	"member": true, "members": true,
	"profile": true, "profiles": true,
	"order": true, "orders": true, "file": true,
	"files": true, "device": true, "devices": true,
	"organization": true, "organizations": true,
	"org": true, "orgs": true,
}

// topicObjectSegment reports whether seg is the object
// reference after a topic-collection segment.
func topicObjectSegment(prev, seg string) bool {
	return topicCollections[prev] && !routeWords[seg]
}

// normaliseHost lowercases the host and drops the
// scheme's default port (only that scheme's), including
// bracketed IPv6 spellings.
func normaliseHost(scheme, host string) string {
	host = decodePunycodeHosts(strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), "."))
	host = perfReplacer2.Replace(host)
	host = strings.TrimRight(host, ".")
	defaultPort := ""
	switch scheme {
	case "ws":
		defaultPort = "80"
	case "wss":
		defaultPort = "443"
	}
	// Bracketed IPv6: canonical compressed form, zone
	// dropped (a zone is interface text, never printed —
	// it can carry a credential-shaped label), so expanded
	// and compressed spellings group together.
	if strings.HasPrefix(host, "[") {
		if close := strings.Index(host, "]"); close >= 0 {
			inside, rest := host[1:close], host[close+1:]
			if i := strings.Index(inside, "%"); i >= 0 {
				inside = inside[:i]
			}
			if ip := net.ParseIP(inside); ip != nil {
				host = "[" + ip.String() + "]"
			} else {
				host = "[{redacted}]"
			}
			if strings.HasPrefix(rest, ":") {
				if n, err := strconv.Atoi(rest[1:]); err == nil && n >= 0 && n <= 65535 &&
					strconv.Itoa(n) != defaultPort {
					host += ":" + strconv.Itoa(n)
				}
			}
			return host
		}
	}
	// Canonicalise the port numerically: :0443 is :443
	// and groups with the portless spelling. An invalid
	// or unbounded port is dropped, never printed.
	if i := strings.LastIndex(host, ":"); i >= 0 {
		if n, err := strconv.Atoi(host[i+1:]); err == nil && n >= 0 && n <= 65535 {
			if strconv.Itoa(n) == defaultPort {
				host = host[:i]
			} else {
				host = host[:i+1] + strconv.Itoa(n)
			}
		} else {
			host = host[:i]
		}
	}
	// A credential-shaped or unbounded host label is
	// never printed (a token used as a subdomain is a
	// recorded secret, not route structure).
	name, port, hasPort := strings.Cut(host, ":")
	labels := strings.Split(name, ".")
	for i, label := range labels {
		// A long digit-bearing label folds as a token
		// segment in a path; as a subdomain it is the
		// same recorded secret (2026-12-25, upload rule).
		if len(label) > 63 || containsSecretShape(label) ||
			(len(label) >= 16 && models.FoldPathSegment(label) != label) {
			labels[i] = "{redacted}"
		}
	}
	host = strings.Join(labels, ".")
	if hasPort {
		host += ":" + port
	}
	return host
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
	host = perfReplacer2.Replace(host)
	host = strings.TrimRight(strings.ToLower(host), ".")
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i] // IPv6 zone names the interface, not the host
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		// 0.0.0.0 / [::] as a connect target reaches the
		// local stack, not a host on path.
		return ip.IsLoopback() || ip.IsUnspecified()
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
		return ok && (n>>24 == 127 || n == 0)
	}
	if len(parts) > 4 {
		return false
	}
	for i, part := range parts {
		n, ok := parsePart(part)
		if !ok {
			return false
		}
		// Browser part bounds: non-final parts are
		// single bytes and the final part fills the
		// remaining bytes, so 127.999.999.999 is not
		// a 127/8 address (2026-12-28).
		limit := uint64(256)
		if i == len(parts)-1 {
			limit = 1 << (8 * (5 - len(parts)))
		}
		if n >= limit {
			return false
		}
	}
	first, _ := parsePart(parts[0])
	if first == 127 {
		return true
	}
	for _, part := range parts { // 0.0 / 0.0.0.0 spellings: unspecified
		if n, _ := parsePart(part); n != 0 {
			return false
		}
	}
	return true
}

func hasHeaderTrimmed(headers []models.HeaderRecord, name string) bool {
	for _, h := range headers {
		canon := strings.ReplaceAll(foldLookalikes(strings.TrimSpace(h.Name)), "_", "-")
		if h.Present && strings.EqualFold(canon, name) {
			return true
		}
	}
	return false
}

// normalizeLabel is the one spelling an identity is
// grouped and shown under: first field, lowercased, free
// of control/format/bidi padding, so "Alice", " alice "
// and a bidi-padded spelling are one identity and can
// never inject a detail line. A secret/email-shaped or
// unbounded label is never printed; the hash suffix
// keeps distinct labels distinct records.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		if r < 0x20 || r == 0x7f || r == '\u0085' || r == '\u2028' || r == '\u2029' ||
			r == ',' || r == ';' || r == '|' {
			return ' '
		}
		return r
	}, foldLookalikes(label))
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	id := strings.ToLower(fields[0])
	if containsSecretShape(id) || reviewCredentialPair(id) || len([]rune(id)) > 64 {
		sum := sha256.Sum256([]byte(id))
		return fmt.Sprintf("{redacted}~%x", sum[:4])
	}
	return id
}

func isFormatRune(r rune) bool {
	switch {
	case r == '\u00ad' || r == '\u061c' || r == '\u180e' || r == '\ufeff':
		return true
	case r >= '\u200b' && r <= '\u200f':
		return true
	case r >= '\u202a' && r <= '\u202e':
		return true
	case r >= '\u2060' && r <= '\u2064':
		return true
	case r >= '\u2066' && r <= '\u206f':
		return true
	case r >= '\ufe00' && r <= '\ufe0f':
		return true
	}
	return false
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'χ': 'x',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
}

// precomposedAccents folds a precomposed accented letter
// to its base letter. Only letters whose canonical
// decomposition is base + combining mark are listed:
// the combining mark already drops in foldExtraLetter,
// so without this the decomposed spelling of a name or
// path grouped as the base while the precomposed (NFC)
// spelling stayed a second identity/endpoint — one
// person read as cross-identity, one endpoint split in
// two (2026-12-29). Letters with no canonical
// decomposition (æ, ø, ß, đ, ł, œ) are distinct letters,
// not accents, and are deliberately absent.
var precomposedAccents = map[rune]rune{
	'Ā': 'A', 'ā': 'a', 'Ă': 'A', 'ă': 'a', 'Ą': 'A', 'ą': 'a',
	'Ć': 'C', 'ć': 'c', 'Ĉ': 'C', 'ĉ': 'c', 'Ċ': 'C', 'ċ': 'c',
	'Č': 'C', 'č': 'c', 'Ď': 'D', 'ď': 'd',
	'Ē': 'E', 'ē': 'e', 'Ĕ': 'E', 'ĕ': 'e', 'Ė': 'E', 'ė': 'e',
	'Ę': 'E', 'ę': 'e', 'Ě': 'E', 'ě': 'e',
	'Ĝ': 'G', 'ĝ': 'g', 'Ğ': 'G', 'ğ': 'g', 'Ġ': 'G', 'ġ': 'g',
	'Ģ': 'G', 'ģ': 'g', 'Ĥ': 'H', 'ĥ': 'h',
	'Ĩ': 'I', 'ĩ': 'i', 'Ī': 'I', 'ī': 'i', 'Ĭ': 'I', 'ĭ': 'i',
	'Į': 'I', 'į': 'i', 'İ': 'i',
	'Ĵ': 'J', 'ĵ': 'j', 'Ķ': 'K', 'ķ': 'k',
	'Ĺ': 'L', 'ĺ': 'l', 'Ļ': 'L', 'ļ': 'l', 'Ľ': 'L', 'ľ': 'l',
	'Ń': 'N', 'ń': 'n', 'Ņ': 'N', 'ņ': 'n', 'Ň': 'N', 'ň': 'n',
	'Ō': 'O', 'ō': 'o', 'Ŏ': 'O', 'ŏ': 'o', 'Ő': 'O', 'ő': 'o',
	'Ŕ': 'R', 'ŕ': 'r', 'Ŗ': 'R', 'ŗ': 'r', 'Ř': 'R', 'ř': 'r',
	'Ś': 'S', 'ś': 's', 'Ŝ': 'S', 'ŝ': 's', 'Ş': 'S', 'ş': 's',
	'Š': 'S', 'š': 's', 'Ţ': 'T', 'ţ': 't', 'Ť': 'T', 'ť': 't',
	'Ũ': 'U', 'ũ': 'u', 'Ū': 'U', 'ū': 'u', 'Ŭ': 'U', 'ŭ': 'u',
	'Ů': 'U', 'ů': 'u', 'Ű': 'U', 'ű': 'u', 'Ų': 'U', 'ų': 'u',
	'Ŵ': 'W', 'ŵ': 'w', 'Ŷ': 'Y', 'ŷ': 'y', 'Ÿ': 'Y',
	'Ź': 'Z', 'ź': 'z', 'Ż': 'Z', 'ż': 'z', 'Ž': 'Z', 'ž': 'z',
	// Greek tonos/dialytika and Cyrillic breve/diaeresis.
	'Ά': 'Α', 'Έ': 'Ε', 'Ή': 'Η', 'Ί': 'Ι', 'Ό': 'Ο', 'Ύ': 'Υ',
	'Ώ': 'Ω', 'Ϊ': 'Ι', 'Ϋ': 'Υ',
	'ά': 'α', 'έ': 'ε', 'ή': 'η', 'ί': 'ι', 'ό': 'ο', 'ύ': 'υ',
	'ώ': 'ω', 'ϊ': 'ι', 'ϋ': 'υ', 'ΐ': 'ι', 'ΰ': 'υ',
	'Ѓ': 'Г', 'Ќ': 'К', 'Ї': 'І', 'Ў': 'У', 'Ё': 'Е', 'Й': 'И',
	'ѓ': 'г', 'ќ': 'к', 'ї': 'і', 'ў': 'у', 'ё': 'е', 'й': 'и',
}

func foldPrecomposedAccent(r rune) rune {
	switch {
	case r >= 'À' && r <= 'Å':
		return 'A'
	case r == 'Ç':
		return 'C'
	case r >= 'È' && r <= 'Ë':
		return 'E'
	case r >= 'Ì' && r <= 'Ï':
		return 'I'
	case r == 'Ñ':
		return 'N'
	case r >= 'Ò' && r <= 'Ö':
		return 'O'
	case r >= 'Ù' && r <= 'Ü':
		return 'U'
	case r == 'Ý':
		return 'Y'
	case r >= 'à' && r <= 'å':
		return 'a'
	case r == 'ç':
		return 'c'
	case r >= 'è' && r <= 'ë':
		return 'e'
	case r >= 'ì' && r <= 'ï':
		return 'i'
	case r == 'ñ':
		return 'n'
	case r >= 'ò' && r <= 'ö':
		return 'o'
	case r >= 'ù' && r <= 'ü':
		return 'u'
	case r == 'ý' || r == 'ÿ':
		return 'y'
	}
	if base, ok := precomposedAccents[r]; ok {
		return base
	}
	return r
}

// foldLookalikes folds fullwidth, homoglyph and
// mathematical/circled/small-cap spellings to the plain
// form and drops format/bidi/combining characters
// (extra-letter fold added 2026-12-26).
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		if folded := foldExtraLetter(r); folded != r {
			return folded
		}
		if r >= '\uff01' && r <= '\uff5e' {
			return r - 0xfee0
		}
		if r == '\u3000' {
			return ' '
		}
		// A precomposed accent folds to its base, then
		// through the homoglyph fold, so NFC and NFD
		// spellings land on the identical form.
		r = foldPrecomposedAccent(r)
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return r
	}, s)
}

var sensitiveValueRe = regexp.MustCompile(`[A-Za-z0-9_\-\.\[\]]+=[^&\s;#]*`)

var secretPrefixes = []string{
	"sk-live-", "sk_live_", "sk-", "ghp_", "gho_", "github_pat_",
	"akia", "asia", "aiza", "xoxb-", "xoxp-", "glpat-",
}

func containsSecretShape(s string) bool {
	if reviewSecretShaped(s) {
		return true
	}
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '_' || r == '@' || r == '.')
	}) {
		if strings.Contains(field, "@") || models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// scrubDetailText folds controls/format characters and
// redacts secret-shaped whitespace-delimited tokens.
func scrubDetailText(s string) string {
	s = strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		if r < 0x20 || r == 0x7f || r == '\u0085' || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	fields := strings.Fields(s)
	for i, field := range fields {
		if containsSecretShape(field) {
			fields[i] = "{redacted}"
			continue
		}
		// A plain credential value glued to a sensitive
		// name (?token=<plain>, ;auth=<plain>) has no
		// provider prefix to catch; redact by name.
		fields[i] = sensitiveValueRe.ReplaceAllStringFunc(field, func(pair string) string {
			name, _, _ := strings.Cut(pair, "=")
			if isSensitiveParam(normaliseParam(name)) {
				return name + "={redacted}"
			}
			return pair
		})
	}
	return strings.Join(fields, " ")
}

func scrubDetailList(list []string) []string {
	out := make([]string, len(list))
	for i, item := range list {
		out[i] = scrubDetailText(item)
		if len([]rune(out[i])) > 64 {
			out[i] = "{redacted}"
		}
	}
	return out
}

// cleanRawURL applies browser URL cleanup for special
// schemes: tab/LF/CR vanish anywhere, leading C0/space
// is stripped, and backslashes are slashes — so
// wss:\\host\ws and a tab-split path judge like the
// URL the client actually connected to.
func cleanRawURL(raw string) string {
	raw = wsStripReplacer.Replace(raw)
	raw = strings.TrimLeftFunc(raw, func(r rune) bool { return r <= 0x20 })
	// Homoglyphs fold in scheme/path/query only: folding
	// them in the authority would pool a homograph host
	// with the Latin host it imitates (2026-12-26).
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		end := len(rest)
		for j := 0; j < len(rest); j++ {
			if rest[j] == '/' || rest[j] == '?' || rest[j] == '#' || rest[j] == '\\' {
				end = j
				break
			}
		}
		authority := strings.Map(func(r rune) rune {
			if isFormatRune(r) {
				return -1
			}
			if r >= '\uff01' && r <= '\uff5e' {
				return r - 0xfee0
			}
			return foldExtraLetter(r)
		}, rest[:end])
		raw = foldLookalikes(raw[:i+3]) + authority + foldLookalikes(rest[end:])
	} else {
		raw = foldLookalikes(raw)
	}
	if i := strings.Index(raw, ":"); i > 0 {
		switch strings.ToLower(raw[:i]) {
		case "ws", "wss", "http", "https":
			raw = strings.ReplaceAll(raw, "\\", "/")
		}
	}
	return raw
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
	var decoded strings.Builder
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decoded.WriteByte(byte(n))
				j += 2
				continue
			}
		}
		decoded.WriteByte(hostport[j]) // bytes, not runes: UTF-8 hosts survive
	}
	if decoded.String() == hostport {
		return raw
	}
	return raw[:i+3] + authority[:at+1] + decoded.String() + rest[end:]
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("\uFF0F", "/", "\\", "/")
var perfReplacer2 = strings.NewReplacer("\u3002", ".", "\uFF61", ".")
