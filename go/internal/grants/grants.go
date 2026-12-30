// Package grants is the standing-grant inventory over recorded
// traffic: the second extra-session build of 2026-12-07, designed
// first in the round-4 research note
// (hidden_files/research/bola-extra-research-20261207.md §3).
//
// Most IDOR testing is a point-in-time check — can I read object
// X right now. A follow/subscribe/watch/share/notify feature
// converts a momentary read into a standing grant, and almost
// nobody re-validates that grant on each delivery. The Frappe /
// ERPNext Document Follow chain (CVE-2026-66000/66058/66059,
// Robin Roy) is the canonical case: the follow endpoint never
// asked whether the caller could read the document (object
// level), change notifications rendered field values without
// re-applying field permissions (field level), and the
// subscription outlived the access that justified it — access
// revoked, follow still active, emails still flowing, because
// the digest job never called has_permission() for the recipient.
//
// This package inventories what recordings already hold. A
// grant-creating request is a POST or PUT whose path names a
// deferred-disclosure feature (follow, subscribe, watch, share,
// notify, alert, digest, webhook, schedule, reminder,
// saved-search), or whose JSON request body carries an `action`
// / `type` field with one of those values. A one-off export
// download is a read, not a grant — `export` counts only with
// schedule/scheduled/recurring — and a GET never creates a
// grant. The granted object is the first ID in the request
// (ID-shaped path segments first, then JSON request-body IDs
// under id/*_id keys, the ownership extraction rule);
// response-body IDs are not used, because the response names
// the new subscription record, not the granted object.
//
// For each grant the module then asks, in recording order:
//
//   - was it revoked? A later exchange by the same identity
//     that DELETEs the grant endpoint's family, or POST/PUTs
//     an un- action (unfollow/unsubscribe/unwatch/unshare).
//   - after revocation, was the object still delivered? A
//     later 2xx exchange by the same identity that still serves
//     the granted object (path segment, or the ID in the
//     response body as an id/*_id JSON value — or a
//     boundary-delimited token for IDs of 8+ characters).
//     This is the offline-measurable
//     core of CVE-2026-66000.
//   - was the grant ever re-validated? A later exchange
//     touching the same object that returns 401/403/404 — the
//     server re-checked permission at least once. A 2xx re-fetch
//     is not a re-check; it is just another read.
//
// Verdicts: outlives_revocation (revoked, then delivered — the
// signal), revoked_cleanly, revalidated, unvalidated (created,
// no revocation, no later re-check — the common case, inventory
// only), inconclusive (creation refused, or the granted object
// is unattributable).
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle rule. The module proves a grant was
// created and whether the recording shows revocation plus later
// delivery. It cannot prove the server keeps delivering on a
// schedule: digest emails and webhook callbacks are server-side
// and recordings hold no scheduled job. The live half (revoke,
// then watch the digest or webhook fire) is a Week 4 neighbour
// needing Week 3-style traffic, stopped by the user.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated. Only the grant kind is
// recorded for shares and webhooks — never the recipient value
// or the webhook URL. Lifetime traffic must share the grant's
// normalised identity and a non-contradicting host (another
// host's traffic fabricates nothing), an object-less DELETE
// revokes at most one grant, path segments get exactly one
// percent-decoding pass (%2F cannot fabricate route
// structure), delivery IDs are parsed JSON values or
// boundary-delimited tokens (never a regex over prose), and
// secret-shaped IDs/labels are tracked but rendered redacted
// (wave 56).
package grants

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts.
const (
	VerdictOutlivesRevocation = "outlives_revocation"
	VerdictRevokedCleanly     = "revoked_cleanly"
	VerdictRevalidated        = "revalidated"
	VerdictUnvalidated        = "unvalidated"
	VerdictInconclusive       = "inconclusive"
)

// Beneficiaries.
const (
	BeneficiarySelf     = "self"
	BeneficiaryOther    = "other"
	BeneficiaryExternal = "external"
)

// grantWords maps a normalised path segment or body action to the
// canonical grant kind. The "un-" forms are revocation, not
// creation, and are handled separately.
var grantWords = map[string]string{
	"follow":        "follow",
	"follows":       "follow",
	"subscribe":     "subscribe",
	"subscription":  "subscribe",
	"subscriptions": "subscribe",
	"watch":         "watch",
	"watcher":       "watch",
	"watchers":      "watch",
	"share":         "share",
	"sharing":       "share",
	"notify":        "notify",
	"notification":  "notify",
	"notifications": "notify",
	"alert":         "alert",
	"alerts":        "alert",
	"digest":        "digest",
	"webhook":       "webhook",
	"webhooks":      "webhook",
	"hook":          "webhook",
	"hooks":         "webhook",
	"schedule":      "schedule",
	"scheduled":     "schedule",
	"reminder":      "reminder",
	"reminders":     "reminder",
	"savedsearch":   "saved-search",
	// Saved-object grants (2026-12-29 second pass):
	// bookmark/favourite stand like saved-search.
	"bookmark":   "bookmark",
	"bookmarks":  "bookmark",
	"favorite":   "favourite",
	"favorites":  "favourite",
	"favourite":  "favourite",
	"favourites": "favourite",
	// Star/unstar is the same saved-object grant
	// (2026-12-29 third pass).
	"star":  "star",
	"stars": "star",
}

// revokeWords maps a normalised path segment or body action to the
// grant kind it revokes.
var revokeWords = map[string]string{
	"unfollow":    "follow",
	"unsubscribe": "subscribe",
	"unwatch":     "watch",
	"unshare":     "share",
	"unbookmark":  "bookmark",
	"unfavorite":  "favourite",
	"unfavourite": "favourite",
	"unstar":      "star",
}

// cancelWords name ending a grant without the un- prefix:
// POST /subscriptions/{id}/cancel, .../share/revoke. A
// cancel route never creates a grant; with the object
// named it revokes the grant kind named beside it.
var cancelWords = map[string]bool{
	"cancel": true, "revoke": true, "remove": true,
	"disable": true, "deactivate": true, "delete": true,
}

// normalizeWord lowercases a path segment or action value and
// strips separators, so "saved-search", "saved_search" and
// "SavedSearch" all land on "savedsearch". Spaces and
// format characters are NOT stripped: "follow " and a
// format-spliced spelling are lookalike routes a server
// would not route to the grant endpoint (wave 56).
func normalizeWord(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, "_", "")
	return s
}

// normalizeMethod upper-cases a method and drops whitespace,
// control and format characters, so padded spellings of one
// method aggregate (" post\n" is POST).
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		return foldExtraLetter(r)
	}, method)
	return strings.ToUpper(method)
}

// normalizeLabel folds an identity label for aggregation:
// controls become spaces, format characters drop, and
// whitespace runs collapse, so padded spellings of one
// identity aggregate and no label can inject Detail lines.
// The full label is kept — "alice smith" and "alice jones"
// are different identities. A blank label stays blank and
// never aggregates (unknown is not one shared person).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		// Disguised-letter spellings aggregate with the
		// plain label; case stays exact (pinned rule).
		return foldExtraLetter(r)
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// displayLabel renders an identity key for output: blank is
// "(unknown)", a token/email-shaped label is redacted, and
// the length is bounded. Aggregation always uses the full
// key, never this rendering, so redaction or truncation
// cannot merge distinct identities.
func displayLabel(key string) string {
	if key == "" {
		return "(unknown)"
	}
	if strings.Contains(key, "@") || hasSecretPrefix(key) ||
		models.IsTokenPathSegment(key) {
		return "{redacted}"
	}
	if runes := []rune(key); len(runes) > 128 {
		return string(runes[:128]) + "…"
	}
	return key
}

// secretPrefixes are credential shapes that must never be
// printed as an object ID, however they were labelled or
// glued. A prefix counts at a boundary (start, or after a
// non-alphanumeric separator), or glued inside a longer
// string when the suffix is key-shaped (xsk-live-…). The
// AWS/Google prefixes need their key-shaped suffix even
// at a boundary, so the route segment "asia" and the
// label "asian-user" stay printable instead of redacted.
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "akia", "asia", "aiza",
	"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe-",
	"whsec_", "npm_", "hf_", "pypi-", "dop_v1_", "-----begin",
}

func hasSecretPrefix(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		for from := 0; ; {
			i := strings.Index(lowered[from:], prefix)
			if i < 0 {
				break
			}
			i += from
			if secretAt(lowered, i, prefix) {
				return true
			}
			from = i + 1
		}
	}
	return false
}

func secretAt(lowered string, i int, prefix string) bool {
	boundary := i == 0 || !isAlnumByte(lowered[i-1])
	after := lowered[i+len(prefix):]
	run := 0
	for run < len(after) && isAlnumByte(after[run]) {
		run++
	}
	switch prefix {
	case "akia", "asia":
		return run >= 12
	case "aiza":
		return run >= 20
	case "-----begin":
		return true
	case "sk-":
		return boundary && run >= 1 || run >= 16 ||
			strings.HasPrefix(after, "live-") && len(after) > 9 ||
			strings.HasPrefix(after, "proj-") && len(after) > 9
	default:
		return boundary || run >= 8
	}
}

func isAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

// displayObjectID renders an object ID for output. Ordinary
// IDs print as recorded; a token/email/secret-shaped,
// whitespace-bearing or over-long ID is tracked internally
// but rendered "{redacted}" — output never echoes it.
func displayObjectID(id string) string {
	if id == "" {
		return ""
	}
	if hasSecretPrefix(id) {
		return "{redacted}"
	}
	if len(id) > 64 || strings.Contains(id, "@") ||
		strings.ContainsAny(id, " \t\r\n") ||
		models.IsTokenPathSegment(id) {
		return "{redacted}"
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return "{redacted}"
		}
	}
	return id
}

// canonicalID folds hex IDs (UUID, ObjectId) to lower case
// for comparison: the same object spelled in another case
// is the same object. Other IDs compare exactly — leading
// zeros in a numeric ID may be significant.
func canonicalID(id string) string {
	if uuidRe.MatchString(id) || objectIDRe.MatchString(id) {
		return strings.ToLower(id)
	}
	return id
}

func sameID(a, b string) bool {
	return a == b || canonicalID(a) == canonicalID(b)
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

// segmentsFromParsed returns the path segments of a parsed
// URL. Segments are split on the escaped path and unescaped
// one by one, so exactly one decoding pass applies (as a
// server routes): %66ollow is "follow", but %2F stays inside
// its segment and cannot fabricate route structure.
// Matrix parameters (;jsessionid=...) are not route
// structure and are stripped before unescaping, so an
// encoded %3B does not become a parameter separator.
func segmentsFromParsed(parsed *url.URL) []string {
	out := []string{}
	for _, raw := range strings.Split(parsed.EscapedPath(), "/") {
		if i := strings.Index(raw, ";"); i >= 0 {
			raw = raw[:i]
		}
		if raw == "" {
			continue
		}
		seg, err := url.PathUnescape(raw)
		if err != nil {
			seg = raw
		}
		if seg == "" || seg == "." {
			continue
		}
		// Dot segments resolve as a server routes them:
		// /api/x/../documents/123/follow is the documents
		// route, and its family must say so (and match a
		// plain-spelled revocation) instead of printing
		// the unresolved path.
		if seg == ".." {
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			continue
		}
		out = append(out, seg)
	}
	return out
}

// pathSegments returns the URL path segments of an exchange.
func pathSegments(rawURL string) []string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	return segmentsFromParsed(parsed)
}

// hostKey identifies the service an exchange belongs to:
// lower-cased host, trailing dot dropped, the scheme's
// default port dropped, any other port kept. Userinfo is
// never part of it. A relative URL has no host ("") and so
// contradicts no grant's host; two different non-empty
// hosts are different services whose traffic must not be
// grouped into one grant lifetime.
func hostKey(parsed *url.URL) string {
	host := strings.TrimRight(strings.ToLower(parsed.Hostname()), ".")
	if host == "" {
		return ""
	}
	// Percent-encoded, fullwidth and punycode spellings
	// of one host are one service (review 2026-12-26);
	// a homograph host is not folded into the Latin one.
	if decoded, err := url.PathUnescape(host); err == nil {
		host = strings.TrimRight(strings.ToLower(decoded), ".")
	}
	host = strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return r
	}, host)
	host = decodePunycodeHosts(host)
	if atonLoopback(host) {
		host = "localhost"
	}
	// Loopback spellings are one service, and IP hosts
	// canonicalise (expanded/compressed IPv6 unify) —
	// the enumeration origin rule, so a grant created on
	// localhost is revoked by 127.0.0.1 traffic.
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		host = "localhost"
	} else if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	}
	port := parsed.Port()
	if trimmed := strings.TrimLeft(port, "0"); trimmed != "" {
		port = trimmed
	} else if port != "" {
		port = "0"
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "ws":
		if port == "80" {
			port = ""
		}
	case "https", "wss":
		if port == "443" {
			port = ""
		}
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

func hostsMatch(a, b string) bool {
	return a == "" || b == "" || a == b
}

// displaySegment renders one family segment: ID-shaped
// segments collapse to {id}; token-shaped, parameter-
// bearing, whitespace/control-bearing or over-long segments
// fold away rather than echoing a value; ordinary route
// words render unchanged.
func displaySegment(seg string) string {
	if isIDShaped(seg) {
		return "{id}"
	}
	if hasSecretPrefix(seg) {
		return "{redacted}"
	}
	if len(seg) > 64 || strings.ContainsAny(seg, "=;@") {
		if folded := models.FoldPathSegment(seg); folded == "{id}" {
			return folded
		}
		return "{redacted}"
	}
	for _, r := range seg {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return "{redacted}"
		}
	}
	return models.FoldPathSegment(seg)
}

// familyFromSegments renders a path template with ID-shaped
// segments collapsed, so /documents/123/follow and
// /documents/456/follow share one family. The method is
// deliberately excluded: a DELETE revokes a POST-created
// grant on the same route. It returns the exact family key
// used for matching (unbounded, never printed) and the
// bounded display family (segment count and length capped,
// values folded), so a hostile path cannot bloat output
// and truncation cannot merge distinct routes.
func familyFromSegments(segments []string) (key, display string) {
	keyParts := make([]string, len(segments))
	for i, seg := range segments {
		if isIDShaped(seg) {
			keyParts[i] = "{id}"
		} else {
			keyParts[i] = seg
		}
	}
	key = "/" + strings.Join(keyParts, "/")
	shown := segments
	truncated := false
	if len(shown) > 32 {
		shown = shown[:32]
		truncated = true
	}
	parts := make([]string, len(shown))
	for i, seg := range shown {
		parts[i] = displaySegment(seg)
	}
	display = "/" + strings.Join(parts, "/")
	if truncated {
		display += "/…"
	}
	if runes := []rune(display); len(runes) > 512 {
		display = string(runes[:512]) + "…"
	}
	return key, display
}

// principalKeys name the caller/recipient side of a grant,
// not the granted object. Their IDs are collected last, so
// {"user_id": 7, "document_id": 123} attributes the grant
// to 123 — while a lone user_id still names the followed
// user.
var principalKeys = map[string]bool{
	"user_id": true, "recipient_id": true,
	"follower_id": true, "subscriber_id": true,
	"actor_id": true, "owner_id": true,
	"sender_id": true, "author_id": true,
	"user": true, "recipient": true, "follower": true,
	"subscriber": true, "actor": true, "owner": true,
	"sender": true, "author": true,
}

// purePrincipalKeys name only the caller/recipient side
// of a grant, never the granted object: a lone
// recipient_id is who receives a share, a lone
// follower_id is who follows. Unlike a lone user_id
// (the followed user) or owner/author, these IDs are
// not collected at all, so they cannot attribute a
// grant, revoke one, or deliver an object by
// coincidence (review 2026-12-29).
var purePrincipalKeys = map[string]bool{
	"recipient": true, "recipient_id": true,
	"follower": true, "follower_id": true,
	"subscriber": true, "subscriber_id": true,
	"actor": true, "actor_id": true,
	"sender": true, "sender_id": true,
}

// purePrincipalID reports whether an ID field names a
// pure principal, by its own key or by the object
// holding it ({"recipient": {"id": 7}}).
func purePrincipalID(key, lowered, parent string) bool {
	if purePrincipalKeys[parent] || purePrincipalKeys[lowered] {
		return true
	}
	base := strings.TrimSuffix(lowered, "_id")
	if base == lowered && (strings.HasSuffix(key, "Id") ||
		strings.HasSuffix(key, "ID")) {
		base = strings.TrimSuffix(base, "id")
	}
	return purePrincipalKeys[base]
}

// sensitiveIDParts name credential material, never the
// granted object: a session_id/accessTokenId beside a
// document_id stole attribution from the document and
// printed, and a session_id in a later response
// fabricated delivery (review 2026-12-30, mirroring
// xloc's sensitive-name rule). Matching is by name
// part, so author_id (auth is a substring) stays.
var sensitiveIDParts = map[string]bool{
	"token": true, "session": true, "csrf": true, "auth": true,
	"password": true, "passwd": true, "pwd": true, "secret": true,
	"credential": true, "credentials": true, "otp": true,
	"totp": true, "passcode": true, "cookie": true,
	"nonce": true, "bearer": true, "sid": true, "jwt": true,
	"authorization": true, "authentication": true, "authz": true,
	"apikey": true, "accesskey": true, "privatekey": true,
	"secretkey": true, "sessionid": true, "authtoken": true,
	"csrftoken": true, "accesstoken": true, "refreshtoken": true,
	"phpsessid": true, "sessid": true, "connectsid": true,
	"jsessionid": true,
}

// sensitiveIDName reports whether a field, parent or
// path-segment name marks credential material, in
// snake, camel or glued spelling, singular or plural.
func sensitiveIDName(name string) bool {
	parts := []string{}
	var cur []rune
	runes := []rune(name)
	flush := func() {
		if len(cur) > 0 {
			parts = append(parts, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for i, r := range runes {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9') {
			flush()
			continue
		}
		if len(cur) > 0 && r >= 'A' && r <= 'Z' {
			prev := cur[len(cur)-1]
			nextLower := i+1 < len(runes) &&
				runes[i+1] >= 'a' && runes[i+1] <= 'z'
			if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' ||
				prev >= 'A' && prev <= 'Z' && nextLower {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	glued := strings.Join(parts, "")
	if sensitiveIDParts[glued] {
		return true
	}
	for _, part := range parts {
		if sensitiveIDParts[part] ||
			sensitiveIDParts[strings.TrimSuffix(part, "s")] {
			return true
		}
	}
	return false
}

// credentialID reports whether an ID field is credential
// material by its own name, or a bare id under a
// credential parent ({"session": {"id": …}}).
func credentialID(key, lowered, parent string) bool {
	return sensitiveIDName(key) ||
		lowered == "id" && sensitiveIDName(parent)
}

// explicitObjectID reports whether an ID key names the
// granted object itself (document_id, documentId,
// document[id]) rather than the subscription record: a
// bare id, data[id] or subscription_id may name the
// record, so it never contradicts a grant's object
// (review 2026-12-28 second pass).
func explicitObjectID(key, lowered, parent string) bool {
	if principalKeys[parent] {
		return false
	}
	if lowered == "id" {
		switch parent {
		case "", "data", "result", "item", "record":
			return false
		}
		_, isGrantNoun := grantWords[normalizeWord(parent)]
		return !isGrantNoun
	}
	base := strings.TrimSuffix(lowered, "_id")
	if base == lowered && (strings.HasSuffix(key, "Id") ||
		strings.HasSuffix(key, "ID")) {
		base = strings.TrimSuffix(base, "id")
	}
	_, isGrantNoun := grantWords[normalizeWord(base)]
	return !isGrantNoun
}

// collectBodyIDs walks a parsed JSON value in document
// order and appends ID values found under id/*_id keys
// (string or integer values), plus bare UUIDs by shape.
// Principal-side IDs go to the second bucket, and IDs
// explicitly naming the granted object also go to the
// third (nil when the caller does not need them). A
// string ID carrying whitespace or controls is not an
// ID candidate.
func collectBodyIDs(value any, parentKey string, primary, principal, explicit *[]string) {
	add := func(bucket *[]string, id string) {
		if id == "" {
			return
		}
		for _, r := range id {
			if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
				return
			}
		}
		*bucket = append(*bucket, id)
	}
	switch v := value.(type) {
	case *jsonx.Object:
		for _, key := range v.Keys {
			item := v.Values[key]
			lowered := strings.ToLower(key)
			if isID, isPrincipal := idKeyKind(key, lowered); isID &&
				!credentialID(key, lowered, parentKey) {
				if s, ok := idString(item); ok {
					if isPrincipal || principalKeys[parentKey] {
						if !purePrincipalID(key, lowered, parentKey) {
							add(principal, s)
						}
					} else {
						add(primary, s)
						if explicit != nil &&
							explicitObjectID(key, lowered, parentKey) {
							add(explicit, s)
						}
					}
				}
			}
			// A wrapper inside a credential object does
			// not rename whose id it carries:
			// {"session": {"data": {"id": …}}} is still
			// the session id.
			childParent := lowered
			switch lowered {
			case "data", "result", "item", "record", "object",
				"response", "payload", "entry", "variables", "input":
				if sensitiveIDName(parentKey) {
					childParent = parentKey
				}
			}
			collectBodyIDs(item, childParent, primary, principal, explicit)
		}
	case []any:
		for _, item := range v {
			collectBodyIDs(item, parentKey, primary, principal, explicit)
		}
	case string:
		if uuidRe.MatchString(v) && !sensitiveIDName(parentKey) {
			if principalKeys[parentKey] {
				if !purePrincipalKeys[parentKey] {
					add(principal, v)
				}
			} else {
				add(primary, v)
			}
		}
	}
}

// idKeyKind reports whether a JSON key names an ID:
// "id", "*_id", or the camelCase spellings "*Id" / "*ID"
// (documentId, userID) that JS/GraphQL APIs emit. The
// camel suffix must be capitalised, so lookalikes ending
// in lowercase "id" (valid, grid) stay quiet. Principal
// reports whether the key names the caller/recipient side.
func idKeyKind(key, lowered string) (isID, principal bool) {
	if lowered == "id" || strings.HasSuffix(lowered, "_id") {
		return true, principalKeys[lowered]
	}
	if len(key) > 2 && (strings.HasSuffix(key, "Id") ||
		strings.HasSuffix(key, "ID")) {
		base := strings.ToLower(key[:len(key)-2])
		return true, principalKeys[base] || principalKeys[base+"_id"]
	}
	return false, false
}

// mergeIDs concatenates ID buckets in order, deduplicated
// by canonical form, keeping the first spelling seen.
func mergeIDs(buckets ...[]string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, bucket := range buckets {
		for _, id := range bucket {
			if key := canonicalID(id); !seen[key] {
				seen[key] = true
				out = append(out, id)
			}
		}
	}
	return out
}

// parseRequestBody parses a JSON request body once,
// returning its normalised action/type value and its ID
// buckets. A non-object or malformed body yields neither.
func parseRequestBody(body string) (action string, primary, principal []string) {
	action, _, primary, principal, _ = parseRequestBodyFull(body)
	return action, primary, principal
}

// parseRequestBodyFull also returns a body-carried method
// override (_method / method_override), the Rails/Laravel
// tunnelling spelling, and the IDs explicitly naming the
// granted object (see explicitObjectID).
func parseRequestBodyFull(body string) (action, override string, primary, principal, explicit []string) {
	if body == "" {
		return "", "", nil, nil, nil
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		// A form-encoded body is the same grant in the
		// other spelling frameworks bind
		// (action=follow&document_id=123); only JSON was
		// read, so the grant was invisible
		// (review 2026-12-28).
		return parseFormBody(body)
	}
	if obj, ok := parsed.(*jsonx.Object); ok {
		// `action` is the precise field, `type` the
		// fallback; keys bind case-insensitively and the
		// value tolerates padding, as a framework would.
		for _, want := range []string{"action", "type"} {
			for _, key := range obj.Keys {
				if !strings.EqualFold(key, want) {
					continue
				}
				if s, ok := obj.Values[key].(string); ok {
					action = normalizeWord(strings.TrimSpace(s))
				}
				break
			}
			if action != "" {
				break
			}
		}
		for _, key := range obj.Keys {
			if strings.EqualFold(key, "_method") ||
				strings.EqualFold(key, "method_override") {
				if s, ok := obj.Values[key].(string); ok {
					override = normalizeMethod(s)
				}
			}
		}
	}
	collectBodyIDs(parsed, "", &primary, &principal, &explicit)
	return action, override, primary, principal, explicit
}

// parseFormBody reads a form-encoded request body: every
// &-chunk must be a name=value pair with a field-shaped
// name and no raw whitespace, so prose mentioning the
// pair shape creates nothing. action is the precise
// field, type the fallback, as in the JSON spelling;
// document[id] binds like document_id, and principal-side
// IDs bucket last.
func parseFormBody(body string) (action, override string, primary, principal, explicit []string) {
	body = strings.TrimSpace(body)
	if body == "" || strings.ContainsAny(body, " \t\r\n") {
		return "", "", nil, nil, nil
	}
	var typeAction string
	recognised := false
	for _, pair := range strings.Split(body, "&") {
		name, value, ok := strings.Cut(pair, "=")
		if !ok || name == "" {
			return "", "", nil, nil, nil
		}
		decodedName, err := url.QueryUnescape(name)
		if err != nil {
			return "", "", nil, nil, nil
		}
		for _, r := range decodedName {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' || r == '_' || r == '-' ||
				r == '.' || r == '[' || r == ']') {
				return "", "", nil, nil, nil
			}
		}
		decodedValue, err := url.QueryUnescape(value)
		if err != nil {
			continue
		}
		switch strings.ToLower(decodedName) {
		case "action":
			recognised = true
			if action == "" {
				action = normalizeWord(strings.TrimSpace(decodedValue))
			}
			continue
		case "type":
			recognised = true
			if typeAction == "" {
				typeAction = normalizeWord(strings.TrimSpace(decodedValue))
			}
			continue
		case "_method", "method_override":
			recognised = true
			override = normalizeMethod(decodedValue)
			continue
		}
		// document[id] binds like document_id; a
		// principal parent (user[id]) buckets last.
		key, parent := decodedName, ""
		if i := strings.Index(decodedName, "["); i > 0 &&
			strings.HasSuffix(decodedName, "]") {
			parent = strings.ToLower(decodedName[:i])
			key = decodedName[i+1 : len(decodedName)-1]
		}
		if isID, isPrincipal := idKeyKind(key, strings.ToLower(key)); isID &&
			!credentialID(key, strings.ToLower(key), parent) {
			recognised = true
			if decodedValue == "" ||
				strings.ContainsAny(decodedValue, " \t\r\n") {
				continue
			}
			if isPrincipal || principalKeys[parent] ||
				principalKeys[strings.ToLower(key)] {
				if !purePrincipalID(key, strings.ToLower(key), parent) {
					principal = append(principal, decodedValue)
				}
			} else {
				primary = append(primary, decodedValue)
				if explicitObjectID(key, strings.ToLower(key), parent) {
					explicit = append(explicit, decodedValue)
				}
			}
		}
	}
	if !recognised {
		return "", "", nil, nil, nil
	}
	if action == "" {
		action = typeAction
	}
	return action, override, primary, principal, explicit
}

// bodyAction reads a top-level JSON request-body field
// `action` (or `type`) and returns its normalised value, or
// "" when the body is not a JSON object with such a string
// field.
func bodyAction(body string) string {
	action, _, _ := parseRequestBody(body)
	return action
}

// exchangeInfo is the per-exchange precomputation Analyze
// shares across every grant: normalised method/identity/
// host, path segments and family, body action and request
// IDs are derived once, and response delivery data is
// loaded lazily once — never re-parsed or re-scanned per
// grant, which made many grants over large bodies
// quadratic in body size.
type exchangeInfo struct {
	ex          models.Exchange
	method      string
	identityKey string
	host        string
	segments    []string
	normSegs    []string // normalizeWord per segment, computed once
	familyKey   string
	family      string
	action      string
	hasBodyIDs  bool
	reqIDs      []string
	primaryIDs  []string // path + non-principal body IDs
	bodyObjIDs  []string // body IDs explicitly naming the object

	respLoaded       bool
	respIDs          map[string]bool // canonical primary ID values in the response
	respPrincipalIDs map[string]bool // canonical principal-side ID values
	respTokens       map[string]bool // exact-case 8+ char tokens in the response
	respHexTokens    map[string]bool // lower-cased UUID/ObjectId-shaped tokens
}

func buildInfo(ex models.Exchange) *exchangeInfo {
	info := &exchangeInfo{
		ex:          ex,
		method:      normalizeMethod(ex.Method),
		identityKey: normalizeLabel(ex.IdentityLabel),
	}
	override := ""
	if parsed, err := url.Parse(ex.URL); err == nil {
		info.segments = segmentsFromParsed(parsed)
		info.host = hostKey(parsed)
		q := parsed.Query()
		override = normalizeMethod(q.Get("_method"))
		if override == "" {
			override = normalizeMethod(q.Get("method_override"))
		}
	}
	info.normSegs = make([]string, len(info.segments))
	for i, seg := range info.segments {
		info.normSegs[i] = normalizeWord(seg)
	}
	info.familyKey, info.family = familyFromSegments(info.segments)
	action, bodyOverride, primary, principal, explicit := parseRequestBodyFull(ex.RequestBody)
	info.bodyObjIDs = mergeIDs(explicit)
	info.action = action
	info.hasBodyIDs = len(primary)+len(principal) > 0
	if override == "" {
		override = bodyOverride
	}
	if override == "" {
		for _, name := range []string{
			"X-HTTP-Method-Override", "X-Method-Override",
		} {
			if v, ok := models.HeaderValue(ex.RequestHeaders, name); ok {
				override = normalizeMethod(v)
				break
			}
		}
	}
	// A POST tunnelling PUT/PATCH/DELETE is that method:
	// POST .../follow?_method=DELETE revokes, it does not
	// create a second grant.
	if info.method == "POST" {
		switch override {
		case "PUT", "PATCH", "DELETE":
			info.method = override
		}
	}
	pathIDs := []string{}
	for i, seg := range info.segments {
		// An ID under a credential resource
		// (/sessions/{id}/share) is the session, not
		// the granted object.
		if isIDShaped(seg) &&
			!(i > 0 && sensitiveIDName(info.segments[i-1])) {
			pathIDs = append(pathIDs, seg)
		}
	}
	// Path IDs first, then body IDs with principal-side
	// IDs last; the response body is never consulted for
	// attribution: it names the new subscription record,
	// not the granted object.
	info.primaryIDs = mergeIDs(pathIDs, primary)
	info.reqIDs = mergeIDs(pathIDs, primary, principal)
	return info
}

// touchesObject reports whether the request names the
// object. Principal-side IDs count only when the request
// names no primary object: {"user_id": 123} can unfollow
// user 123, but {"user_id": 123, "document_id": 999} does
// not touch document 123.
func (info *exchangeInfo) touchesObject(objectID string) bool {
	for _, id := range info.primaryIDs {
		if sameID(id, objectID) {
			return true
		}
	}
	if len(info.primaryIDs) > 0 {
		return false
	}
	for _, id := range info.reqIDs {
		if sameID(id, objectID) {
			return true
		}
	}
	return false
}

// loadResponse derives the delivery data of an exchange
// once: the canonical ID values its JSON response carries
// under id/*_id keys (or as bare UUIDs), and its
// boundary-delimited 8+ character tokens. An id field
// quoted in prose or a log line is not a JSON field and
// delivers nothing.
func (info *exchangeInfo) loadResponse() {
	if info.respLoaded {
		return
	}
	info.respLoaded = true
	info.respIDs = map[string]bool{}
	info.respPrincipalIDs = map[string]bool{}
	info.respTokens = map[string]bool{}
	info.respHexTokens = map[string]bool{}
	body := info.ex.ResponseBody
	if body == "" {
		return
	}
	if parsed, err := jsonx.Parse([]byte(body)); err == nil {
		var primary, principal []string
		collectBodyIDs(parsed, "", &primary, &principal, nil)
		for _, id := range primary {
			if len(info.respIDs) < 200000 {
				info.respIDs[canonicalID(id)] = true
			}
		}
		for _, id := range principal {
			if len(info.respPrincipalIDs) < 200000 {
				info.respPrincipalIDs[canonicalID(id)] = true
			}
		}
	}
	start := -1
	flush := func(end int) {
		if start >= 0 && end-start >= 8 && end-start <= 128 &&
			len(info.respTokens) < 50000 {
			// Exact case: a case-variant token is a
			// different identifier, and lower-casing
			// both sides fabricated deliveries. Only
			// hex IDs (UUID/ObjectId) compare
			// case-insensitively, via the second set.
			token := body[start:end]
			info.respTokens[token] = true
			if uuidRe.MatchString(token) || objectIDRe.MatchString(token) {
				info.respHexTokens[strings.ToLower(token)] = true
			}
		}
		start = -1
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' {
			if start < 0 {
				start = i
			}
		} else {
			flush(i)
		}
	}
	flush(len(body))
}

// detectKind returns the grant kind a request creates, or "" when
// it creates none. A revocation (an un- word in the path or the
// body action) is never a grant. The body action is the precise
// signal on generic endpoints (POST /api/notifications with
// {"action": "subscribe"} is a subscribe, not a notify), so it is
// consulted before the path. Path segments are the fallback;
// "export" alone is a read and counts only together with a
// schedule word; the collection nouns "notifications" and "alerts"
// count on the path only when the request also names an object,
// because creating a notification is not a grant.
func detectKindInfo(info *exchangeInfo) string {
	if info.method != "POST" && info.method != "PUT" {
		return ""
	}
	for _, word := range info.normSegs {
		if _, ok := revokeWords[word]; ok || cancelWords[word] {
			return ""
		}
	}
	if _, ok := revokeWords[info.action]; ok || cancelWords[info.action] {
		return ""
	}
	if kind, ok := grantWords[info.action]; ok {
		return kind
	}
	hasSchedule := false
	for _, w := range info.normSegs {
		if w == "schedule" || w == "scheduled" || w == "recurring" {
			hasSchedule = true
		}
	}
	for i, word := range info.normSegs {
		if word == "export" {
			if hasSchedule {
				return "schedule"
			}
			continue
		}
		if kind, ok := grantWords[word]; ok {
			if kind == "notify" || kind == "alert" {
				// The object must come first
				// (/documents/{id}/notifications) or in
				// the body: /notifications/{id}/read
				// names a notification, not a grant.
				idBefore := false
				for j, seg := range info.segments[:i] {
					if isIDShaped(seg) &&
						!(j > 0 && sensitiveIDName(info.segments[j-1])) {
						idBefore = true
					}
				}
				if !idBefore && !info.hasBodyIDs {
					continue
				}
			}
			return kind
		}
	}
	return ""
}

// detectRevocationInfo returns the grant kind a request
// revokes, or "" when it revokes none. A DELETE on any path
// is a candidate revocation (its family is matched against
// the grant); a POST/PUT needs an explicit un- word.
func detectRevocationInfo(info *exchangeInfo) (kind string, explicit bool) {
	if info.method == "DELETE" {
		return "", true // kind resolved by family match in Analyze
	}
	if info.method != "POST" && info.method != "PUT" {
		return "", false
	}
	for _, word := range info.normSegs {
		if kind, ok := revokeWords[word]; ok {
			return kind, true
		}
	}
	if kind, ok := revokeWords[info.action]; ok {
		return kind, true
	}
	// Cancel form: the cancel word ends the grant kind
	// named beside it (.../subscribe/cancel).
	cancel := cancelWords[info.action]
	for _, word := range info.normSegs {
		if cancelWords[word] {
			cancel = true
		}
	}
	if cancel {
		for _, word := range info.normSegs {
			if kind, ok := grantWords[word]; ok {
				return kind, true
			}
		}
		if kind, ok := grantWords[info.action]; ok {
			return kind, true
		}
		return "", true
	}
	return "", false
}

// isRevocationTraffic reports whether an exchange is
// revocation-shaped (DELETE, un- action, cancel route):
// such traffic names the object to end the grant, so it is
// neither a post-revocation delivery nor a re-check.
func isRevocationTraffic(info *exchangeInfo) bool {
	_, explicit := detectRevocationInfo(info)
	return explicit
}

func detectRevocation(ex models.Exchange) (kind string, explicit bool) {
	return detectRevocationInfo(buildInfo(ex))
}

// idString renders a JSON value as an ID candidate when it is a
// string or an integer.
func idString(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case json.Number:
		if _, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
			return v.String(), true
		}
		return "", false
	default:
		return "", false
	}
}

// responseDeliversInfo reports whether a response still
// serves the granted object: the object ID as a path
// segment of the request URL, or in the response body — as
// an id/*_id JSON value (parsed, so an id field quoted in
// prose delivers nothing), or, for IDs of 8+ characters, as
// a boundary-delimited token. A long ID glued inside a
// longer token is a different identifier; short IDs are
// never matched by bare substring: a body like
// {"count": 3} must not count as delivery of object "3".
func responseDeliversInfo(info *exchangeInfo, objectID string) bool {
	// Delivery needs content (review 2026-12-27): a
	// 204/empty body naming the object in its own URL
	// delivered nothing.
	if strings.TrimSpace(info.ex.ResponseBody) == "" {
		return false
	}
	for i, seg := range info.segments {
		if sameID(seg, objectID) &&
			!(i > 0 && sensitiveIDName(info.segments[i-1])) {
			return true
		}
	}
	if info.ex.ResponseBody == "" {
		return false
	}
	info.loadResponse()
	if info.respIDs[canonicalID(objectID)] {
		return true
	}
	if len(info.respIDs) == 0 && info.respPrincipalIDs[canonicalID(objectID)] {
		return true
	}
	if len(objectID) < 8 {
		return false
	}
	tokenShaped := true
	for i := 0; i < len(objectID); i++ {
		c := objectID[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_') {
			tokenShaped = false
			break
		}
	}
	if tokenShaped && len(objectID) <= 128 {
		if info.respTokens[objectID] {
			return true
		}
		// Hex IDs alone compare case-insensitively.
		return (uuidRe.MatchString(objectID) ||
			objectIDRe.MatchString(objectID)) &&
			info.respHexTokens[strings.ToLower(objectID)]
	}
	// An ID carrying other characters (a dotted slug, say),
	// or a token longer than the token index holds, needs
	// a boundary-delimited substring occurrence.
	body := info.ex.ResponseBody
	for from := 0; ; {
		i := strings.Index(body[from:], objectID)
		if i < 0 {
			return false
		}
		i += from
		beforeOK := i == 0 || !isTokenByte(body[i-1])
		after := i + len(objectID)
		afterOK := after == len(body) || !isTokenByte(body[after])
		if beforeOK && afterOK {
			return true
		}
		from = i + 1
	}
}

func isTokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '-' || c == '_'
}

func responseDelivers(ex models.Exchange, objectID string) bool {
	return responseDeliversInfo(buildInfo(ex), objectID)
}

// beneficiaryFor names who receives the grant's future
// deliveries: the caller (self), a named recipient (other, for
// shares), or an external URL (webhook). Values are never
// recorded.
func beneficiaryFor(kind string) string {
	switch kind {
	case "share":
		return BeneficiaryOther
	case "webhook":
		return BeneficiaryExternal
	default:
		return BeneficiarySelf
	}
}

// Grant is one standing grant found in the recordings, with its
// lifetime verdict.
type Grant struct {
	IdentityLabel    string
	Kind             string
	Beneficiary      string
	ObjectID         string // "" when unattributable (unscoped); secret-shaped IDs render "{redacted}"
	Family           string // display path template of the creating request
	Endpoint         string // "METHOD /path/{id}/..." of the creating request
	CreatedIndex     int
	RevokedIndex     int // -1 when never revoked in the recording
	DeliveryAfterRev bool
	Revalidated      bool
	Verdict          string
}

// Detail explains the grant in one sentence. Every
// interpolated value is sanitised here as well as in
// Analyze, so no field can inject lines or echo a
// secret-shaped ID into a report.
func (g Grant) Detail() string {
	kind := normalizeLabel(g.Kind)
	if kind == "" {
		kind = "grant"
	}
	if hasSecretPrefix(kind) {
		kind = "{redacted}"
	}
	if runes := []rune(kind); len(runes) > 64 {
		kind = string(runes[:64]) + "…"
	}
	identity := displayLabel(normalizeLabel(g.IdentityLabel))
	object := displayObjectID(g.ObjectID)
	if g.ObjectID == "" {
		object = "(unscoped — no object ID in the request)"
	}
	// A hand-built Grant whose fields refute its verdict
	// prints the inconclusive wording, never the claim
	// (review 2026-12-26).
	verdict := g.Verdict
	if verdict == VerdictOutlivesRevocation && g.RevokedIndex < 0 {
		verdict = VerdictInconclusive
	}
	if verdict == VerdictRevokedCleanly && g.RevokedIndex < 0 {
		verdict = VerdictInconclusive
	}
	switch verdict {
	case VerdictOutlivesRevocation:
		return fmt.Sprintf("%s grant by %s on object %s was revoked (exchange %d) but a later exchange still delivered the object — the grant outlived its revocation (cf. CVE-2026-66000)", kind, identity, object, g.RevokedIndex)
	case VerdictRevokedCleanly:
		return fmt.Sprintf("%s grant by %s on object %s was revoked (exchange %d) and no later exchange delivered the object", kind, identity, object, g.RevokedIndex)
	case VerdictRevalidated:
		return fmt.Sprintf("%s grant by %s on object %s was never revoked in the recording, but a later exchange re-checked permission on the object (401/403/404)", kind, identity, object)
	case VerdictUnvalidated:
		return fmt.Sprintf("%s grant by %s on object %s was created and never revoked or re-checked in the recording — no evidence the grant is ever re-validated", kind, identity, object)
	default: // VerdictInconclusive
		if g.ObjectID == "" {
			return fmt.Sprintf("%s grant by %s names no object ID in its request, so its lifetime cannot be tracked", kind, identity)
		}
		return fmt.Sprintf("%s grant by %s on object %s was refused at creation, so no grant took effect", kind, identity, object)
	}
}

func is2xx(status int) bool { return status >= 200 && status < 300 }

// Analyze inventories the standing grants in the recorded
// exchanges, in first-seen (chronological) order — the order is
// the lifetime, so it is kept, not sorted.
//
// Lifetime traffic must belong to the grant: the same
// (normalised, non-blank) identity and a non-contradicting
// host. Another host's unfollow, delivery or re-check is
// another service's traffic and fabricates nothing here.
// An ambiguous revocation — a DELETE that names the grant
// kind or route but no object — revokes at most one grant
// (the earliest matching, plus its exact duplicates):
// one subscription-record DELETE cannot revoke every
// same-kind grant at once.
func Analyze(exchanges []models.Exchange) []Grant {
	infos := make([]*exchangeInfo, len(exchanges))
	for i, ex := range exchanges {
		infos[i] = buildInfo(ex)
	}
	grants := []Grant{}
	// Aggregation keys live beside the grants, never in
	// them: the full identity key and host (display forms
	// may be redacted or truncated) and the exact family
	// key (the display family is bounded) must not ride
	// into rendered output, %+v included.
	type grantKeys struct{ identity, host, family string }
	keys := []grantKeys{}
	for i, info := range infos {
		kind := detectKindInfo(info)
		if kind == "" {
			continue
		}
		objectID := ""
		if len(info.reqIDs) > 0 {
			objectID = info.reqIDs[0]
		}
		grants = append(grants, Grant{
			IdentityLabel: displayLabel(info.identityKey),
			Kind:          kind,
			Beneficiary:   beneficiaryFor(kind),
			ObjectID:      objectID,
			Family:        info.family,
			Endpoint:      info.method + " " + info.family,
			CreatedIndex:  i,
			RevokedIndex:  -1,
		})
		keys = append(keys, grantKeys{info.identityKey, info.host, info.familyKey})
	}

	// trackable reports whether a grant has a lifetime to
	// follow: an attributed object, a creation that took
	// effect, and a named identity to aggregate under.
	trackable := func(gi int) bool {
		g := &grants[gi]
		return g.ObjectID != "" && keys[gi].identity != "" &&
			is2xx(exchanges[g.CreatedIndex].Status)
	}
	belongs := func(info *exchangeInfo, gi int) bool {
		return info.identityKey == keys[gi].identity &&
			hostsMatch(info.host, keys[gi].host)
	}

	// First explicit (object-named) revocation per grant,
	// so an ambiguous DELETE is never claimed for a grant
	// that was already revoked before it.
	explicitRevoked := make([]int, len(grants))
	for gi := range grants {
		explicitRevoked[gi] = -1
		g := &grants[gi]
		if !trackable(gi) {
			continue
		}
		for j := g.CreatedIndex + 1; j < len(infos); j++ {
			if belongs(infos[j], gi) &&
				revokesInfo(infos[j], g, keys[gi].family) &&
				!ambiguousRevocation(infos[j], keys[gi].family) {
				explicitRevoked[gi] = j
				break
			}
		}
	}
	// Claim each ambiguous revocation for the earliest
	// matching grant (and its exact duplicates: same
	// identity, host, kind and object) still unrevoked at
	// that point. One DELETE, one grant.
	claimed := make([]int, len(grants))
	for gi := range claimed {
		claimed[gi] = -1
	}
	for j, info := range infos {
		if info.method != "DELETE" || !is2xx(info.ex.Status) {
			continue
		}
		// An ID naming one grant's object revokes that
		// grant, not merely the earliest: DELETE
		// /follows/999 beside grants on 123 and 999 is
		// about 999. Only a truly unnamed revocation
		// falls back to the earliest matching grant.
		earliest := -1
		for _, objectMatch := range []bool{true, false} {
			for gi := range grants {
				g := &grants[gi]
				if g.CreatedIndex >= j || !trackable(gi) ||
					claimed[gi] != -1 ||
					(explicitRevoked[gi] != -1 && explicitRevoked[gi] < j) ||
					!belongs(info, gi) ||
					!revokesInfo(info, g, keys[gi].family) ||
					!ambiguousRevocation(info, keys[gi].family) ||
					(objectMatch && !info.touchesObject(g.ObjectID)) {
					continue
				}
				earliest = gi
				break
			}
			if earliest != -1 {
				break
			}
		}
		if earliest == -1 {
			continue
		}
		first := &grants[earliest]
		for gi := range grants {
			g := &grants[gi]
			if g.CreatedIndex < j && trackable(gi) && claimed[gi] == -1 &&
				keys[gi].identity == keys[earliest].identity &&
				hostsMatch(keys[gi].host, keys[earliest].host) && g.Kind == first.Kind &&
				sameID(g.ObjectID, first.ObjectID) &&
				belongs(info, gi) && revokesInfo(info, g, keys[gi].family) &&
				ambiguousRevocation(info, keys[gi].family) {
				claimed[gi] = j
			}
		}
	}

	rawIDs := make([]string, len(grants))
	for gi := range grants {
		rawIDs[gi] = grants[gi].ObjectID
	}
	// regranted reports whether the same grant (identity,
	// host, kind, object) was created again after this
	// grant's revocation and before exchange j: delivery
	// under the fresh grant is legitimate, not this grant
	// outliving its revocation.
	regranted := func(gi, revoked, j int) bool {
		for gj := range grants {
			other := &grants[gj]
			if gj != gi && other.CreatedIndex > revoked &&
				other.CreatedIndex < j &&
				keys[gj].identity == keys[gi].identity &&
				hostsMatch(keys[gj].host, keys[gi].host) &&
				other.Kind == grants[gi].Kind &&
				sameID(rawIDs[gj], rawIDs[gi]) &&
				is2xx(exchanges[other.CreatedIndex].Status) {
				return true
			}
		}
		return false
	}
	for gi := range grants {
		g := &grants[gi]
		switch {
		case g.ObjectID == "" || !is2xx(exchanges[g.CreatedIndex].Status):
			g.Verdict = VerdictInconclusive
		case keys[gi].identity == "":
			// Created, but under no named identity: no
			// later traffic can be attributed to it.
			g.Verdict = VerdictUnvalidated
		default:
			for j := g.CreatedIndex + 1; j < len(infos); j++ {
				info := infos[j]
				if !belongs(info, gi) {
					continue
				}
				if g.RevokedIndex == -1 && revokesInfo(info, g, keys[gi].family) &&
					(!ambiguousRevocation(info, keys[gi].family) || claimed[gi] == j) {
					g.RevokedIndex = j
					continue
				}
				if g.RevokedIndex != -1 {
					if is2xx(info.ex.Status) &&
						!isRevocationTraffic(info) &&
						detectKindInfo(info) == "" &&
						!regranted(gi, g.RevokedIndex, j) &&
						responseDeliversInfo(info, rawIDs[gi]) {
						g.DeliveryAfterRev = true
					}
					continue
				}
				if info.touchesObject(rawIDs[gi]) &&
					!isRevocationTraffic(info) &&
					detectKindInfo(info) == "" &&
					(info.ex.Status == 401 ||
						info.ex.Status == 403 || info.ex.Status == 404) {
					g.Revalidated = true
				}
			}
			switch {
			case g.RevokedIndex != -1 && g.DeliveryAfterRev:
				g.Verdict = VerdictOutlivesRevocation
			case g.RevokedIndex != -1:
				g.Verdict = VerdictRevokedCleanly
			case g.Revalidated:
				g.Verdict = VerdictRevalidated
			default:
				g.Verdict = VerdictUnvalidated
			}
		}
		// Tracking is done: the rendered object ID is
		// redacted if it is secret-shaped or over-long.
		g.ObjectID = displayObjectID(g.ObjectID)
	}
	return grants
}

// ambiguousRevocation reports whether a revoking exchange
// names no object: a DELETE on the grant route with no ID
// named, or a subscription-record DELETE naming only the
// kind. Such a revocation is claimed for one grant, not
// applied to every match.
func ambiguousRevocation(info *exchangeInfo, family string) bool {
	if info.method != "DELETE" {
		return false
	}
	if info.familyKey == family {
		return len(info.reqIDs) == 0
	}
	return true
}

// revokesInfo reports whether an exchange revokes grant g.
// A DELETE matches by endpoint family (the grant's route,
// IDs collapsed) — or, for the subscription-record form
// (DELETE /api/follows/{id}, where the path ID names the
// subscription, not the object), by a path segment naming
// the same grant kind. An explicit un- action matches by
// kind and object.
func revokesInfo(info *exchangeInfo, g *Grant, family string) bool {
	// A refused revocation (403/500) revoked nothing:
	// only a 2xx revocation counts, mirroring creation
	// and delivery.
	if !is2xx(info.ex.Status) {
		return false
	}
	if info.method == "DELETE" {
		if info.familyKey == family {
			// A DELETE on the grant route for a different
			// object is not this grant's revocation.
			if len(info.reqIDs) == 0 {
				return true // DELETE with no object named
			}
			return info.touchesObject(g.ObjectID)
		}
		// Subscription-record form: the DELETE names the
		// kind, not the object
		// (DELETE /api/follows/{subscription-id}). But a
		// body explicitly naming a different object
		// (document_id=999) is about that object, never
		// this grant (review 2026-12-28 second pass).
		if len(info.bodyObjIDs) > 0 {
			namesObject := false
			for _, id := range info.bodyObjIDs {
				if sameID(id, g.ObjectID) {
					namesObject = true
				}
			}
			if !namesObject {
				return false
			}
		}
		for _, word := range info.normSegs {
			if kind, ok := grantWords[word]; ok && kind == g.Kind {
				return true
			}
		}
		return false
	}
	kind, explicit := detectRevocationInfo(info)
	if !explicit || kind == "" || kind != g.Kind {
		return false
	}
	return info.touchesObject(g.ObjectID)
}

// revokes is revokesInfo over a raw exchange, with ids
// overriding the exchange's extracted request IDs.
func revokes(ex models.Exchange, g *Grant, ids []string) bool {
	info := buildInfo(ex)
	if ids != nil {
		info.reqIDs = ids
		info.primaryIDs = ids
		info.bodyObjIDs = nil
	}
	return revokesInfo(info, g, g.Family)
}
