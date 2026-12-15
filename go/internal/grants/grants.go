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
//     response body as an id/*_id JSON value — or any substring
//     for IDs of 8+ characters). This is the offline-measurable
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
// or the webhook URL.
package grants

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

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
}

// revokeWords maps a normalised path segment or body action to the
// grant kind it revokes.
var revokeWords = map[string]string{
	"unfollow":    "follow",
	"unsubscribe": "subscribe",
	"unwatch":     "watch",
	"unshare":     "share",
}

// normalizeWord lowercases a path segment or action value and
// strips separators, so "saved-search", "saved_search" and
// "SavedSearch" all land on "savedsearch".
func normalizeWord(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, "_", "")
	return s
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

// pathSegments returns the URL path segments of an exchange.
func pathSegments(rawURL string) []string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	out := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

// pathTemplate renders a URL path with ID-shaped segments
// collapsed, so /documents/123/follow and /documents/456/follow
// share one family. The method is deliberately excluded: a
// DELETE revokes a POST-created grant on the same route.
func pathTemplate(rawURL string) string {
	segments := pathSegments(rawURL)
	for i, seg := range segments {
		if isIDShaped(seg) {
			segments[i] = "{id}"
		} else {
			segments[i] = models.FoldPathSegment(seg)
		}
	}
	return "/" + strings.Join(segments, "/")
}

// bodyAction reads a top-level JSON request-body field `action`
// (or `type`) and returns its normalised value, or "" when the
// body is not a JSON object with such a string field.
func bodyAction(body string) string {
	if body == "" {
		return ""
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		return ""
	}
	obj, ok := parsed.(*jsonx.Object)
	if !ok {
		return ""
	}
	for _, key := range []string{"action", "type"} {
		if v, ok := obj.Values[key]; ok {
			if s, ok := v.(string); ok {
				return normalizeWord(s)
			}
		}
	}
	return ""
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
func detectKind(ex models.Exchange) string {
	method := strings.ToUpper(ex.Method)
	if method != "POST" && method != "PUT" {
		return ""
	}
	for _, seg := range pathSegments(ex.URL) {
		if _, ok := revokeWords[normalizeWord(seg)]; ok {
			return ""
		}
	}
	if _, ok := revokeWords[bodyAction(ex.RequestBody)]; ok {
		return ""
	}
	if kind, ok := grantWords[bodyAction(ex.RequestBody)]; ok {
		return kind
	}
	segments := pathSegments(ex.URL)
	hasSchedule := false
	for _, seg := range segments {
		if w := normalizeWord(seg); w == "schedule" || w == "scheduled" || w == "recurring" {
			hasSchedule = true
		}
	}
	for _, seg := range segments {
		word := normalizeWord(seg)
		if word == "export" {
			if hasSchedule {
				return "schedule"
			}
			continue
		}
		if kind, ok := grantWords[word]; ok {
			if kind == "notify" || kind == "alert" {
				if len(requestObjectIDs(ex)) == 0 {
					continue
				}
			}
			return kind
		}
	}
	return ""
}

// detectRevocation returns the grant kind a request revokes, or
// "" when it revokes none. A DELETE on any path is a candidate
// revocation (its family is matched against the grant); a
// POST/PUT needs an explicit un- word.
func detectRevocation(ex models.Exchange) (kind string, explicit bool) {
	method := strings.ToUpper(ex.Method)
	if method == "DELETE" {
		return "", true // kind resolved by family match in Analyze
	}
	if method != "POST" && method != "PUT" {
		return "", false
	}
	for _, seg := range pathSegments(ex.URL) {
		if kind, ok := revokeWords[normalizeWord(seg)]; ok {
			return kind, true
		}
	}
	if kind, ok := revokeWords[bodyAction(ex.RequestBody)]; ok {
		return kind, true
	}
	return "", false
}

// requestObjectIDs returns the IDs named in a request —
// ID-shaped path segments first, then JSON request-body IDs
// under id/*_id keys (the ownership extraction rule). The
// response body is never consulted: it names the new
// subscription record, not the granted object.
func requestObjectIDs(ex models.Exchange) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, seg := range pathSegments(ex.URL) {
		if isIDShaped(seg) {
			add(seg)
		}
	}
	if ex.RequestBody != "" {
		if parsed, err := jsonx.Parse([]byte(ex.RequestBody)); err == nil {
			collectBodyIDs(parsed, &out, seen)
		}
	}
	return out
}

// collectBodyIDs walks a parsed JSON value in document order and
// appends ID-shaped values found under id/*_id keys, mirroring
// ownership's idsFromJSON rule (string or integer values).
func collectBodyIDs(value any, out *[]string, seen map[string]bool) {
	switch v := value.(type) {
	case *jsonx.Object:
		for _, key := range v.Keys {
			item := v.Values[key]
			lowered := strings.ToLower(key)
			if lowered == "id" || strings.HasSuffix(lowered, "_id") {
				if s, ok := idString(item); ok && s != "" {
					if !seen[s] {
						seen[s] = true
						*out = append(*out, s)
					}
				}
			}
			collectBodyIDs(item, out, seen)
		}
	case []any:
		for _, item := range v {
			collectBodyIDs(item, out, seen)
		}
	case string:
		if uuidRe.MatchString(v) && !seen[v] {
			seen[v] = true
			*out = append(*out, v)
		}
	}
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

// responseDelivers reports whether a response still serves the
// granted object: the object ID as a path segment of the request
// URL, or in the response body — as an id/*_id JSON value, or
// (for IDs of 8+ characters, where substring collision is
// negligible) any substring. Short numeric IDs are never matched
// by bare substring: a body like {"count": 3} must not count as
// delivery of object "3".
func responseDelivers(ex models.Exchange, objectID string) bool {
	for _, seg := range pathSegments(ex.URL) {
		if seg == objectID {
			return true
		}
	}
	body := ex.ResponseBody
	if body == "" {
		return false
	}
	if len(objectID) >= 8 && strings.Contains(body, objectID) {
		return true
	}
	// id/*_id JSON value: "id": 3, "document_id": "abc", …
	pattern := `(?i)"(?:[^"]*_)?id"\s*:\s*"?` + regexp.QuoteMeta(objectID) + `(?:"|[\s,}\]])`
	matched, err := regexp.MatchString(pattern, body)
	return err == nil && matched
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
	ObjectID         string // "" when unattributable (unscoped)
	Family           string // path template of the creating request
	Endpoint         string // "METHOD /path/{id}/..." of the creating request
	CreatedIndex     int
	RevokedIndex     int // -1 when never revoked in the recording
	DeliveryAfterRev bool
	Revalidated      bool
	Verdict          string
}

// Detail explains the grant in one sentence.
func (g Grant) Detail() string {
	object := g.ObjectID
	if object == "" {
		object = "(unscoped — no object ID in the request)"
	}
	switch g.Verdict {
	case VerdictOutlivesRevocation:
		return fmt.Sprintf("%s grant by %s on object %s was revoked (exchange %d) but a later exchange still delivered the object — the grant outlived its revocation (cf. CVE-2026-66000)", g.Kind, g.IdentityLabel, object, g.RevokedIndex)
	case VerdictRevokedCleanly:
		return fmt.Sprintf("%s grant by %s on object %s was revoked (exchange %d) and no later exchange delivered the object", g.Kind, g.IdentityLabel, object, g.RevokedIndex)
	case VerdictRevalidated:
		return fmt.Sprintf("%s grant by %s on object %s was never revoked in the recording, but a later exchange re-checked permission on the object (401/403/404)", g.Kind, g.IdentityLabel, object)
	case VerdictUnvalidated:
		return fmt.Sprintf("%s grant by %s on object %s was created and never revoked or re-checked in the recording — no evidence the grant is ever re-validated", g.Kind, g.IdentityLabel, object)
	default: // VerdictInconclusive
		if g.ObjectID == "" {
			return fmt.Sprintf("%s grant by %s names no object ID in its request, so its lifetime cannot be tracked", g.Kind, g.IdentityLabel)
		}
		return fmt.Sprintf("%s grant by %s on object %s was refused at creation, so no grant took effect", g.Kind, g.IdentityLabel, object)
	}
}

// Analyze inventories the standing grants in the recorded
// exchanges, in first-seen (chronological) order — the order is
// the lifetime, so it is kept, not sorted.
func Analyze(exchanges []models.Exchange) []Grant {
	grants := []Grant{}
	for i, ex := range exchanges {
		kind := detectKind(ex)
		if kind == "" {
			continue
		}
		objectIDs := requestObjectIDs(ex)
		objectID := ""
		if len(objectIDs) > 0 {
			objectID = objectIDs[0]
		}
		grant := Grant{
			IdentityLabel: ex.IdentityLabel,
			Kind:          kind,
			Beneficiary:   beneficiaryFor(kind),
			ObjectID:      objectID,
			Family:        pathTemplate(ex.URL),
			Endpoint:      strings.ToUpper(ex.Method) + " " + pathTemplate(ex.URL),
			CreatedIndex:  i,
			RevokedIndex:  -1,
		}
		grants = append(grants, grant)
	}

	// Lifetime pass: for each grant, scan the later exchanges of
	// the same identity for revocation, post-revocation delivery,
	// and permission re-checks on the granted object. Request
	// object IDs are extracted once per exchange up front — the
	// pass is O(grants x exchanges) and must not re-parse JSON
	// bodies on every pair.
	reqIDs := make([][]string, len(exchanges))
	for i := range exchanges {
		reqIDs[i] = requestObjectIDs(exchanges[i])
	}
	for gi := range grants {
		g := &grants[gi]
		if g.ObjectID == "" {
			g.Verdict = VerdictInconclusive
			continue
		}
		created := exchanges[g.CreatedIndex]
		if created.Status < 200 || created.Status >= 300 {
			g.Verdict = VerdictInconclusive
			continue
		}
		for j := g.CreatedIndex + 1; j < len(exchanges); j++ {
			ex := exchanges[j]
			if ex.IdentityLabel != g.IdentityLabel {
				continue
			}
			touchesObject := false
			for _, id := range reqIDs[j] {
				if id == g.ObjectID {
					touchesObject = true
					break
				}
			}
			if g.RevokedIndex == -1 && revokes(ex, g, reqIDs[j]) {
				g.RevokedIndex = j
				continue
			}
			if g.RevokedIndex != -1 {
				if ex.Status >= 200 && ex.Status < 300 && responseDelivers(ex, g.ObjectID) {
					g.DeliveryAfterRev = true
				}
				continue
			}
			if touchesObject && (ex.Status == 401 || ex.Status == 403 || ex.Status == 404) {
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
	return grants
}

// revokes reports whether ex revokes grant g. A DELETE matches
// by endpoint family (the grant's route, IDs collapsed) — or, for
// the subscription-record form (DELETE /api/follows/{id}, where
// the path ID names the subscription, not the object), by a path
// segment naming the same grant kind. An explicit un- action
// matches by kind and object. ids are ex's pre-extracted request
// object IDs.
func revokes(ex models.Exchange, g *Grant, ids []string) bool {
	// A refused revocation (403/500) revoked nothing:
	// only a 2xx revocation counts, mirroring creation
	// and delivery.
	if ex.Status < 200 || ex.Status >= 300 {
		return false
	}
	method := strings.ToUpper(ex.Method)
	if method == "DELETE" {
		if pathTemplate(ex.URL) == g.Family {
			// A DELETE on the grant route for a different object
			// is not this grant's revocation.
			if len(ids) == 0 {
				return true // DELETE with no object named
			}
			for _, id := range ids {
				if id == g.ObjectID {
					return true
				}
			}
			return false
		}
		// Subscription-record form: the DELETE names the kind,
		// not the object (DELETE /api/follows/{subscription-id}).
		for _, seg := range pathSegments(ex.URL) {
			if kind, ok := grantWords[normalizeWord(seg)]; ok && kind == g.Kind {
				return true
			}
		}
		return false
	}
	kind, explicit := detectRevocation(ex)
	if !explicit || kind == "" {
		return false
	}
	if kind != g.Kind {
		return false
	}
	for _, id := range ids {
		if id == g.ObjectID {
			return true
		}
	}
	return false
}
