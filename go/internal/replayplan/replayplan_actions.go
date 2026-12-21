package replayplan

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

// Custom-action + QUERY + nested-swap drafting
// (2026-12-21, WSTG APIT-02 research).
//
// Before this, a recorded GET /notes/42/export drafted
// GET+PUT+PATCH+DELETE against the /export URL itself
// (restore = PUT to /export), and a recorded
// GET /notes/42/delete drafted DELETE/PUT/PATCH on
// /delete. Trailing segments after the last id are now
// classified:
//
//   - read-like actions (export/download/preview/print):
//     one read check on the action URL, plus the normal
//     object set from the stripped object URL;
//   - state-like actions (share/archive/publish/
//     duplicate/clone/star/pin): one POST write check to
//     the action URL with read/restore on the stripped
//     object URL, plus the object set;
//   - anything else (delete/remove/destroy/comments/…):
//     object set only, never a write against the
//     trailing URL.
//
// Auth segments anywhere in the full URL still refuse
// the whole exchange first. A share/export that does
// not change the owner read will honestly judge
// NOT_CONFIRMED in write/read kind; function kind with
// verify_url is the proof shape for those (docs).
var readLikeActions = map[string]bool{
	"export": true, "download": true,
	"preview": true, "print": true,
}

var stateLikeActions = map[string]bool{
	"share": true, "archive": true, "publish": true,
	"duplicate": true, "clone": true, "star": true,
	"pin": true,
}

// splitTrailingAction returns the trailing action word
// after the last id segment ("" when the URL ends at
// the id) and the stripped object URL ending at that
// id. ok is false when there is no id segment or any
// segment is an auth segment.
func splitTrailingAction(cleaned string) (action, objectURL string, ok bool) {
	u, err := url.Parse(cleaned)
	if err != nil {
		return "", "", false
	}
	var segments []string
	for _, seg := range strings.Split(u.Path, "/") {
		if seg != "" {
			segments = append(segments, seg)
		}
	}
	lastID := -1
	for i, seg := range segments {
		if isAuthSegment(seg) {
			return "", "", false
		}
		if isIDSegment(seg) {
			lastID = i
		}
	}
	if lastID < 0 {
		return "", "", false
	}
	stripped := *u
	stripped.Path = "/" + strings.Join(segments[:lastID+1], "/")
	stripped.RawQuery = ""
	stripped.Fragment = ""
	if lastID == len(segments)-1 {
		return "", cleaned, true
	}
	trailing := segments[lastID+1:]
	// Only a single trailing segment can be an action;
	// deeper tails are sub-resources, never drafted
	// against.
	if len(trailing) == 1 {
		return strings.ToLower(trailing[0]), stripped.String(), true
	}
	return "subresource", stripped.String(), true
}

// sanitizedQueryBody strips sensitive keys from a
// recorded QUERY JSON body and re-marshals it, or
// returns "" when the body is not safe JSON filter
// shape. The marker placeholder never rides a read leg.
func sanitizedQueryBody(body string) string {
	body = strings.TrimSpace(body)
	if body == "" {
		return ""
	}
	// Decode FIRST, then scan keys and string values:
	// a raw-text pre-scan misses escape spellings
	// ({"note":"b0la\u002dcanary-..."} decodes to the
	// literal marker). UseNumber preserves big-int IDs
	// exactly instead of float64 rounding them onto a
	// different object (reviewer 2026-12-21).
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return ""
	}
	if !scanSafeValues(v) {
		return ""
	}
	cleaned := stripSensitiveKeys(v)
	raw, err := json.Marshal(cleaned)
	if err != nil {
		return ""
	}
	if strings.Contains(strings.ToLower(string(raw)), "b0la-canary-") ||
		strings.Contains(strings.ToLower(string(raw)), "{{marker}}") {
		return ""
	}
	if !stateverify.IsSafeReadBody("QUERY", string(raw)) {
		return ""
	}
	return string(raw)
}

// scanSafeValues refuses credential/marker-shaped string
// values anywhere in the decoded body.
func scanSafeValues(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for _, val := range t {
			if !scanSafeValues(val) {
				return false
			}
		}
	case []any:
		for _, val := range t {
			if !scanSafeValues(val) {
				return false
			}
		}
	case string:
		lower := strings.ToLower(t)
		if strings.Contains(lower, "b0la-canary-") ||
			strings.Contains(lower, "{{marker}}") ||
			strings.Contains(lower, "bearer ") {
			return false
		}
	}
	return true
}

func stripSensitiveKeys(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range t {
			if sensitiveParam(k) {
				continue
			}
			out[k] = stripSensitiveKeys(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = stripSensitiveKeys(val)
		}
		return out
	default:
		return v
	}
}

// DraftWithPeer is Draft plus nested parent/child swap
// read checks. For a template with at least two id
// segments seen for both owner and peer (e.g. owner
// /users/7/notes/42, peer /users/9/notes/43) it emits:
//
//   - parent-swap: peer's first id + owner's last id
//     (/users/9/notes/42) — is the child bound to the
//     parent, or only the child id checked?
//   - child-swap: owner's first id + peer's last id
//     (/users/7/notes/43) — the mirror question.
//
// Swap checks are read kind only; swap writes stay
// hand-written so the operator supplies the restore.
// Without peer exchanges on the same template nothing
// extra is emitted — no placeholder URLs are invented.
func DraftWithPeer(exchanges []models.Exchange, ownerLabel, peerLabel string) []DraftCheck {
	checks := Draft(exchanges, ownerLabel)
	if ownerLabel == "" || peerLabel == "" || ownerLabel == peerLabel {
		return checks
	}
	usedNames := map[string]bool{}
	for _, c := range checks {
		usedNames[c.Name] = true
	}
	type concrete struct {
		url      string
		segments []string
		idIdx    []int
		resource string
	}
	firstByTemplate := func(label string) map[string]concrete {
		out := map[string]concrete{}
		for _, ex := range exchanges {
			if ex.IdentityLabel != label {
				continue
			}
			if _, intent := classifyGraphQL(ex); intent {
				continue
			}
			cleaned := cleanDraftURL(ex.URL)
			_, objectURL, ok := splitTrailingAction(cleaned)
			if !ok {
				continue
			}
			template, resource, ok := objectTemplate(objectURL)
			if !ok {
				continue
			}
			if _, dup := out[template]; dup {
				continue
			}
			u, err := url.Parse(objectURL)
			if err != nil {
				continue
			}
			var segments []string
			var idIdx []int
			for _, seg := range strings.Split(u.Path, "/") {
				if seg == "" {
					continue
				}
				if isIDSegment(seg) {
					idIdx = append(idIdx, len(segments))
				}
				segments = append(segments, seg)
			}
			if len(idIdx) < 2 {
				continue
			}
			out[template] = concrete{url: objectURL, segments: segments, idIdx: idIdx, resource: resource}
		}
		return out
	}
	ownerByTemplate := firstByTemplate(ownerLabel)
	peerByTemplate := firstByTemplate(peerLabel)
	// Deterministic order: owner first-seen template
	// order is recovered from the drafted checks' read
	// URLs is fragile; instead iterate exchanges again.
	seenTemplate := map[string]bool{}
	for _, ex := range exchanges {
		if ex.IdentityLabel != ownerLabel {
			continue
		}
		if _, intent := classifyGraphQL(ex); intent {
			continue
		}
		cleaned := cleanDraftURL(ex.URL)
		_, objectURL, ok := splitTrailingAction(cleaned)
		if !ok {
			continue
		}
		template, _, ok := objectTemplate(objectURL)
		if !ok || seenTemplate[template] {
			continue
		}
		seenTemplate[template] = true
		own, hasOwn := ownerByTemplate[template]
		peer, hasPeer := peerByTemplate[template]
		if !hasOwn || !hasPeer {
			continue
		}
		swap := func(idPos int, from concrete) string {
			segs := append([]string(nil), own.segments...)
			segs[own.idIdx[idPos]] = from.segments[from.idIdx[idPos]]
			u, _ := url.Parse(own.url)
			u.Path = "/" + strings.Join(segs, "/")
			u.RawQuery = ""
			return u.String()
		}
		first, last := 0, len(own.idIdx)-1
		// Identical ids draft no swap: the URL would be
		// byte-identical to the plain read check and
		// triple-count one proof.
		if own.segments[own.idIdx[first]] != peer.segments[peer.idIdx[first]] {
			checks = append(checks, DraftCheck{
				Name:    uniqueName("read-"+own.resource+"-parent-swap-{id}", usedNames),
				Kind:    "read",
				ReadURL: swap(first, peer),
			})
		}
		if own.segments[own.idIdx[last]] != peer.segments[peer.idIdx[last]] {
			checks = append(checks, DraftCheck{
				Name:    uniqueName("read-"+own.resource+"-child-swap-{id}", usedNames),
				Kind:    "read",
				ReadURL: swap(last, peer),
			})
		}
	}
	return checks
}
