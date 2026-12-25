package differ

// Ad-container false-equal fix + pagination-cursor masking
// (2026-12-24, Lane J; held-out corpus Lane G, audit
// docs/week5-fp-audit.md update 2026-12-24). Profile path
// only: NormalizeBody/Diff (ProfileAuto) and soft200's
// proof-grade normaliser are unchanged, and a profile
// equality stays triage evidence, never proof.
//
// The dangerous direction first. Ad containers used to
// collapse wholesale on the strength of their label alone,
// so {"sponsored_content":{"note":"alice private balance
// 1250"}} compared EQUAL to the bob/9750 body, and an HTML
// <div class="ad-slot">Alice private balance 1250</div>
// equalled its Bob twin. A label is not proof the content
// is an ad: a mislabelled or adversarial container can
// carry the private data itself. The fix trusts the label
// only for content that is ad-shaped, in two layers:
//
//   - Structure (JSON): inside an ad container only known
//     ad fields collapse — creative/headline/title/copy
//     text fields, and slot/size/url/id/price metadata
//     fields. Any other key (note, owner, email, balance,
//     anything unrecognised) is recursed into and preserved
//     exactly as outside an ad container. A container whose
//     every field collapsed still renders as <ad> whole
//     (creative-format and ad-count rotation stay equal);
//     a container carrying preserved content renders with
//     that content visible, so it can differ.
//   - Content (every format): ad text carrying
//     private-shaped content never collapses — a canary
//     marker, an email address, private/account vocabulary
//     (private, balance, account, owner, diary, medical,
//     …), or a bare number that is not ad-shaped (a price,
//     a percent, a 300x250 size and a star rating are ad
//     numbers; 1250 standing alone is a balance until
//     proven otherwise). Metadata values (slot/client IDs,
//     click URLs) may carry digits, but the canary/email/
//     vocabulary guard still applies to them.
//
// Trade-off, stated plainly: this errs false-DIFFERENT. Ad
// copy that mentions a bank account, a private jet, a model
// year or "buy 1 get 1" no longer collapses, and an ad
// payload with unrecognised field names keeps those fields
// as differences. That is the safe direction for triage.
// The residual false-equal is also plain: differing plain
// creative prose with no private marker, email, canary or
// bare number inside a labelled ad container still
// collapses — "Trail shoes" vs "City bikes" is the FP
// being killed, and no rule separates it from a differing
// plain-prose note without a marker. The label is trusted
// for ordinary creative copy only, never for
// account-shaped content.
//
// Pagination cursors are the mirror FP: an opaque base64
// cursor under next_cursor/end_cursor/cursor rotated
// unmasked in JSON, form, text and HTML hrefs (hex cursors
// already fell to the long-hex mask). A cursor value now
// masks only when BOTH the name is cursor-named (a whole
// "cursor" token: cursor, next_cursor, endCursor,
// page_cursor, …; owner/private/note/title-style tokens
// refuse) AND the value is cursor-shaped (an opaque
// base64/base64url/hex/UUID token or a numeric offset, no
// spaces, no '@'). A bare base64 value with no cursor name
// is never masked by this rule, and a cursor-named field
// holding an email, a short plain word, a canary or a
// container of private fields stays signal. Relay-style
// after/before arguments are deliberately not cursor-named
// here: "after" is too often content.

import (
	"encoding/json"
	"html"
	"net/url"
	"regexp"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
)

// MaskCursor is the placeholder for a masked pagination
// cursor value. The class is kept, as with the base masks.
const MaskCursor = "<cursor>"

// --- private-shaped ad content ------------------------------------

var (
	// Private/account vocabulary: whole words that mark text
	// as a user record rather than creative copy. Ad copy
	// using them ("private jet", "bank account bonus") is a
	// deliberate false-different, the safe direction.
	adPrivateWordRe = regexp.MustCompile(
		`(?i)\b(?:private|personal|confidential|balance|account|owner|email|password|passwd|diary|medical|inbox|salary|bank|billing|invoice|address|phone|passport|username|ssn|dob|rent|diagnosis|prescription|mortgage|debt|loan|pension|iban|therapy)\b` +
			`|(?i)\b(?:social[ -]security|credit[ -]card|date[ -]of[ -]birth)\b`)
	adEmailRe = regexp.MustCompile(
		`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	// Ad-shaped numbers, stripped before the bare-number
	// check: dimensions, percents, currency prices, ratings.
	adDimensionRe = regexp.MustCompile(
		`\b\d+(?:\.\d+)?\s*[x×]\s*\d+(?:\.\d+)?\b`)
	adPercentRe = regexp.MustCompile(
		`(?i)\b\d+(?:\.\d+)?\s*(?:%|percent\b)`)
	adPriceRe = regexp.MustCompile(
		`(?i)(?:[$£€¥]\s*\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s*(?:usd|eur|gbp|pkr|rs\.?|dollars?|euros?|pounds?)\b)`)
	adRatingRe = regexp.MustCompile(
		`(?i)\b\d(?:\.\d)?\s*(?:stars?\b|/\s*(?:5|10)\b)`)
	adURLStripRe   = regexp.MustCompile(`(?i)\b(?:https?://|www\.)\S+`)
	htmlTagStripRe = regexp.MustCompile(`<[^>]*>`)
)

// adMetaPrivate reports whether an ad metadata value (slot
// or client ID, click/tracking URL, data-ad-* attribute)
// carries content no ad label may hide: a canary, an email
// or private/account vocabulary. Digits are allowed — IDs
// and URLs are full of them.
func adMetaPrivate(s string) bool {
	return strings.Contains(s, "b0la-canary-") && canaryRe.MatchString(s) ||
		adEmailRe.MatchString(s) ||
		adPrivateWordRe.MatchString(s)
}

// adTextPrivate reports whether ad creative text is
// private-shaped and must not collapse: everything
// adMetaPrivate catches, plus any bare number that is not
// a price, percent, size or rating. URLs are stripped for
// the number check only (a click URL's tracking digits are
// rotation); the vocabulary/email check sees the full
// text, URL included, so a /balance path still blocks.
func adTextPrivate(s string) bool {
	if adMetaPrivate(s) {
		return true
	}
	rest := adURLStripRe.ReplaceAllString(s, " ")
	rest = adDimensionRe.ReplaceAllString(rest, " ")
	rest = adPercentRe.ReplaceAllString(rest, " ")
	rest = adPriceRe.ReplaceAllString(rest, " ")
	rest = adRatingRe.ReplaceAllString(rest, " ")
	return strings.ContainsAny(rest, "0123456789")
}

// adElementPrivate reports whether the inner markup of an
// HTML ad-slot element is private-shaped. Vocabulary,
// email and canary are checked over the whole inner markup
// (an attribute can carry the private text); the
// bare-number check runs over the text content only, so a
// link's tracking digits in an href do not block collapse
// while a balance in the visible text does.
func adElementPrivate(inner string) bool {
	if adMetaPrivate(inner) {
		return true
	}
	text := html.UnescapeString(htmlTagStripRe.ReplaceAllString(inner, " "))
	return adTextPrivate(text)
}

// --- JSON ad containers -------------------------------------------

// adTextKeys are ad-container fields whose value is creative
// copy: masked only when not private-shaped. adMetaKeys are
// slot/placement metadata: scalar values mask with digits
// allowed, under the metadata guard. Any other key inside
// an ad container is not trusted as ad content at all.
var adTextKeys = map[string]bool{
	"creative": true, "headline": true, "title": true,
	"description": true, "body": true, "text": true,
	"copy": true, "name": true, "advertiser": true,
	"sponsor": true, "sponsored_by": true, "brand": true,
	"product": true, "category": true, "cta": true,
	"call_to_action": true, "label": true, "alt": true,
	"caption": true, "keywords": true, "campaign": true,
	"provider": true, "publisher": true, "slot_name": true,
	"unit_name": true, "image_alt": true,
	"html": true, "markup": true,
}

var adMetaKeys = map[string]bool{
	"id": true, "creative_id": true, "ad_id": true,
	"slot": true, "slot_id": true, "unit": true,
	"unit_id": true, "size": true, "format": true,
	"width": true, "height": true, "placement": true,
	"position": true, "network": true, "campaign_id": true,
	"advertiser_id": true, "price": true, "currency": true,
	"discount": true, "url": true, "click_url": true,
	"landing_url": true, "image": true, "image_url": true,
	"thumbnail": true, "thumbnail_url": true, "media": true,
	"media_url": true, "src": true, "href": true,
	"impression_url": true, "tracking_url": true,
	"view_url": true, "iframe_src": true, "cta_url": true,
	"destination_url": true, "link": true,
	"target_url": true, "redirect_url": true,
	"type": true, "creative_type": true, "ad_type": true,
}

// maskAdValue masks one JSON value sitting under an ad key
// (or nested inside one) and reports whether it collapsed
// completely. Only a completely collapsed container renders
// as the bare <ad> placeholder; anything preserved — a
// private-shaped string, an unrecognised key, a bare
// number, a null/bool/empty state — stays visible in the
// rendering so the two sides can differ on it.
func maskAdValue(value any, depth int) (any, bool) {
	if depth > maxNormalizeDepth {
		return value, false
	}
	switch v := value.(type) {
	case nil, bool:
		return value, false // state, not a rotating value
	case string:
		if strings.TrimSpace(v) == "" || adTextPrivate(v) {
			return value, false
		}
		return MaskAd, true
	case *jsonx.Object:
		if v == nil {
			return value, false
		}
		out := &jsonx.Object{Values: make(map[string]any, len(v.Keys))}
		complete := true
		for _, key := range v.Keys {
			out.Keys = append(out.Keys, key)
			child := v.Values[key]
			masked, collapsed := maskAdField(key, child, depth)
			out.Values[key] = masked
			if !collapsed {
				complete = false
			}
		}
		if complete {
			return MaskAd, true
		}
		return out, false
	case map[string]any:
		if v == nil {
			return value, false
		}
		out := make(map[string]any, len(v))
		complete := true
		for key, child := range v {
			masked, collapsed := maskAdField(key, child, depth)
			out[key] = masked
			if !collapsed {
				complete = false
			}
		}
		if complete {
			return MaskAd, true
		}
		return out, false
	case []any:
		out := make([]any, len(v))
		complete := true
		for i, item := range v {
			masked, collapsed := maskAdValue(item, depth+1)
			out[i] = masked
			if !collapsed {
				complete = false
			}
		}
		if complete {
			// Ad-count rotation is noise: one creative vs
			// three still compares equal, as before.
			return MaskAd, true
		}
		return out, false
	default:
		// A bare number under an ad label is substantive
		// until a metadata key (slot, price, size, …)
		// names it: {"ad":1250} vs {"ad":9750} must differ.
		return value, false
	}
}

// maskAdField masks one field inside an ad container by
// field class. Unrecognised keys are recursed into with
// the ordinary profile rules — preserved, with any nested
// profile-masked fields (request IDs, cursors, a nested
// ad slot) still masked on their own terms.
func maskAdField(key string, child any, depth int) (any, bool) {
	snake := snakeKey(key)
	switch {
	case adMetaKeys[snake]:
		return maskAdMetaValue(child, depth)
	case adTextKeys[snake]:
		return maskAdValue(child, depth+1)
	default:
		return profileMaskValue(child, depth+1, key), false
	}
}

// maskAdMetaValue masks an ad metadata value: scalars
// collapse under the metadata guard (digits allowed), a
// container recurses field by field so a private field
// smuggled inside image/size metadata stays visible.
func maskAdMetaValue(value any, depth int) (any, bool) {
	if depth > maxNormalizeDepth {
		return value, false
	}
	switch v := value.(type) {
	case nil, bool:
		return value, false
	case string:
		if strings.TrimSpace(v) == "" || adMetaPrivate(v) {
			return value, false
		}
		return MaskAd, true
	case json.Number, float64, float32, int, int8, int16,
		int32, int64, uint, uint8, uint16, uint32, uint64:
		return MaskAd, true
	default:
		return maskAdValue(value, depth+1)
	}
}

// --- pagination cursors -------------------------------------------

// isCursorKey reports whether a field/parameter name names
// a pagination cursor: a whole "cursor"/"cursors" token
// (cursor, next_cursor, endCursor, page_cursor,
// cursor_token, …). An owner/private/note/title-style
// token refuses — cursor_notes and private_cursor are
// content about a cursor, not the cursor. after/before
// (Relay arguments) are not cursor-named: too often content.
func isCursorKey(snake string) bool {
	tokens := keyTokens(snake)
	if hasAnyToken(tokens,
		"owner", "private", "email", "note", "notes",
		"description", "title", "name", "balance",
		"account", "user", "tenant", "customer") {
		return false
	}
	return hasAnyToken(tokens, "cursor", "cursors")
}

// isCursorShapedValue reports whether a value under a
// cursor-named key is an opaque pagination cursor: a
// numeric offset, or a base64/base64url/hex/UUID-shaped
// token with no spaces and no '@'. An email, a short plain
// word, prose and a canary marker are not cursor-shaped
// and stay signal even under a cursor name. A plain
// all-letter word is not opaque enough; the token must
// carry a digit, base64 symbol/padding, or be long hex.
func isCursorShapedValue(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, "b0la-canary-") {
		return false
	}
	if strings.Contains(s, "%") {
		decoded, err := url.PathUnescape(s)
		if err != nil {
			return false
		}
		s = decoded
	}
	digits, letters := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			letters++
		case strings.IndexByte("+/=_~.:-", c) >= 0:
			// base64 / base64url / segmented-token alphabet
		default:
			return false // '@', space, quotes, markup, …
		}
	}
	if digits == len(s) {
		return true // numeric offset cursor
	}
	if len(s) < 8 {
		return false
	}
	if digits > 0 && letters > 0 {
		return true
	}
	if strings.ContainsAny(s, "+/=") {
		return true
	}
	// Long all-letter hex (a-f only) is an opaque token;
	// any other all-letter value is a plain word.
	if len(s) >= 16 {
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !(c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

var (
	// cursor=… / "next_cursor": "…" / end_cursor: … in prose,
	// headers-as-text, JSON-in-text and HTML href query
	// strings. The key is captured and validated with
	// isCursorKey and the value with isCursorShapedValue, so
	// cursor_notes=…, private_cursor=… and a cursor key
	// holding an email all stay unmasked.
	cursorAssignRe = regexp.MustCompile(
		`(?i)(["']?)(cursor[a-z0-9_-]*|[a-z][a-z0-9_-]*cursor[a-z0-9_-]*)(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}\]<"']+)`)
	// Hidden-input cursor fields: the name is in a name=
	// attribute and the rotating value in a sibling
	// value=/content= attribute, in either order.
	htmlCursorNameValueRe = regexp.MustCompile(
		`(?i)(\bname\s*=\s*["']([a-z0-9_-]*cursor[a-z0-9_-]*)["'][^>]*?\b(?:value|content)\s*=\s*)(["'])([^"']*)(["'])`)
	htmlCursorValueNameRe = regexp.MustCompile(
		`(?i)(\b(?:value|content)\s*=\s*)(["'])([^"']*)(["'])((?:\s[^>]*)?\bname\s*=\s*["']([a-z0-9_-]*cursor[a-z0-9_-]*)["'])`)
)

// maskCursorAssignments masks cursor-shaped values under
// cursor-named assignments in text-shaped bodies. Bare
// cursor-shaped values with no cursor name are untouched.
func maskCursorAssignments(s string) string {
	if !containsFold(s, "cursor", true) {
		return s
	}
	out := cursorAssignRe.ReplaceAllStringFunc(s, func(match string) string {
		groups := cursorAssignRe.FindStringSubmatch(match)
		if groups == nil || !isCursorKey(snakeKey(groups[2])) {
			return match
		}
		value := strings.Trim(groups[4], `"'`)
		if !isCursorShapedValue(value) {
			return match
		}
		quote := ""
		if len(groups[4]) > 0 && (groups[4][0] == '"' || groups[4][0] == '\'') {
			quote = groups[4][:1]
		}
		return groups[1] + groups[2] + groups[3] + quote + MaskCursor + quote
	})
	out = htmlCursorNameValueRe.ReplaceAllStringFunc(out, func(match string) string {
		groups := htmlCursorNameValueRe.FindStringSubmatch(match)
		if groups == nil || groups[3] != groups[5] ||
			!isCursorKey(snakeKey(groups[2])) ||
			!isCursorShapedValue(groups[4]) {
			return match
		}
		return groups[1] + groups[3] + MaskCursor + groups[5]
	})
	out = htmlCursorValueNameRe.ReplaceAllStringFunc(out, func(match string) string {
		groups := htmlCursorValueNameRe.FindStringSubmatch(match)
		if groups == nil || groups[2] != groups[4] ||
			!isCursorKey(snakeKey(groups[6])) ||
			!isCursorShapedValue(groups[3]) {
			return match
		}
		return groups[1] + groups[2] + MaskCursor + groups[4] + groups[5]
	})
	return out
}

// htmlUnescape decodes entity spellings for a content-guard
// check only, so &#49;250 cannot smuggle a bare number past
// the ad guard as entity text. The rendering itself is
// untouched.
func htmlUnescape(s string) string { return html.UnescapeString(s) }
