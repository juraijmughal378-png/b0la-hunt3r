package stateverify

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Markerless delete orchestration (2026-12-21): for
// owned objects with no plantable marker (Juice Shop
// basket items). Safety contract mirrors Run: engine
// must allow writes; the owner pre-state must contain
// BOTH the composite object token and the surviving
// control token before any write traffic; the write is
// DELETE only; cleanup is the delete itself when
// confirmed, or owner cleanup delete when defended
// (attempted and verified by token absence).
type MarkerlessInput struct {
	Engine       *replay.Engine
	Owner        models.Identity
	As           models.Identity
	Read         models.Exchange // owner list/object view
	WriteURL     string          // DELETE target
	ObjectToken  string
	ControlToken string
}

type MarkerlessResult struct {
	Decision        oracle.Decision
	CleanupVerified bool
	PreStatus       int
	WriteStatus     int
	PostStatus      int
}

func RunMarkerlessDelete(ctx context.Context, in MarkerlessInput) (MarkerlessResult, error) {
	if in.Engine == nil || !in.Engine.AllowsWrites() {
		return MarkerlessResult{}, ErrWritesNotAllowed
	}
	if proofcontract.FoldIdentityLabel(in.Owner.Label) == "" ||
		proofcontract.FoldIdentityLabel(in.As.Label) == "" ||
		proofcontract.FoldIdentityLabel(in.Owner.Label) ==
			proofcontract.FoldIdentityLabel(in.As.Label) {
		return MarkerlessResult{}, fmt.Errorf("markerless delete needs two distinct identities")
	}
	for _, label := range []string{in.Owner.Label, in.As.Label} {
		if strings.TrimSpace(label) != label ||
			strings.ContainsFunc(label, func(r rune) bool {
				return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
			}) {
			return MarkerlessResult{}, fmt.Errorf("identity label %q is padded or carries control/format characters", label)
		}
	}
	if sharedCredential(in.Owner, in.As) {
		return MarkerlessResult{}, fmt.Errorf("owner and accessed-as carry the same credential; a self-delete would manufacture proof")
	}
	if err := identityOverrideRefusal(in.Owner, in.As); err != nil {
		return MarkerlessResult{}, err
	}
	if rm := strings.ToUpper(strings.TrimSpace(in.Read.Method)); rm != "" && rm != "GET" && rm != "POST" && rm != "QUERY" {
		return MarkerlessResult{}, fmt.Errorf("snapshot read method %q is not a read; refusing", rm)
	}
	if !snapshotReadSafe(in.Read) {
		return MarkerlessResult{}, fmt.Errorf("snapshot read carries a non-query document; refusing")
	}
	// Recorded auth material must never ride the read leg
	// either (mirrors Run): identities supply auth.
	for _, h := range in.Read.RequestHeaders {
		if h.Present && authShaped(h.Name) {
			return MarkerlessResult{}, fmt.Errorf("recorded header %q carries auth material; identities supply auth, recorded requests must not", h.Name)
		}
	}
	// Same bar for the read URL/body carriers (lane K
	// wave2): a recorded credential in the owner view
	// must not ride any leg, mirroring Run.
	if u, err := url.Parse(in.Read.URL); err == nil {
		if u.User != nil {
			return MarkerlessResult{}, fmt.Errorf("recorded read URL carries userinfo credentials; identities supply auth")
		}
		for name, values := range u.Query() {
			if !authShaped(queryUnescapeRepeated(name)) {
				continue
			}
			for _, v := range values {
				if v != "" {
					return MarkerlessResult{}, fmt.Errorf("recorded read URL query parameter %q carries credential material; identities supply auth", queryUnescapeRepeated(name))
				}
			}
		}
		for _, seg := range strings.Split(u.EscapedPath(), "/") {
			for _, param := range strings.Split(seg, ";")[1:] {
				name, value, ok := strings.Cut(param, "=")
				if ok && value != "" && authShaped(queryUnescapeRepeated(name)) {
					return MarkerlessResult{}, fmt.Errorf("recorded read URL matrix parameter %q carries credential material; identities supply auth", queryUnescapeRepeated(name))
				}
			}
		}
	}
	if bodyCarriesCredential(in.Read.RequestBody) {
		return MarkerlessResult{}, fmt.Errorf("recorded read body carries credential material; identities supply auth")
	}
	// A query/fragment carrier on the DELETE URL can name
	// a different object than the path segment binding the
	// token (/items/12?id=99): refuse before traffic.
	wu, werr := url.Parse(in.WriteURL)
	if werr != nil ||
		wu.RawQuery != "" || wu.Fragment != "" || encodedSeparator(wu) {
		return MarkerlessResult{}, fmt.Errorf("write URL carries a query/fragment or encoded separator; refusing an ambiguous DELETE target")
	}
	// The owner view must prove the object on the same
	// scheme+host the DELETE will hit: a same-id object
	// on another host was never proven owned (mirrors
	// Run's target binding).
	ru, rerr := url.Parse(in.Read.URL)
	if rerr != nil || ru.Host == "" || wu.Host == "" ||
		!strings.EqualFold(ru.Scheme, wu.Scheme) ||
		!strings.EqualFold(ru.Host, wu.Host) {
		return MarkerlessResult{}, fmt.Errorf("read and write URLs are not on the same scheme+host; refusing an unbound DELETE target")
	}
	// Target binding: the object id named in the token
	// must be a path segment of the DELETE URL, and
	// both legs are scope-checked before any traffic.
	if err := in.Engine.CheckScope(in.Read.URL); err != nil {
		return MarkerlessResult{}, fmt.Errorf("read leg out of scope before any traffic: %w", err)
	}
	if err := in.Engine.CheckScope(in.WriteURL); err != nil {
		return MarkerlessResult{}, fmt.Errorf("write leg out of scope before any traffic: %w", err)
	}
	if !writeURLBindsToken(in.WriteURL, in.ObjectToken) {
		return MarkerlessResult{}, fmt.Errorf("write URL does not address the object id named in object_token; refusing an unbound DELETE target")
	}
	read := in.Read
	read.IdentityLabel = "owner-baseline"
	pre, err := in.Engine.Replay(ctx, read, in.Owner)
	if err != nil {
		return MarkerlessResult{}, fmt.Errorf("owner pre-state read refused: %w", err)
	}
	// No write traffic unless pre-state proves both
	// tokens: the object is the owner's, the control
	// view works.
	probe := oracle.JudgeMarkerlessDelete(oracle.MarkerlessDeleteInput{
		OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
		ObjectToken: in.ObjectToken, ControlToken: in.ControlToken,
		PreStatus: pre.Exchange.Status, PreBody: pre.Exchange.ResponseBody,
		WriteStatus: 200, WriteBody: `{}`,
		PostStatus: pre.Exchange.Status, PostBody: pre.Exchange.ResponseBody,
	})
	if probe.Verdict == oracle.Inconclusive &&
		probe.Rule != oracle.RuleSharedBaseline &&
		probe.Rule != oracle.RulePublicAccess &&
		probe.Rule != oracle.RuleStateAmbiguous &&
		!strings.Contains(probe.Reason, "still present") {
		return MarkerlessResult{}, fmt.Errorf("%w: %s", ErrNotCanaryObject, probe.Reason)
	}
	// Shared-by-design: the owner view declares the
	// object public or shared with B, so B's delete
	// would be legitimate access — and sending it
	// could destroy a legitimately shared object to
	// manufacture a verdict (lane A).
	if pub, shared := oracle.SharingWriteGrants(pre.Exchange.ResponseBody, in.As.Label); pub || shared {
		rule, what := oracle.RuleSharedBaseline, "shared with "+in.As.Label
		if pub {
			rule, what = oracle.RulePublicAccess, "public (or parser-ambiguous JSON: duplicate keys/trailing data, so no sharing declaration in it can be trusted)"
		}
		return MarkerlessResult{
			Decision: oracle.Decision{
				Verdict: oracle.Inconclusive, Rule: rule,
				OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
				Reason: "owner pre-state declares the object " + what + "; a cross-identity delete proves no BOLA, no delete sent",
			},
			CleanupVerified: true,
			PreStatus:       pre.Exchange.Status,
		}, nil
	}
	// Stability control: a second owner pre-read must
	// show identical state, else a list view that drops
	// fragments on its own could manufacture proof.
	pre2, err := in.Engine.Replay(ctx, read, in.Owner)
	if err != nil {
		return MarkerlessResult{}, fmt.Errorf("owner stability re-read refused: %w", err)
	}
	if pre2.Exchange.Status != pre.Exchange.Status ||
		oracle.CanonicalHash(pre2.Exchange.ResponseBody) !=
			oracle.CanonicalHash(pre.Exchange.ResponseBody) ||
		!sameSoftDeleteView(pre.Exchange.ResponseBody, pre2.Exchange.ResponseBody, in) {
		return MarkerlessResult{}, fmt.Errorf("owner view unstable between pre-reads; refusing to judge a moving list")
	}
	write := models.Exchange{
		IdentityLabel: "owner-baseline", Method: "DELETE", URL: in.WriteURL,
	}
	wres, err := in.Engine.Replay(ctx, write, in.As)
	if err != nil {
		return MarkerlessResult{}, fmt.Errorf("delete replay refused: %w", err)
	}
	post, err := in.Engine.Replay(ctx, read, in.Owner)
	if err != nil {
		return MarkerlessResult{}, fmt.Errorf("owner post-state read refused: %w", err)
	}
	decision := oracle.JudgeMarkerlessDelete(oracle.MarkerlessDeleteInput{
		OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
		ObjectToken: in.ObjectToken, ControlToken: in.ControlToken,
		PreStatus: pre.Exchange.Status, PreBody: pre.Exchange.ResponseBody,
		WriteStatus: wres.Exchange.Status, WriteBody: wres.Exchange.ResponseBody,
		PostStatus: post.Exchange.Status, PostBody: post.Exchange.ResponseBody,
	})
	if decision.Verdict == oracle.NotConfirmed && wres.Exchange.Status == 202 {
		// Async acceptance with the object intact is not
		// enforcement: the delete may land after the
		// post-state read (2026-12-26; mirrors JudgeWrite).
		decision = oracle.Decision{
			Verdict: oracle.Inconclusive, Rule: oracle.RuleStateAmbiguous,
			OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
			Reason: "delete was accepted asynchronously (202) and the object is intact so far; settle/poll before judging enforcement",
		}
	}
	// Post-state stability: an immediate owner re-read
	// must show the identical state. A list view that
	// flaps (resurrection, replica lag, pagination shift)
	// between the post read and the re-read cannot prove
	// the delete, however clean the first post read was.
	if post2, err := in.Engine.Replay(ctx, read, in.Owner); err != nil ||
		post2.Exchange.Status != post.Exchange.Status ||
		oracle.CanonicalHash(post2.Exchange.ResponseBody) !=
			oracle.CanonicalHash(post.Exchange.ResponseBody) ||
		!sameSoftDeleteView(post.Exchange.ResponseBody, post2.Exchange.ResponseBody, in) {
		decision = oracle.Decision{
			Verdict: oracle.Inconclusive, Rule: oracle.RuleStateAmbiguous,
			OwnerLabel: in.Owner.Label, AccessedAs: in.As.Label,
			Reason: "owner post-state flapped between the post read and an immediate re-read; delete is unattributed until the owner view is stable",
		}
	}
	out := MarkerlessResult{
		Decision: decision, PreStatus: pre.Exchange.Status,
		WriteStatus: wres.Exchange.Status, PostStatus: post.Exchange.Status,
	}
	if decision.Verdict == oracle.Confirmed {
		out.CleanupVerified = true // object gone, control survived
		return out, nil
	}
	// Defended/inconclusive: owner cleanup delete, then
	// verify object token absent and control present in
	// two agreeing 2xx owner reads. One read can be a
	// stale/error view echoing only the control token,
	// or land before a resurrection; neither verifies
	// cleanup.
	if _, err := in.Engine.Replay(ctx, write, in.Owner); err == nil {
		final, err1 := in.Engine.Replay(ctx, read, in.Owner)
		final2, err2 := in.Engine.Replay(ctx, read, in.Owner)
		if err1 == nil && err2 == nil {
			verified := func(ex models.Exchange) bool {
				return ex.Status >= 200 && ex.Status < 300 &&
					(!oracle.TokenPresent(ex.ResponseBody, in.ObjectToken) ||
						oracle.TokenSoftDeleted(ex.ResponseBody, in.ObjectToken)) &&
					oracle.TokenPresent(ex.ResponseBody, in.ControlToken) &&
					!oracle.TokenSoftDeleted(ex.ResponseBody, in.ControlToken)
			}
			out.CleanupVerified = verified(final.Exchange) &&
				verified(final2.Exchange) &&
				final.Exchange.Status == final2.Exchange.Status &&
				oracle.CanonicalHash(final.Exchange.ResponseBody) ==
					oracle.CanonicalHash(final2.Exchange.ResponseBody) &&
				sameSoftDeleteView(final.Exchange.ResponseBody, final2.Exchange.ResponseBody, in)
		}
	}
	return out, nil
}

var tokenIDField = regexp.MustCompile(`(?i)"id"\s*:\s*"?([A-Za-z0-9_-]+)`)

// writeURLBindsToken requires the token's object id as
// the LAST full path segment of the DELETE URL: an id
// appearing as a parent segment (/items/12/comments/34)
// binds a child delete, not the object itself, and a
// matrix tunnel after the id changes the invoked verb
// (2026-12-26). A token naming two different id values
// (a nested product id beside the basket-item id) binds
// neither: taking the first id would aim the DELETE at
// the nested object.
func writeURLBindsToken(writeURL, token string) bool {
	matches := tokenIDField.FindAllStringSubmatch(token, -1)
	if len(matches) == 0 {
		return false
	}
	id := matches[0][1]
	for _, m := range matches[1:] {
		if m[1] != id {
			return false
		}
	}
	u, err := url.Parse(writeURL)
	if err != nil || unsafePathSegments(u.Path) || encodedSeparator(u) {
		return false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) == 0 || parts[len(parts)-1] != id {
		return false
	}
	// Review 2026-12-27: an admin collection path
	// (/api/admin/users/12) reusing the token id aims
	// the DELETE at an unproven object class. The
	// markerless shape is a peer collection item, never
	// an admin surface.
	for _, seg := range parts[:len(parts)-1] {
		if adminPathSegment(seg) {
			return false
		}
	}
	return true
}

// adminPathSegment reports whether one parent path
// segment names an admin surface in any spelling a
// server may route as one (lane BS wave10): matrix
// parameters stripped (admin;), fullwidth/zero-width
// folded (ａdmin, adm\u200bin), compound tokens split
// (wp-admin, admin-panel, admin.), and admin-suffixed
// compounds (sysadmin). A longer word merely containing
// the letters (badminton) is not an admin surface.
func adminPathSegment(seg string) bool {
	seg, _, _ = strings.Cut(seg, ";")
	seg = strings.ToLower(foldAuthName(seg))
	for _, token := range strings.FieldsFunc(seg, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' ' || r == '+'
	}) {
		switch token {
		case "admin", "administrator", "administration",
			"manage", "management", "manager":
			return true
		}
		if strings.HasSuffix(token, "admin") && len(token) > len("admin") {
			return true
		}
		if rest, ok := strings.CutPrefix(token, "admin"); ok && rest != "" &&
			strings.Trim(rest, "0123456789") == "" {
			return true
		}
	}
	return false
}

// sameSoftDeleteView compares the soft-delete state of
// the object/control rows between two owner views. The
// canonical hash strips deleted_at as volatile, so a
// soft-delete (or resurrection) between stability reads
// hashes identical and must be compared explicitly
// (review 2026-12-28).
func sameSoftDeleteView(a, b string, in MarkerlessInput) bool {
	return oracle.TokenSoftDeleted(a, in.ObjectToken) ==
		oracle.TokenSoftDeleted(b, in.ObjectToken) &&
		oracle.TokenSoftDeleted(a, in.ControlToken) ==
			oracle.TokenSoftDeleted(b, in.ControlToken)
}
