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
	if in.Owner.Label == "" || in.As.Label == "" ||
		strings.EqualFold(in.Owner.Label, in.As.Label) {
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
	if rm := strings.ToUpper(strings.TrimSpace(in.Read.Method)); rm != "" && rm != "GET" && rm != "POST" && rm != "QUERY" {
		return MarkerlessResult{}, fmt.Errorf("snapshot read method %q is not a read; refusing", rm)
	}
	if !snapshotReadSafe(in.Read) {
		return MarkerlessResult{}, fmt.Errorf("snapshot read carries a non-query document; refusing")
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
		!strings.Contains(probe.Reason, "still present") {
		return MarkerlessResult{}, fmt.Errorf("%w: %s", ErrNotCanaryObject, probe.Reason)
	}
	// Stability control: a second owner pre-read must
	// show identical state, else a list view that drops
	// fragments on its own could manufacture proof.
	pre2, err := in.Engine.Replay(ctx, read, in.Owner)
	if err != nil {
		return MarkerlessResult{}, fmt.Errorf("owner stability re-read refused: %w", err)
	}
	if oracle.CanonicalHash(pre2.Exchange.ResponseBody) !=
		oracle.CanonicalHash(pre.Exchange.ResponseBody) {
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
	out := MarkerlessResult{
		Decision: decision, PreStatus: pre.Exchange.Status,
		WriteStatus: wres.Exchange.Status, PostStatus: post.Exchange.Status,
	}
	if decision.Verdict == oracle.Confirmed {
		out.CleanupVerified = true // object gone, control survived
		return out, nil
	}
	// Defended/inconclusive: owner cleanup delete, then
	// verify object token absent and control present.
	if _, err := in.Engine.Replay(ctx, write, in.Owner); err == nil {
		if final, err := in.Engine.Replay(ctx, read, in.Owner); err == nil {
			body := final.Exchange.ResponseBody
			out.CleanupVerified = !oracle.TokenPresent(body, in.ObjectToken) &&
				oracle.TokenPresent(body, in.ControlToken)
		}
	}
	return out, nil
}

var tokenIDField = regexp.MustCompile(`(?i)"id"\s*:\s*"?([A-Za-z0-9_-]+)`)

// writeURLBindsToken requires the token's object id as
// a full path segment of the DELETE URL.
func writeURLBindsToken(writeURL, token string) bool {
	m := tokenIDField.FindStringSubmatch(token)
	if m == nil {
		return false
	}
	u, err := url.Parse(writeURL)
	if err != nil {
		return false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == m[1] {
			return true
		}
	}
	return false
}
