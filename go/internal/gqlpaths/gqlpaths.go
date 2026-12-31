// Package gqlpaths turns the GraphQL inventory
// (internal/graphql) into a multi-path probe plan: in
// GraphQL one object is reachable many ways — direct
// field invoice(id:), Relay node(id:)/nodes(ids:),
// nested under me{...}, search unions, and mutation
// payloads — and the ownership check often lives on
// one path, not on the object. Testing only the path
// the UI uses is how the gap survives.
//
// This package is pure and offline: it reads inventory
// entries, never sends traffic, and never copies ID
// values. Every probe carries its safety class
// (read-only vs state-changing) and the deterministic
// proof it would need — a served response is a signal,
// the oracle (canary marker / owner state change,
// reproduced twice) is the finding. Mutations are
// planned, never executed here; executing one needs
// the stateverify contract (--allow-writes, canary
// object only).
package gqlpaths

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

// Probe kinds.
const (
	KindNode         = "node_refetch"
	KindDirect       = "direct_field"
	KindMutation     = "mutation"
	KindDeleteLike   = "delete_mutation"
	KindWriteLike    = "write_like"
	KindUnknown      = "unknown_operation"
	KindIntrospect   = "introspection"
	KindSubscription = "subscription"
)

// Probe is one planned cross-identity test of one path
// to an object.
type Probe struct {
	Kind          string
	Operation     string // query | mutation
	RootField     string
	Endpoint      string
	IDVariables   []string
	GlobalIDTypes []string
	// Priority: lower runs first. Delete-like mutations
	// and node refetch outrank direct fields because
	// they are the paths incremental development
	// forgets to authorise.
	Priority int
	// StateChanging probes need --allow-writes and a
	// canary object; read probes need only the two
	// provisioned identities.
	StateChanging bool
	// Proof is the deterministic confirmation this path
	// requires before anything is reportable.
	Proof string
	// Signal is the inventory verdict that put this
	// path on the plan.
	Signal string
}

// deleteLikeRe matches a delete verb as a whole name
// segment: prefix (deleteInvoice, DELETE_INVOICE),
// embedded camelCase (softDeleteInvoice,
// invoiceDeleteById), snake segment (invoice_delete,
// my_delete_check) or suffix (invoiceRemove|toggle|mark|reset|claim|withdraw|vote|follow|block|close|process|redeem|rotate|kill|finalize|book). The
// boundary after the verb must be uppercase, "_" or
// end-of-name, so past-tense/noun listings
// (deletedInvoices, archivedPosts, destroyerInfo)
// stay reads. An all-caps embedded segment
// (softDELETEInvoice) is a verb too, but only when a
// new camel word, "_" or end-of-name follows, so
// invoiceDELETED stays a read (2026-12-28 second
// pass). Case-insensitivity is scoped to the verb
// only: a blanket (?i) would make [A-Z_] match
// lowercase and re-admit the false friends.
var deleteLikeRe = regexp.MustCompile(
	`^_*(?i:delete|remove|destroy|trash|purge|archive|erase|wipe|drop|expunge|undelete|unremove|undestroy|untrash|unpurge|unarchive|unerase|unwipe|undrop|unexpunge)([A-Z_]|$|[0-9])` +
		`|(?i:delete|remove|destroy|trash|purge|archive|erase|wipe|drop|expunge|undelete|unremove|undestroy|untrash|unpurge|unarchive|unerase|unwipe|undrop|unexpunge)$` +
		`|[a-z](Delete|Remove|Destroy|Trash|Purge|Archive|Erase|Wipe|Drop|Expunge|Undelete|Unremove|Undestroy|Untrash|Unpurge|Unarchive|Unerase|Unwipe|Undrop|Unexpunge)([A-Z_]|$|[0-9])` +
		`|_(?i:delete|remove|destroy|trash|purge|archive|erase|wipe|drop|expunge|undelete|unremove|undestroy|untrash|unpurge|unarchive|unerase|unwipe|undrop|unexpunge)(_|$|[0-9])` +
		`|[a-z](DELETE|REMOVE|DESTROY|TRASH|PURGE|ARCHIVE|ERASE|WIPE|DROP|EXPUNGE|UNDELETE|UNREMOVE|UNDESTROY|UNTRASH|UNPURGE|UNARCHIVE|UNERASE|UNWIPE|UNDROP|UNEXPUNGE)([A-Z][a-z]|_|$|[0-9])`)

// writeLikeRe is deleteLikeRe's sibling for the other
// write verbs (lane N): a query/subscription root named
// updateInvoice, cancelInvoice or createInvoice was
// planned as a direct read and rendered into the aliased
// read query, although the delete-named case already
// established that bad-but-real APIs mutate on query.
// Same segment boundaries, so createdAt, updatedAt,
// cancelledInvoices, paymentMethods, settings and
// address stay reads. Un- reversals (unpublishPost,
// unfollowUser), leading-underscore fields
// (_deleteInvoice) and checkout/subscribe/like-class
// verbs are writes too (2026-12-28): each was planned
// as a read and rendered into the aliased read query.
// Same for all-caps embedded segments (invoiceUPDATE,
// softUPDATEInvoice; invoiceUPDATED stays a read).
var writeLikeRe = regexp.MustCompile(
	`^_*(?i:update|create|edit|cancel|revoke|deactivate|disable|terminate|approve|reject|refund|void|transfer|upsert|insert|modify|assign|unlink|detach|activate|enable|suspend|restore|publish|submit|register|add|set|send|pay|charge|share|grant|invite|merge|rename|lock|unlock|clear|confirm|accept|decline|execute|trigger|import|move|toggle|mark|reset|claim|withdraw|vote|follow|block|close|process|redeem|rotate|kill|finalize|book|checkout|purchase|subscribe|like|upvote|downvote|ban|mute|verify|renew|upgrade|downgrade|deploy|restart|pause|resume|generate|issue|sign|expire|extend|install|uninstall|launch|apply|consume|deposit|star|pin|open|start|stop|unupdate|uncreate|unedit|uncancel|unrevoke|undeactivate|undisable|unterminate|unapprove|unreject|unrefund|unvoid|untransfer|unupsert|uninsert|unmodify|unassign|undetach|unactivate|unenable|unsuspend|unrestore|unpublish|unsubmit|unregister|unadd|unset|unsend|unpay|uncharge|unshare|ungrant|uninvite|unmerge|unrename|unlock|unclear|unconfirm|unaccept|undecline|unexecute|untrigger|unimport|unmove|untoggle|unmark|unreset|unclaim|unwithdraw|unvote|unfollow|unblock|unclose|unprocess|unredeem|unrotate|unkill|unfinalize|unbook|uncheckout|unpurchase|unsubscribe|unlike|unupvote|undownvote|unban|unmute|unverify|unrenew|unupgrade|undowngrade|undeploy|unrestart|unpause|unresume|ungenerate|unissue|unsign|unexpire|unextend|uninstall|unlaunch|unapply|unconsume|undeposit|unstar|unpin|unopen|unstart|unstop)([A-Z_]|$|[0-9])` +
		`|[a-z](Update|Create|Edit|Cancel|Revoke|Deactivate|Disable|Terminate|Approve|Reject|Refund|Void|Transfer|Upsert|Insert|Modify|Assign|Unlink|Detach|Activate|Enable|Suspend|Restore|Publish|Submit|Register|Add|Set|Send|Pay|Charge|Share|Grant|Invite|Merge|Rename|Lock|Unlock|Clear|Confirm|Accept|Decline|Execute|Trigger|Import|Move|Toggle|Mark|Reset|Claim|Withdraw|Vote|Follow|Block|Close|Process|Redeem|Rotate|Kill|Finalize|Book|Checkout|Purchase|Subscribe|Like|Upvote|Downvote|Ban|Mute|Verify|Renew|Upgrade|Downgrade|Deploy|Restart|Pause|Resume|Generate|Issue|Sign|Expire|Extend|Install|Uninstall|Launch|Apply|Consume|Deposit|Star|Pin|Open|Start|Stop|Unupdate|Uncreate|Unedit|Uncancel|Unrevoke|Undeactivate|Undisable|Unterminate|Unapprove|Unreject|Unrefund|Unvoid|Untransfer|Unupsert|Uninsert|Unmodify|Unassign|Undetach|Unactivate|Unenable|Unsuspend|Unrestore|Unpublish|Unsubmit|Unregister|Unadd|Unset|Unsend|Unpay|Uncharge|Unshare|Ungrant|Uninvite|Unmerge|Unrename|Unlock|Unclear|Unconfirm|Unaccept|Undecline|Unexecute|Untrigger|Unimport|Unmove|Untoggle|Unmark|Unreset|Unclaim|Unwithdraw|Unvote|Unfollow|Unblock|Unclose|Unprocess|Unredeem|Unrotate|Unkill|Unfinalize|Unbook|Uncheckout|Unpurchase|Unsubscribe|Unlike|Unupvote|Undownvote|Unban|Unmute|Unverify|Unrenew|Unupgrade|Undowngrade|Undeploy|Unrestart|Unpause|Unresume|Ungenerate|Unissue|Unsign|Unexpire|Unextend|Uninstall|Unlaunch|Unapply|Unconsume|Undeposit|Unstar|Unpin|Unopen|Unstart|Unstop)([A-Z_]|$|[0-9])` +
		`|_(?i:update|create|edit|cancel|revoke|deactivate|disable|terminate|approve|reject|refund|void|transfer|upsert|insert|modify|assign|unlink|detach|activate|enable|suspend|restore|publish|submit|register|add|set|send|pay|charge|share|grant|invite|merge|rename|lock|unlock|clear|confirm|accept|decline|execute|trigger|import|move|toggle|mark|reset|claim|withdraw|vote|follow|block|close|process|redeem|rotate|kill|finalize|book|checkout|purchase|subscribe|like|upvote|downvote|ban|mute|verify|renew|upgrade|downgrade|deploy|restart|pause|resume|generate|issue|sign|expire|extend|install|uninstall|launch|apply|consume|deposit|star|pin|open|start|stop|unupdate|uncreate|unedit|uncancel|unrevoke|undeactivate|undisable|unterminate|unapprove|unreject|unrefund|unvoid|untransfer|unupsert|uninsert|unmodify|unassign|undetach|unactivate|unenable|unsuspend|unrestore|unpublish|unsubmit|unregister|unadd|unset|unsend|unpay|uncharge|unshare|ungrant|uninvite|unmerge|unrename|unlock|unclear|unconfirm|unaccept|undecline|unexecute|untrigger|unimport|unmove|untoggle|unmark|unreset|unclaim|unwithdraw|unvote|unfollow|unblock|unclose|unprocess|unredeem|unrotate|unkill|unfinalize|unbook|uncheckout|unpurchase|unsubscribe|unlike|unupvote|undownvote|unban|unmute|unverify|unrenew|unupgrade|undowngrade|undeploy|unrestart|unpause|unresume|ungenerate|unissue|unsign|unexpire|unextend|uninstall|unlaunch|unapply|unconsume|undeposit|unstar|unpin|unopen|unstart|unstop)(_|$|[0-9])` +
		`|[a-z](UPDATE|CREATE|EDIT|CANCEL|REVOKE|DEACTIVATE|DISABLE|TERMINATE|APPROVE|REJECT|REFUND|VOID|TRANSFER|UPSERT|INSERT|MODIFY|ASSIGN|UNLINK|DETACH|ACTIVATE|ENABLE|SUSPEND|RESTORE|PUBLISH|SUBMIT|REGISTER|ADD|SET|SEND|PAY|CHARGE|SHARE|GRANT|INVITE|MERGE|RENAME|LOCK|UNLOCK|CLEAR|CONFIRM|ACCEPT|DECLINE|EXECUTE|TRIGGER|IMPORT|MOVE|TOGGLE|MARK|RESET|CLAIM|WITHDRAW|VOTE|FOLLOW|BLOCK|CLOSE|PROCESS|REDEEM|ROTATE|KILL|FINALIZE|BOOK|CHECKOUT|PURCHASE|SUBSCRIBE|LIKE|UPVOTE|DOWNVOTE|BAN|MUTE|VERIFY|RENEW|UPGRADE|DOWNGRADE|DEPLOY|RESTART|PAUSE|RESUME|GENERATE|ISSUE|SIGN|EXPIRE|EXTEND|INSTALL|UNINSTALL|LAUNCH|APPLY|CONSUME|DEPOSIT|STAR|PIN|OPEN|START|STOP|UNUPDATE|UNCREATE|UNEDIT|UNCANCEL|UNREVOKE|UNDEACTIVATE|UNDISABLE|UNTERMINATE|UNAPPROVE|UNREJECT|UNREFUND|UNVOID|UNTRANSFER|UNUPSERT|UNINSERT|UNMODIFY|UNASSIGN|UNDETACH|UNACTIVATE|UNENABLE|UNSUSPEND|UNRESTORE|UNPUBLISH|UNSUBMIT|UNREGISTER|UNADD|UNSET|UNSEND|UNPAY|UNCHARGE|UNSHARE|UNGRANT|UNINVITE|UNMERGE|UNRENAME|UNLOCK|UNCLEAR|UNCONFIRM|UNACCEPT|UNDECLINE|UNEXECUTE|UNTRIGGER|UNIMPORT|UNMOVE|UNTOGGLE|UNMARK|UNRESET|UNCLAIM|UNWITHDRAW|UNVOTE|UNFOLLOW|UNBLOCK|UNCLOSE|UNPROCESS|UNREDEEM|UNROTATE|UNKILL|UNFINALIZE|UNBOOK|UNCHECKOUT|UNPURCHASE|UNSUBSCRIBE|UNLIKE|UNUPVOTE|UNDOWNVOTE|UNBAN|UNMUTE|UNVERIFY|UNRENEW|UNUPGRADE|UNDOWNGRADE|UNDEPLOY|UNRESTART|UNPAUSE|UNRESUME|UNGENERATE|UNISSUE|UNSIGN|UNEXPIRE|UNEXTEND|UNINSTALL|UNLAUNCH|UNAPPLY|UNCONSUME|UNDEPOSIT|UNSTAR|UNPIN|UNOPEN|UNSTART|UNSTOP)([A-Z][a-z]|_|$|[0-9])`)

// extraWriteLikeRe covers the write verbs the main
// list's segment shapes cannot reach: re-/de- prefixed
// forms whose stem is already a verb (deregister,
// reopen, resend — the prefix glues the stem into one
// lowercase word no boundary rule sees) and common
// verbs absent from the list (upload, deny, enroll,
// chargeback, promote, demote, reinstate, optOut,
// checkIn). Curated whole verbs only, never a bare
// re-/de- prefix rule: designInvoice and recordInvoice
// stay reads (review 2026-12-29). Digit boundaries
// (delete2FA, update2FA) are in the main regexes.
var extraWriteLikeRe = regexp.MustCompile(
	`^_*(?i:deregister|deauthorize|deprovision|delist|reopen|resend|reissue|reactivate|reassign|reapprove|reimport|retry|upload|deny|enroll|unenroll|chargeback|escalate|promote|demote|reinstate|optout|checkin)([A-Z_]|$|[0-9])` +
		`|[a-z](Deregister|Deauthorize|Deprovision|Delist|Reopen|Resend|Reissue|Reactivate|Reassign|Reapprove|Reimport|Retry|Upload|Deny|Enroll|Unenroll|Chargeback|Escalate|Promote|Demote|Reinstate|OptOut|CheckIn)([A-Z_]|$|[0-9])` +
		`|_(?i:deregister|deauthorize|deprovision|delist|reopen|resend|reissue|reactivate|reassign|reapprove|reimport|retry|upload|deny|enroll|unenroll|chargeback|escalate|promote|demote|reinstate|optout|checkin)(_|$|[0-9])` +
		`|[a-z](DEREGISTER|DEAUTHORIZE|DEPROVISION|DELIST|REOPEN|RESEND|REISSUE|REACTIVATE|REASSIGN|REAPPROVE|REIMPORT|RETRY|UPLOAD|DENY|ENROLL|UNENROLL|CHARGEBACK|ESCALATE|PROMOTE|DEMOTE|REINSTATE|OPTOUT|CHECKIN)([A-Z][a-z]|_|$|[0-9])`)

// Digit boundary (lane H 2026-12-31): a verb followed
// by a digit is a write whatever follows the digit —
// delete2fa/update2fa are the lowercase spelling of
// delete2FA, and requiring an uppercase letter after
// the digit planned them as reads.
//
// extraDeleteLikeRe: truncate is a delete verb the main
// list's shapes miss (lane F 2026-12-30).
var extraDeleteLikeRe = regexp.MustCompile(
	`^_*(?i:truncate)([A-Z_]|$|[0-9])` +
		`|[a-z](Truncate)([A-Z_]|$|[0-9])` +
		`|_(?i:truncate)(_|$|[0-9])` +
		`|[a-z](TRUNCATE)([A-Z][a-z]|_|$|[0-9])`)

// sessionWriteLikeRe covers write verbs outside the main
// list that a query root must never be rendered as a read
// for: session verbs (logout/login), destructive/admin
// verbs (flush, migrate, seed, shutdown, backup),
// impersonation (impersonate, switchUser, assumeRole),
// money movement (payout, cashOut, topUp, capture,
// settle) and lifecycle verbs (provision, offboard,
// onboard, mint, notify, sync) (lane F 2026-12-30).
var sessionWriteLikeRe = regexp.MustCompile(
	`^_*(?i:logout|login|flush|migrate|impersonate|switch|assume|mint|notify|sync|seed|shutdown|payout|cashout|topup|capture|settle|provision|offboard|onboard|backup)([A-Z_]|$|[0-9])` +
		`|[a-z](Logout|Login|Flush|Migrate|Impersonate|Switch|Assume|Mint|Notify|Sync|Seed|Shutdown|Payout|CashOut|TopUp|Capture|Settle|Provision|Offboard|Onboard|Backup)([A-Z_]|$|[0-9])` +
		`|_(?i:logout|login|flush|migrate|impersonate|switch|assume|mint|notify|sync|seed|shutdown|payout|cashout|topup|capture|settle|provision|offboard|onboard|backup)(_|$|[0-9])` +
		`|[a-z](LOGOUT|LOGIN|FLUSH|MIGRATE|IMPERSONATE|SWITCH|ASSUME|MINT|NOTIFY|SYNC|SEED|SHUTDOWN|PAYOUT|CASHOUT|TOPUP|CAPTURE|SETTLE|PROVISION|OFFBOARD|ONBOARD|BACKUP)([A-Z][a-z]|_|$|[0-9])`)

func isWriteLike(field string) bool {
	// changeLog is a read listing, not a write verb
	// segment; "change" is deliberately not a verb here.
	return writeLikeRe.MatchString(field) ||
		extraWriteLikeRe.MatchString(field) ||
		sessionWriteLikeRe.MatchString(field)
}

func isDeleteLike(field string) bool {
	return deleteLikeRe.MatchString(field) ||
		extraDeleteLikeRe.MatchString(field)
}

// Plan builds the probe list from inventory entries.
// Refused-only and inconclusive-only paths stay on the
// plan at the lowest priority: a refusal recorded for
// the owner's own ID says nothing about another
// identity's ID, which is exactly the untested case.
func Plan(entries []graphql.Entry) []Probe {
	entries = mergeEntries(entries)
	var probes []Probe
	seen := map[string]bool{}
	for _, e := range entries {
		// Normalise before classifying: a cased or padded
		// operation (" Mutation ") is still a mutation,
		// and the endpoint is scrubbed of query/fragment/
		// userinfo so plan output never carries a token
		// (the inventory already path-templates it; this
		// is defence in depth for other entry sources).
		op := strings.ToLower(strings.TrimSpace(e.Operation))
		field := stripControls(strings.TrimSpace(e.RootField))
		endpoint := scrubEndpoint(e.Endpoint)
		key := op + "\x00" + field + "\x00" + endpoint
		if seen[key] || field == "" {
			continue
		}
		seen[key] = true
		p := Probe{
			Operation:     op,
			RootField:     field,
			Endpoint:      endpoint,
			IDVariables:   identNames(e.IDVariables),
			GlobalIDTypes: typeNames(e.GlobalIDTypes),
			Signal:        strings.ToLower(stripControls(strings.TrimSpace(e.Verdict))),
		}
		// Order matters: delete naming and mutation win
		// over node/introspection labels, which must never
		// mask a state-changing path as a read.
		switch {
		case op == "mutation" && isDeleteLike(field):
			p.Kind, p.Priority, p.StateChanging = KindDeleteLike, 10, true
			p.Proof = "owner post-state shows the canary object gone/soft-deleted after the other identity's mutation, reproduced on a fresh canary (stateverify); a 200/data payload alone proves nothing"
		case op != "mutation" && isDeleteLike(field):
			// Delete-named query/subscription: bad-but-real
			// APIs mutate on GET/query. Treat as
			// state-changing, never render into the
			// aliased read query.
			p.Kind, p.Priority, p.StateChanging = KindDeleteLike, 15, true
			p.Proof = "owner post-state shows the canary object gone/soft-deleted after the other identity's delete-named query, reproduced on a fresh canary (stateverify)"
		case op == "mutation":
			// Mutation authority wins over every field
			// label: a mutation node/__schema is still
			// state-changing.
			p.Kind, p.Priority, p.StateChanging = KindMutation, 40, true
			p.Proof = "owner pre/post state change under the other identity's mutation (stateverify), reproduced twice; mutation payload echo is not proof"
		case op != "query" && op != "subscription":
			// Unknown operation authority (persisted,
			// empty, anything else, lane N): the server
			// may run a mutation behind it, so it is
			// never planned or rendered as a read.
			p.Kind, p.Priority, p.StateChanging = KindUnknown, 40, true
			p.Proof = "resolve the operation type first (persisted/unknown operations may be mutations); until proven a query, treat as state-changing and confirm via owner pre/post state (stateverify)"
		case isWriteLike(field):
			// Write-named query/subscription: same
			// reasoning as delete-named, never rendered
			// into the aliased read query.
			p.Kind, p.Priority, p.StateChanging = KindWriteLike, 15, true
			p.Proof = "owner pre/post state change after the other identity's write-named query/subscription, reproduced on a fresh canary (stateverify); a served payload alone proves nothing"
		case op == "subscription":
			p.Kind, p.Priority = KindSubscription, 60
			p.Proof = "owner's canary marker delivered to the other identity's subscription, absent from that identity's baseline, reproduced twice"
		case e.Introspection || field == "__schema" || field == "__type":
			p.Kind, p.Priority = KindIntrospect, 90
			p.Proof = "schema data served to a non-admin identity (disclosure signal; gate introspection, not an object finding)"
		case e.NodeField || field == "node" || field == "nodes":
			p.Kind, p.Priority = KindNode, 20
			p.Proof = "owner's canary marker in the other identity's node response, absent from that identity's baseline, reproduced twice"
		default:
			p.Kind, p.Priority = KindDirect, 30
			p.Proof = "owner's canary marker (or private value) in the other identity's response, absent from baseline, reproduced twice"
		}
		// Cross-served signals jump the queue within
		// their kind: the recording already shows the
		// same ID reaching two identities.
		if p.Signal == graphql.VerdictCrossIDServed ||
			p.Signal == graphql.VerdictGlobalIDCrossServed {
			p.Priority -= 5
		}
		if p.Signal == graphql.VerdictRefusedOnly {
			p.Priority += 50
		}
		probes = append(probes, p)
	}
	// Full tie-break chain: plan order must not depend on
	// entry order, or evidence packs stop reproducing.
	sort.SliceStable(probes, func(i, j int) bool {
		a, b := probes[i], probes[j]
		if a.Priority != b.Priority {
			return a.Priority < b.Priority
		}
		if a.RootField != b.RootField {
			return a.RootField < b.RootField
		}
		if a.Endpoint != b.Endpoint {
			return a.Endpoint < b.Endpoint
		}
		if a.Operation != b.Operation {
			return a.Operation < b.Operation
		}
		return a.Kind < b.Kind
	})
	return probes
}

// stripControls removes C0/DEL control characters so a
// recorded name can never inject lines into plan output.
func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// scrubEndpoint keeps scheme/host/path (distinct hosts
// stay distinct endpoints) and drops query, fragment and
// userinfo, which is where tokens and passwords ride.
func scrubEndpoint(raw string) string {
	s := stripControls(strings.TrimSpace(raw))
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	// Matrix parameters (;jsessionid=…) ride in the path
	// and carry session material exactly like a query
	// string (lane F 2026-12-30).
	if strings.Contains(s, ";") {
		parts := strings.Split(s, "/")
		for i, part := range parts {
			if j := strings.Index(part, ";"); j >= 0 {
				parts[i] = part[:j]
			}
		}
		s = strings.Join(parts, "/")
	}
	authorityStart := -1
	if i := strings.Index(s, "://"); i >= 0 {
		authorityStart = i + 3
	} else if strings.HasPrefix(s, "//") {
		// Scheme-relative endpoint: userinfo rides in
		// the same authority position (2026-12-26).
		authorityStart = 2
	}
	if authorityStart >= 0 {
		rest := s[authorityStart:]
		authority := rest
		if j := strings.Index(rest, "/"); j >= 0 {
			authority = rest[:j]
		}
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			s = s[:authorityStart] + rest[at+1:]
		}
	} else {
		// Bare userinfo with no scheme (user:pass@host/…)
		// is still userinfo (lane F 2026-12-30).
		authority := s
		if j := strings.Index(s, "/"); j >= 0 {
			authority = s[:j]
		}
		if at := strings.LastIndex(authority, "@"); at >= 0 {
			s = s[at+1:]
		}
	}
	return s
}

// identNames copies only valid GraphQL names: ID variable
// names are identifiers by contract, and anything else is
// unusable in a plan and must not ride into printed output.
func identNames(in []string) []string {
	var out []string
	for _, name := range in {
		if name = strings.TrimSpace(name); fieldNameRe.MatchString(name) {
			out = append(out, name)
		}
	}
	return out
}

// typeNames copies global-ID type names, which are not
// always GraphQL names: a gid type may be a namespaced
// model name ("Admin::User") and a base64 type prefix may
// carry dots/dashes ("app.User"). Dropping those (the old
// identNames behaviour) silently removed the type from
// the plan, so FilterType could not match the very paths
// that carried it. Segments must still be name-like, so
// nothing unprintable rides into plan output.
var typeNameRe = regexp.MustCompile(
	`^[_A-Za-z][_0-9A-Za-z]*((::|[.-])[_A-Za-z][_0-9A-Za-z]*)*$`)

func typeNames(in []string) []string {
	var out []string
	for _, name := range in {
		if name = strings.TrimSpace(name); typeNameRe.MatchString(name) {
			out = append(out, name)
		}
	}
	return out
}

var fieldNameRe = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]*$`)

// AliasedReadQuery renders one read-only aliased query
// asking for the owner's object through every planned
// read path at once, as the other identity. Aliases
// keep each path's answer attributable: data.<alias>
// null vs object is the per-path verdict input, and a
// partial-data response (one path null, another
// served) is exactly the inconsistent-check shape.
//
// Only node/direct query probes with a known ID variable
// are rendered; mutations, subscriptions and delete-named
// fields are refused here too, not only in Plan, so a
// mislabelled probe cannot slip into the read query. All
// rendered paths share one endpoint (the one with the
// most read paths) — one query can only be sent to one
// endpoint,
// and mixing endpoints would misattribute refusals;
// other-endpoint paths are skipped and named. The
// variable is a placeholder ($id) — the operator
// supplies the canary object's ID/global ID; no ID
// value is ever baked in here. Field names are
// validated, never interpolated raw.
func AliasedReadQuery(probes []Probe) (string, []string, error) {
	return AliasedReadQueryFields(probes, []string{"id"})
}

// AliasedReadQueryFields is AliasedReadQuery with an
// operator-chosen selection set: { id } alone can never
// carry the canary marker, so the operator names the
// marker-bearing field(s) their schema exposes (e.g.
// body, title). Field names are validated, never
// interpolated raw.
func AliasedReadQueryFields(probes []Probe, fields []string) (string, []string, error) {
	if len(fields) == 0 {
		fields = []string{"id"}
	}
	seenField := map[string]bool{}
	selectionFields := fields[:0:0]
	for _, f := range fields {
		if !fieldNameRe.MatchString(f) {
			return "", nil, fmt.Errorf("gqlpaths: invalid selection field %q", f)
		}
		if !seenField[f] {
			seenField[f] = true
			selectionFields = append(selectionFields, f)
		}
	}
	selection := "{ " + strings.Join(selectionFields, " ") + " }"
	// One query, one endpoint: render the endpoint with
	// the most read paths (ties keep plan order) and name
	// the rest in skipped, never mix them in.
	endpoint, best := "", -1
	perEndpoint := map[string]int{}
	for _, p := range probes {
		if _, ok := readArg(p); ok {
			perEndpoint[p.Endpoint]++
		}
	}
	for _, p := range probes {
		if n := perEndpoint[p.Endpoint]; n > best {
			endpoint, best = p.Endpoint, n
		}
	}
	var lines, skipped []string
	usedAlias := map[string]bool{}
	for _, p := range probes {
		label := stripControls(p.RootField)
		op := strings.ToLower(strings.TrimSpace(p.Operation))
		if p.StateChanging || (p.Kind != KindNode && p.Kind != KindDirect) ||
			op != "query" || isDeleteLike(p.RootField) || isWriteLike(p.RootField) {
			skipped = append(skipped, label+" ("+stripControls(p.Kind)+")")
			continue
		}
		arg, ok := readArg(p)
		if !ok {
			skipped = append(skipped, label+" (unrenderable field/variable)")
			continue
		}
		if p.Endpoint != endpoint {
			skipped = append(skipped, fmt.Sprintf(
				"%s (different endpoint %s; render separately)",
				label, scrubEndpoint(p.Endpoint)))
			continue
		}
		alias := "p_" + p.RootField
		for n := 2; usedAlias[alias]; n++ {
			alias = fmt.Sprintf("p_%s_%d", p.RootField, n)
		}
		usedAlias[alias] = true
		if p.RootField == "nodes" {
			lines = append(lines, fmt.Sprintf("  %s: %s(%s: [$id]) %s", alias, p.RootField, arg, selection))
		} else {
			lines = append(lines, fmt.Sprintf("  %s: %s(%s: $id) %s", alias, p.RootField, arg, selection))
		}
	}
	if len(lines) == 0 {
		return "", skipped, fmt.Errorf("gqlpaths: no renderable read paths in plan")
	}
	q := "query B0laMultiPath($id: ID!) {\n" + strings.Join(lines, "\n") + "\n}"
	return q, skipped, nil
}

// readArg reports whether a probe may be rendered into
// the aliased read query, and with which argument name.
// It re-checks operation and delete naming instead of
// trusting Kind/StateChanging alone.
func readArg(p Probe) (string, bool) {
	op := strings.ToLower(strings.TrimSpace(p.Operation))
	if p.StateChanging || (p.Kind != KindNode && p.Kind != KindDirect) ||
		op != "query" || isDeleteLike(p.RootField) || isWriteLike(p.RootField) ||
		!fieldNameRe.MatchString(p.RootField) {
		return "", false
	}
	arg := pickArg(p)
	return arg, arg != ""
}

// pickArg chooses the argument name to render. The
// inventory records variable names, not argument names,
// so the canonical name wins when it was seen (Relay
// node(id:)/nodes(ids:), direct id:); otherwise the
// first valid recorded name is the fallback. Invalid
// names are never rendered and never block a valid one.
func pickArg(p Probe) string {
	// Relay node(id:)/nodes(ids:) argument names are
	// fixed by the spec: rendering the recorded variable
	// spelling instead (node(ids:), nodes(id:)) makes a
	// server reject the whole aliased query, sinking
	// every path in it (lane F 2026-12-30).
	if p.RootField == "node" {
		return "id"
	}
	if p.RootField == "nodes" {
		return "ids"
	}
	preferred := "id"
	fallback := ""
	for _, name := range p.IDVariables {
		if !fieldNameRe.MatchString(name) {
			continue
		}
		if name == preferred {
			return name
		}
		if fallback == "" {
			fallback = name
		}
	}
	return fallback
}

// Coverage reports which planned paths have no recorded
// cross-identity test yet. tested holds "operation
// rootField" keys the operator has actually probed.
// A plan where the direct field was tested but node
// was not is the partial-fix gap, named explicitly.
type Coverage struct {
	Planned  int
	Tested   int
	Untested []Probe
	// PartialFixRisk: at least one path tested and at
	// least one read path to the same surface untested.
	PartialFixRisk bool
}

func CoverageOf(probes []Probe, tested map[string]bool) Coverage {
	// Operator keys are normalised the way Plan
	// normalises probes: operation case folds and an
	// endpoint still carrying a query string or matrix
	// parameter names the same endpoint (lane F
	// 2026-12-30). Conflicting spellings of one key
	// resolve deterministically, explicit not-tested
	// winning (lane BT 2026-12-30): overwriting in map
	// iteration order flipped Tested run to run and
	// could claim coverage the operator denied.
	canonical := func(key string) string {
		parts := strings.SplitN(key, " ", 3)
		if len(parts) < 2 {
			return key
		}
		endpoint := ""
		if len(parts) == 3 {
			endpoint = scrubEndpoint(parts[2])
		}
		return strings.ToLower(strings.TrimSpace(parts[0])) +
			" " + stripControls(strings.TrimSpace(parts[1])) +
			" " + endpoint
	}
	normalised := map[string]bool{}
	for key, v := range tested {
		if !v {
			normalised[canonical(key)] = false
		}
	}
	for key, v := range tested {
		if v {
			if _, denied := normalised[canonical(key)]; !denied {
				normalised[canonical(key)] = true
			}
		}
	}
	c := Coverage{Planned: len(probes)}
	for _, p := range probes {
		op := strings.ToLower(strings.TrimSpace(p.Operation))
		endpoint := scrubEndpoint(p.Endpoint)
		if normalised[op+" "+stripControls(p.RootField)+" "+endpoint] {
			c.Tested++
		} else {
			c.Untested = append(c.Untested, p)
		}
	}
	c.PartialFixRisk = c.Tested > 0 && len(c.Untested) > 0
	return c
}

// Summary is the one-line plan digest for CLI/report.
func Summary(probes []Probe) string {
	byKind := map[string]int{}
	stateChanging := 0
	for _, p := range probes {
		// Kind is printed: only the known kinds may
		// appear, so a hand-built probe cannot forge
		// summary lines through it (lane BT 2026-12-30).
		kind := p.Kind
		switch kind {
		case KindNode, KindDirect, KindMutation,
			KindDeleteLike, KindWriteLike, KindUnknown,
			KindIntrospect, KindSubscription:
		default:
			kind = "unknown"
		}
		byKind[kind]++
		if p.StateChanging {
			stateChanging++
		}
	}
	kinds := make([]string, 0, len(byKind))
	for k := range byKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		parts = append(parts, fmt.Sprintf("%s=%d", k, byKind[k]))
	}
	return fmt.Sprintf("%d path(s) [%s], %d state-changing (canary + --allow-writes only)",
		len(probes), strings.Join(parts, " "), stateChanging)
}

// FilterType narrows a plan to paths plausibly reaching
// one object type: node refetch (any type), paths whose
// recorded global IDs decode to the type, and direct/
// mutation fields naming the type. Introspection is
// dropped — it reaches schema, not the object. An
// empty type returns the plan unchanged.
func FilterType(probes []Probe, typeName string) []Probe {
	typeName = strings.TrimSpace(typeName)
	if typeName == "" {
		return probes
	}
	var out []Probe
	for _, p := range probes {
		if p.Kind == KindNode {
			out = append(out, p)
			continue
		}
		match := fieldNamesType(p.RootField, typeName)
		for _, t := range p.GlobalIDTypes {
			// Singular/plural spelling of the type counts
			// either way round, irregular plurals
			// included (Category/categories,
			// Status/statuses, Class/classes). A
			// namespaced global-ID type (Admin::User,
			// app.User) also reaches its bare type name
			// (lane F 2026-12-30).
			t = strings.TrimSpace(t)
			if sameTypeName(t, typeName) ||
				!strings.ContainsAny(typeName, ":.-") &&
					sameTypeName(lastTypeSegment(t), typeName) {
				match = true
			}
		}
		if match && p.Kind != KindIntrospect {
			out = append(out, p)
		}
	}
	return out
}

// lastTypeSegment is the bare type name of a namespaced
// global-ID type (Admin::User -> User, app.User -> User).
func lastTypeSegment(typeName string) string {
	parts := strings.FieldsFunc(typeName, func(r rune) bool {
		return r == ':' || r == '.' || r == '-'
	})
	if len(parts) == 0 {
		return typeName
	}
	return parts[len(parts)-1]
}

// fieldNamesType: camelCase/snake segment match, so
// FilterType("User") does not keep abuserReport. A
// namespaced type matches by segment sequence
// (Admin::User keeps adminUser).
func fieldNamesType(field, typeName string) bool {
	segments := []string{}
	cur := ""
	for _, r := range field {
		if r == '_' || r == '-' {
			if cur != "" {
				segments = append(segments, cur)
				cur = ""
			}
			continue
		}
		if r >= 'A' && r <= 'Z' && cur != "" {
			segments = append(segments, cur)
			cur = string(r)
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		segments = append(segments, cur)
	}
	trimmed := make([]string, 0, len(segments))
	for _, seg := range segments {
		// Versioned fields (invoice2) still name the type.
		trimmed = append(trimmed,
			strings.TrimRight(seg, "0123456789"))
	}
	typeParts := strings.FieldsFunc(typeName, func(r rune) bool {
		return r == ':' || r == '.' || r == '-'
	})
	if len(typeParts) > 1 {
		for i := 0; i+len(typeParts) <= len(trimmed); i++ {
			match := true
			for j, part := range typeParts {
				if !sameTypeName(trimmed[i+j], part) {
					match = false
					break
				}
			}
			if match {
				return true
			}
		}
		return false
	}
	for _, seg := range trimmed {
		if seg == "" {
			continue
		}
		if sameTypeName(seg, typeName) {
			return true
		}
	}
	return false
}

// sameTypeName compares type names up to singular/plural
// spelling.
func sameTypeName(a, b string) bool {
	return strings.EqualFold(singularType(a), singularType(b))
}

func singularType(s string) string {
	lower := strings.ToLower(s)
	switch lower {
	case "people":
		return "person"
	case "children":
		return "child"
	case "men":
		return "man"
	case "women":
		return "woman"
	case "feet":
		return "foot"
	case "teeth":
		return "tooth"
	case "geese":
		return "goose"
	case "mice":
		return "mouse"
	case "oxen":
		return "ox"
	}
	switch {
	case strings.HasSuffix(lower, "ies") && len(s) > 3:
		return s[:len(s)-3] + "y"
	case strings.HasSuffix(lower, "ses") ||
		strings.HasSuffix(lower, "xes") ||
		strings.HasSuffix(lower, "zes") ||
		strings.HasSuffix(lower, "ches") ||
		strings.HasSuffix(lower, "shes"):
		return s[:len(s)-2]
	case strings.HasSuffix(lower, "s") &&
		!strings.HasSuffix(lower, "ss") &&
		!strings.HasSuffix(lower, "us") &&
		!strings.HasSuffix(lower, "is"):
		return s[:len(s)-1]
	}
	return s
}

// mergeEntries unions inventory rows for the same
// (operation, root field, endpoint) path instead of
// dropping all but the first: the dropped row may be
// the one carrying the canonical ID variable, the
// global-ID type, the node flag or the cross-served
// signal, and losing it misbinds the probe
// (2026-12-26). The loudest verdict wins.
func mergeEntries(entries []graphql.Entry) []graphql.Entry {
	var order []string
	byKey := map[string]*graphql.Entry{}
	for _, e := range entries {
		op := strings.ToLower(strings.TrimSpace(e.Operation))
		field := stripControls(strings.TrimSpace(e.RootField))
		endpoint := scrubEndpoint(e.Endpoint)
		key := op + "\x00" + field + "\x00" + endpoint
		cur, ok := byKey[key]
		if !ok {
			cp := e
			byKey[key] = &cp
			order = append(order, key)
			continue
		}
		cur.IDVariables = unionStrings(cur.IDVariables, e.IDVariables)
		cur.GlobalIDTypes = unionStrings(cur.GlobalIDTypes, e.GlobalIDTypes)
		cur.Introspection = cur.Introspection || e.Introspection
		cur.NodeField = cur.NodeField || e.NodeField
		if verdictRank(e.Verdict) < verdictRank(cur.Verdict) {
			cur.Verdict = e.Verdict
		}
	}
	out := make([]graphql.Entry, 0, len(order))
	for _, key := range order {
		out = append(out, *byKey[key])
	}
	return out
}

func unionStrings(a, b []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range append(append([]string{}, a...), b...) {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	// Sorted: a merged path must not make the plan, the
	// rendered argument or evidence packs depend on
	// entry order (2026-12-28).
	sort.Strings(out)
	return out
}

func verdictRank(verdict string) int {
	switch strings.ToLower(strings.TrimSpace(verdict)) {
	case graphql.VerdictGlobalIDCrossServed, graphql.VerdictCrossIDServed:
		return 0
	case graphql.VerdictIntrospectionServed:
		return 1
	case graphql.VerdictTypeConfusion, graphql.VerdictSensitiveServed:
		return 2
	case graphql.VerdictMutationMulti:
		return 3
	case graphql.VerdictNodeGlobalIDServed, graphql.VerdictGlobalIDServed,
		graphql.VerdictServed:
		return 4
	case graphql.VerdictInconclusive:
		return 5
	default:
		return 6
	}
}
