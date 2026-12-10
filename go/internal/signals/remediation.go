package signals

// Remediation returns the fix an operator applies if the
// Week 4 oracle confirms a signal of this module. The
// commercial bar set 2026-12-05: findings carry fix
// recommendations, not just accusations. The text is
// deliberately conditional — a signal is not a finding,
// and the fix is written for the confirmed case. Every
// module Collect can emit has an entry; the fallback is
// the generic ownership rule, never empty.
func Remediation(module, verdict string) string {
	switch module {
	case "actionlevel":
		return "authorise the object, not just the verb: load it scoped to the caller (owner/tenant in the query) before any PUT/PATCH/DELETE, and add a cross-identity write test per family"
	case "adminpath":
		return "deny by default at the router: privileged routes require an explicit role check in middleware before the handler, and a route with no policy fails CI"
	case "bulk":
		return "apply the single-item ownership check to every ID in the batch, return per-item refusals, and never let the bulk route be weaker than its single-item sibling"
	case "cachedeception":
		return "never cache authenticated responses, set Cache-Control: no-store on private data, and make the origin ignore static suffixes on dynamic routes"
	case "chainleak":
		return "stop disclosing other identities' object IDs in responses, and re-check ownership when an ID is used, wherever it was learned"
	case "corspreflight":
		return "allowlist CORS origins explicitly, never reflect arbitrary Origin values, and only send credentialed CORS headers to trusted origins"
	case "debugpath":
		return "disable debug/info endpoints outside development or gate them behind admin auth and network allowlists; never expose env/heapdump/metrics publicly"
	case "enumeration":
		return "scope list/detail queries to the caller and rate-limit ID walks per identity; unguessable IDs are defence in depth, not the fix"
	case "errorleak":
		return "return generic error bodies to clients (no stack traces, SQL, paths or framework detail) and log the detail server-side only"
	case "existoracle":
		return "make foreign and non-existent objects indistinguishable: same status and same body shape (404 for both), so existence cannot be probed"
	case "fieldvis":
		return "return per-role response shapes (DTOs/serialisers) instead of the full record, and strip sensitive fields before the response leaves the data layer"
	case "grants":
		return "re-validate standing grants on every use and revoke them server-side when access is withdrawn; a grant must not outlive its revocation"
	case "graphql":
		if verdict == "introspection_served" {
			return "disable GraphQL introspection outside development or gate it behind an admin role"
		}
		return "enforce ownership inside every resolver/data-layer lookup, not only the REST handler, and apply field-level authorisation per role"
	case "loginthrottle":
		return "rate-limit and progressively lock out repeated login failures per account and IP, with generic errors that do not reveal whether the account exists"
	case "methodmix":
		return "enforce authentication and authorisation in middleware before routing so every verb on a path gets the same check"
	case "oauth":
		return "use authorization code flow with PKCE, exact-match redirect URIs against a registered allowlist, and short-lived tokens"
	case "rebind":
		return "validate foreign keys against the caller's ownership, not mere existence, before binding another object into a write"
	case "recovery":
		return "make recovery responses indistinguishable for known and unknown accounts, deliver reset tokens only out-of-band with short expiry and single use, and never echo a reset token in an API response or URL that gets logged"
	case "redirect":
		return "allowlist redirect targets to relative paths or known hosts; never reflect a client-supplied absolute URL into a Location header"
	case "safetypolicy":
		return "bind credentials to one origin and keep secrets out of URLs; exclude destructive and non-idempotent writes from replay and prove access control with canary objects instead"
	case "secondpath":
		return "route every path to the same record through one authorisation layer — export, search, bulk and nested routes included"
	case "sensitivefile":
		return "remove sensitive files from the web root, block dotfiles/backups at the server, and rotate any secret that was served"
	case "shadow":
		return "inventory every served route, declare it in the spec with its auth policy, and remove or gate undocumented and zombie operations"
	case "ssrf":
		return "allowlist outbound destinations, block private/link-local/metadata addresses at fetch time (including after redirects and DNS resolution), and never fetch a client-supplied URL unchecked"
	case "tenantid":
		return "derive tenant context from the validated session/token, never from a client-supplied field, header or parameter"
	case "upload":
		return "allowlist upload types by content, store files outside the web root with random names, serve them with safe Content-Type/Content-Disposition, and reject traversal in filenames"
	case "versiondrift":
		return "apply the same authorisation policy to every API version of a family and retire old versions that cannot enforce it"
	case "websocket":
		return "serve sockets over wss only, authenticate the upgrade and authorise every channel/topic per identity, validate Origin, and keep tokens out of socket URLs (use a short-lived ticket or header)"
	case "workflow":
		return "check ownership and state-transition permission together: only the owner (or an authorised role) may move an object through its workflow"
	case "xxe":
		return "disable XML external entities/DTD processing and never deserialize untrusted native formats; use safe parsers and signed, schema-checked payloads"
	case "xloc":
		return "accept each identifier from exactly one location and reject conflicting duplicates, so a second copy cannot override the checked one"
	default:
		return "enforce object-level authorisation in the data layer: scope every lookup by the caller's identity from the validated session, never from request parameters"
	}
}
