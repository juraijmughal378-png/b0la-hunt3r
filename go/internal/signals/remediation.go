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
	case "amplify":
		switch verdict {
		case "amplify_sensitive_alias":
			return "count operations and resolved fields in the rate limiter, not HTTP requests; cap aliases per operation and never let one request carry many credential or OTP attempts"
		case "amplify_large_batch":
			return "disable or cap GraphQL array batching, count every batched operation against the rate limit, and apply query cost analysis per operation"
		case "amplify_many_aliases":
			return "cap aliases and total field count per operation and enforce query depth/cost limits server-side"
		case "amplify_rest_array_pack":
			return "cap array-pack size per request and authorise and rate-limit every element as its own operation"
		}
		return "count operations, not HTTP requests, in rate limits and apply query cost analysis"
	case "apikeyleak":
		return "revoke and rotate any exposed credential, never return key material in responses or error bodies, keep secrets out of URLs, and scope every key to one identity with least privilege"
	case "apicost":
		return "cap page size and list length server-side, bound GraphQL depth/aliases/query cost, paginate or stream large answers, and rate-limit expensive routes per identity"
	case "adminpath":
		return "deny by default at the router: privileged routes require an explicit role check in middleware before the handler, and a route with no policy fails CI"
	case "bulk":
		return "apply the single-item ownership check to every ID in the batch, return per-item refusals, and never let the bulk route be weaker than its single-item sibling"
	case "bizflow":
		switch verdict {
		case "bizflow_client_priced":
			return "price, discount and currency on the server from item IDs and quantities, in integer minor units; never trust a client-supplied total"
		case "bizflow_negative_quantity":
			return "validate quantities server-side (positive integers within bounds) and recompute totals from the catalog"
		case "bizflow_step_skip":
			return "keep workflow state server-side and allow only listed transitions; a later step must verify the earlier steps completed"
		case "bizflow_repeated_use":
			return "limit the flow per account and per instrument, with cooldowns and abuse monitoring, and make one-time actions idempotent with a single-use token"
		case "bizflow_distributed_use":
			return "limit the flow per account and per instrument, correlate identities by device/payment linkage, and monitor aggregate velocity across identities, not only per-account counts"
		}
		return "cover every sensitive business flow with misuse cases (edited prices, concurrent redemption, direct step calls) and per-account limits"
	case "cachedeception":
		return "never cache authenticated responses, set Cache-Control: no-store on private data, and make the origin ignore static suffixes on dynamic routes"
	case "cachepoison":
		return "key the cache on every input that changes the response (or strip unkeyed X-Forwarded-*/X-Original-URL headers at the edge), send Vary for negotiated headers, and never shared-cache authenticated or private responses (Cache-Control: private, no-store)"
	case "chainleak":
		return "stop disclosing other identities' object IDs in responses, and re-check ownership when an ID is used, wherever it was learned"
	case "corspreflight":
		return "allowlist CORS origins explicitly, never reflect arbitrary Origin values, and only send credentialed CORS headers to trusted origins"
	case "deserial":
		return "never deserialize untrusted native formats (Java/PHP/.NET BinaryFormatter/pickle/YAML object tags); use data-only formats with schema validation, or sign payloads and allowlist types"
	case "csrfguard":
		return "require an anti-CSRF token (or strict Origin/Referer validation) on every cookie-authenticated state change, and set session cookies SameSite=Lax/Strict with Secure and HttpOnly"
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
	case "grpcguard":
		return "disable gRPC server reflection outside development, authenticate and authorise every method in an interceptor (not only the REST middleware), and serve gRPC over TLS only"
	case "headerpolicy":
		switch verdict {
		case "session_cookie_missing_secure", "session_cookie_missing_httponly",
			"session_cookie_missing_samesite", "session_cookie_samesite_invalid",
			"session_cookie_samesite_none_without_secure":
			return "set session cookies with Secure, HttpOnly and an explicit SameSite=Lax/Strict (None only with Secure, for deliberate cross-site use), ideally with the __Host- prefix"
		case "hsts_missing", "hsts_weak", "frame_protection_missing", "frame_protection_weak",
			"content_type_options_missing", "content_type_options_invalid",
			"referrer_policy_missing", "referrer_policy_weak", "permissions_policy_missing":
			return "send the hardening set on every response: Strict-Transport-Security: max-age=31536000; includeSubDomains, X-Content-Type-Options: nosniff, X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors, Referrer-Policy: strict-origin-when-cross-origin, and a Permissions-Policy disabling unused features"
		}
		return "set Cache-Control: no-store (or private) on every authenticated response, and allowlist exact trusted origins for credentialed CORS — never a wildcard or the null origin"
	case "hostinject":
		return "never build links or redirects from client-supplied host values; use a configured canonical base URL and allowlist hosts"
	case "hpp":
		return "reject duplicated parameters server-side (or define one canonical source and ignore the rest), so WAF, framework and backend can never read different values for the same name"
	case "injectmark":
		return "parameterise every query (prepared statements / bound parameters), validate request body shapes against a schema and reject $-prefixed operator keys from clients, encode template input by context, and return generic errors with detail logged server-side only"
	case "jwtalg":
		return "pin the JWT algorithm server-side, reject alg=none, and resolve kid only against a fixed key registry"
	case "loginthrottle":
		return "rate-limit and progressively lock out repeated login failures per account and IP, with generic errors that do not reveal whether the account exists"
	case "methodmix":
		return "enforce authentication and authorisation in middleware before routing so every verb on a path gets the same check"
	case "methodoverride":
		return "disable HTTP method override where clients do not need it; where it stays, resolve the effective verb before authentication, authorisation, CSRF and WAF checks, and ignore override carriers on safe verbs"
	case "paramtype":
		return "declare one type per parameter and enforce it server-side: reject array/object values for scalar fields, disable bracket-object parsing on auth parameters, and never pass client-shaped objects into query drivers"
	case "sri":
		switch verdict {
		case "sri_mixed_active":
			return "serve every subresource over https, add Content-Security-Policy upgrade-insecure-requests, and remove http references from templates"
		}
		return "pin Subresource Integrity hashes on cross-origin scripts and styles, self-host critical assets where possible, and restrict script-src with CSP"
	case "loginform":
		return "serve and submit credential forms over https only, use POST (never GET) for passwords, and set autocomplete=current-password/new-password appropriately"
	case "frameguard":
		return "sandbox cross-origin iframes with the minimum allow-* tokens, never combine allow-scripts with allow-same-origin on untrusted frames, and frame over https only"
	case "referrerleak":
		return "keep session and reset tokens out of URLs, and set Referrer-Policy: strict-origin-when-cross-origin (or stricter) on authenticated pages"
	case "cookieprefix":
		switch verdict {
		case "cookieprefix_case_mismatch":
			return "rename the cookie with the exact-case __Host-/__Secure- prefix and keep its contract (browsers match prefixes case-sensitively), or drop the prefix letters"
		case "cookieprefix_host_violation":
			return "set __Host- cookies with Secure, Path=/ and no Domain attribute (or drop the prefix), so the cookie is host-pinned and a sibling subdomain cannot toss a same-named cookie"
		}
		return "set __Secure- cookies with the Secure attribute (or drop the prefix), so the cookie never travels over plaintext http"
	case "oauth":
		return "use authorization code flow with PKCE, exact-match redirect URIs against a registered allowlist, and short-lived tokens"
	case "pageable":
		switch verdict {
		case "pageable_large_page_served":
			return "enforce a hard maximum page size server-side (clamp or reject above it) and return the effective page size in the response, so one call cannot return a whole table"
		case "pageable_deep_offset":
			return "cap the total result window and prefer cursor pagination for large collections; deep offset paging gets slower the deeper it goes"
		case "pageable_large_unpaged_body":
			return "paginate or stream large list responses and cap the response size per call; an unpaged endpoint must not be able to move a whole table in one response"
		}
		return "give every list endpoint a default page size and a hard maximum, and record the limit in the API spec"
	case "pathnorm":
		return "normalise the path once, before routing and before auth, so middleware and framework read the same spelling; reject non-canonical paths (double slashes, dot segments, encoded slashes, matrix parameters) at the edge"
	case "piileak":
		switch verdict {
		case "piileak_secret_field":
			return "strip secrets from responses at the serialiser (DTOs, never the full record), rotate any credential that was served, and add a response-shape test that fails if a secret field reappears"
		case "piileak_pii_value_shape":
			return "return per-role response shapes and strip personal data the caller does not need; a value that looks like a card or SSN must never appear under a generic field name"
		}
		return "return per-role response shapes (DTOs/serialisers) instead of the full record, and strip personal data before the response leaves the data layer"
	case "protopollution":
		return "strip __proto__/constructor/prototype keys before merging user JSON, and merge into null-prototype objects or Maps"
	case "raceguard":
		switch verdict {
		case "raceguard_duplicate_success":
			return "make the one-time operation atomic: single UPDATE with the guard in the WHERE clause, a unique constraint, or an idempotency key enforced on the hot path, so a second success is impossible even in parallel"
		case "raceguard_no_idempotency_guard":
			return "require and enforce an Idempotency-Key (or If-Match version check) on balance/one-time writes and make check-and-act one atomic database operation"
		}
		return "make check-and-act atomic (guarded UPDATE, unique constraint, optimistic locking or enforced idempotency keys) on every one-time or balance operation"
	case "ratelimit":
		return "rate-limit sensitive and expensive endpoints per account and per IP, return 429 with Retry-After and RateLimit headers, and count operations (not just HTTP requests) against the limit"
	case "rebind":
		return "validate foreign keys against the caller's ownership, not mere existence, before binding another object into a write"
	case "recovery":
		return "make recovery responses indistinguishable for known and unknown accounts, deliver reset tokens only out-of-band with short expiry and single use, and never echo a reset token in an API response or URL that gets logged"
	case "redirect":
		return "allowlist redirect targets to relative paths or known hosts; never reflect a client-supplied absolute URL into a Location header"
	case "safetypolicy":
		return "bind credentials to one origin (never forward Authorization/Cookie headers to a second host) and keep secrets out of URLs; exclude destructive and non-idempotent writes from replay and prove access control with canary objects instead"
	case "searchfilter":
		switch verdict {
		case "searchfilter_deep_filter":
			return "validate filter structure server-side (allowlisted fields and operators, bounded nesting depth and key count) and reject operator objects the query builder does not expect"
		case "searchfilter_wildcard":
			return "require a minimum search term and cap the result set server-side; a bare wildcard must not trigger a full-table scan"
		}
		return "bound search cost server-side: maximum filter complexity, sort only over allowlisted indexed fields, and a hard result cap on every search endpoint"
	case "secondpath":
		return "route every path to the same record through one authorisation layer — export, search, bulk and nested routes included"
	case "sensitivefile":
		return "remove sensitive files from the web root, block dotfiles/backups at the server, and rotate any secret that was served"
	case "soapguard":
		return "disable WSDL disclosure in production, require WS-Security (or mTLS) with per-operation authorisation on SOAP services, bind SOAPAction to the body operation, and return generic faults"
	case "signedurl":
		return "mint presigned URLs with minutes-scale expiry, scope them to one object and method, and prefer authenticated download routes for private data"
	case "sessionfix":
		return "rotate the session ID on login and every privilege change, invalidate the pre-auth session, carry session IDs in Secure HttpOnly cookies only (never URLs), and expire the cookie plus server-side session on logout"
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
	case "webhook":
		return "verify an HMAC signature over the raw webhook body with a per-endpoint secret, allowlist callback destinations and block private/metadata egress, and authorise webhook registration per owner/role"
	case "websocket":
		return "serve sockets over wss only, authenticate the upgrade and authorise every channel/topic per identity, validate Origin, and keep tokens out of socket URLs (use a short-lived ticket or header)"
	case "workflow":
		return "check ownership and state-transition permission together: only the owner (or an authorised role) may move an object through its workflow"
	case "xxe":
		return "disable XML external entities and DTD processing in the parser (disallow DOCTYPE or external-general/parameter entities) and use a hardened, schema-checked parser configuration"
	case "xloc":
		return "accept each identifier from exactly one location and reject conflicting duplicates, so a second copy cannot override the checked one"
	case "zombieapi":
		return "retire old API versions deliberately with a sunset date, route all traffic through the gateway inventory, and require a spec entry for every route in CI"
	case "smuggleguard":
		return "reject ambiguous HTTP framing at the edge (both Content-Length and Transfer-Encoding, obfuscated TE names), normalise before the backend, and keep front/back parsing identical (RFC 9112)"
	case "cspguard":
		return "serve a nonce-based Content-Security-Policy (script-src 'nonce-…' 'strict-dynamic', object-src 'none', base-uri 'self', frame-ancestors set) and remove unsafe-inline/unsafe-eval/wildcard script sources"
	case "isolationguard":
		return "set Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups), Cross-Origin-Resource-Policy per resource, and a Permissions-Policy denying camera/microphone/geolocation/payment by default; adopt COEP only deliberately"
	case "captchaguard":
		return "put anti-automation (CAPTCHA/Turnstile plus rate limits) on sign-up, recovery, checkout and OTP flows, and reject replayed captcha tokens server-side"
	case "jsonpguard":
		return "drop JSONP: serve plain JSON behind CORS allowlists with nosniff, and ignore callback parameters on authenticated endpoints"
	case "domsink":
		return "prefer textContent over HTML sinks, sanitise with DOMPurify where HTML is required, remove eval/new Function/string timers and javascript: URIs, and enforce a CSP without unsafe-eval"
	case "postmessageguard":
		return "validate event.origin against an exact allowlist before acting on or parsing event.data, and always pass the exact recipient origin as targetOrigin (never '*')"
	case "jslib":
		return "upgrade or replace end-of-life/vulnerable front-end libraries, pin versions with SRI, and track them in dependency scanning like server dependencies"
	case "dirlisting":
		return "disable autoindex (Options -Indexes / autoindex off), remove backup/config files from the web root, and rotate any secret that was listed or served"
	case "samlguard":
		return "require signed SAML assertions (validate signature, audience, recipient and expiry), allowlist RelayState to relative paths, and serve SAML endpoints over https only"
	case "otpguard":
		return "use 6+ digit single-use codes with short expiry, rate-limit and lock out OTP verification per account, and never carry codes in URLs"
	case "csvguard":
		return "neutralise spreadsheet formula injection in exports: prefix formula-leading cells (=, +, -, @, tab, CR) with a single quote or tab and quote fields per RFC 4180"
	case "passwordpolicy":
		return "require a minimum password length of 12+ (with breached-password screening) on signup/change/reset, and mark fields autocomplete=new-password so password managers can generate strong passwords"
	default:
		return "enforce object-level authorisation in the data layer: scope every lookup by the caller's identity from the validated session, never from request parameters"
	}
}
