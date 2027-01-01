// Command b0la-hunt3r is the B0LA-HUNT3R command-line entry point
// (Go port; mirrors b0la_hunt3r/cli.py).
//
// The Week 1 behaviour is preserved: with no arguments the banner and
// a status summary print; a bare target argument is scope-checked
// and refused with exit 2 when it is out of scope. Subcommands wire
// the library modules into one-command flows:
//
//	validate-config <file>     check an identities YAML file
//	login --flows <flows.yaml> --creds <creds.yaml> --out <identities.yaml>
//	                           log in every identity and write the identities file
//	record --flows <flows.yaml> --creds <creds.yaml> --out-dir <dir> [--seeds-file <file>] [--workers N] [--headers] <url> [...]
//	                           log in, visit each URL as each identity, write one export per identity
//	analyze [--sarif <report.sarif>] <export.json> [...]  ownership map + access matrix +
//	                           verdicts over recorded traffic
//	coverage --spec <spec.json> <export.json> [...]
//	                           spec coverage of the recordings
//	exposure --spec <spec.json> <export.json> [...]
//	                           excessive data exposure in responses
//	jwt-claims <identities.yaml>
//	                           passive JWT claim inventory per identity
//	depgraph --spec <spec.json>
//	                           producer -> consumer edges from the spec
//	import-har <file.har> --as <label> --out <export.json> [--headers]
//	                           convert a HAR capture into a Recorder export
//	ids <export.json> [...]    identifier-format profile per endpoint family
//	spec-security --spec <spec.json>
//	                           declared-authentication inventory
//	auth-asym --spec <spec.json>
//	                           read-vs-write authorisation asymmetries
//	xloc <export.json> [...]   identifier conflicts across parameter
//	                           locations (HPP sibling, signals only)
//	existoracle <export.json> [...]  existence-oracle analysis per
//	                           endpoint template (signals only)
//	grants <export.json> [...]     standing-grant inventory: follow /
//	                           subscribe / watch / share grants and
//	                           whether they outlive revocation
//	                           (signals only)
//	secondpath <export.json> [...]  second-path inventory: the same
//	                           object family reachable through more
//	                           than one route (signals only)
//	bulk --spec <spec.json> <export.json> [...]
//	                           bulk-endpoint inventory: batch routes
//	                           taking arrays of IDs, auth vs the
//	                           single-item sibling, per-item
//	                           visibility (signals only)
//	actionlevel <export.json> [...]  action-level BOLA inventory:
//	                           state-changing verbs per object
//	                           family, cross-identity write
//	                           evidence (signals only)
//	shadow --spec <spec.json> <export.json> [...]
//	                           spec↔runtime drift inventory:
//	                           shadow routes and zombie
//	                           operations (signals only)
//	versiondrift <export.json> [...]  API-version drift
//	                           inventory: version variants per
//	                           family, refusal asymmetry
//	                           (signals only)
//	adminpath <export.json> [...]  privileged-route (BFLA)
//	                           inventory: admin-ish routes and
//	                           role-check evidence
//	                           (signals only)
//	fieldvis <export.json> [...]  response field-visibility
//	                           inventory: sensitive fields and
//	                           per-identity field sets
//	                           (signals only)
//	tenantid <export.json> [...]  client-supplied tenant-ID
//	                           inventory: tenant context taken
//	                           from the request (signals only)
//	redirect <export.json> [...]  open-redirect parameter
//	                           inventory: external redirect
//	                           targets (signals only)
//	enumeration <export.json> [...]  ID-enumeration pattern
//	                           inventory: sequential ID walks
//	                           (signals only)
//	errorleak <export.json> [...]  verbose-error disclosure
//	                           inventory: leak categories in
//	                           error bodies (signals only)
//	methodmix <export.json> [...]  HTTP verb-mix inventory:
//	                           unusual methods and verb
//	                           asymmetry (signals only)
//	chainleak <export.json> [...]  chained-disclosure
//	                           inventory: IDs disclosed to one
//	                           identity, used by another
//	                           (signals only)
//	workflow <export.json> [...]   workflow-context inventory:
//	                           state-transition action routes,
//	                           cross-identity transitions
//	                           (signals only)
//	rebind <export.json> [...]     object-rebinding inventory:
//	                           foreign-key references sent
//	                           in writes (signals only)
//	graphql <export.json> [...]    GraphQL access-control
//	                           inventory: operations, root
//	                           fields, cross-identity object
//	                           IDs, introspection (signals only)
//	websocket <export.json> [...]  WebSocket surface inventory:
//	                           plaintext ws, tokens in socket
//	                           URLs, cross-identity upgrades
//	                           (signals only)
//	recovery <export.json> [...]   account-recovery inventory:
//	                           reset tokens in URL/response,
//	                           enumeration splits (signals only)
//	upload <export.json> [...]     upload inventory:
//	                           executable/traversal/SVG
//	                           uploads served (signals only)
//	login-throttle <export.json> [...]  login-throttle
//	                           inventory: failed logins with
//	                           no throttle observed
//	                           (signals only)
//	ssrf <export.json> [...]       SSRF-surface inventory:
//	                           destination parameters naming
//	                           metadata/internal hosts
//	                           (signals only)
//	debugpath <export.json> [...]  debug/actuator-path
//	                           inventory (signals only)
//	xxe <export.json> [...]        XXE inventory: external
//	                           entities served (signals only)
//	cors-preflight <export.json> [...]  CORS preflight
//	                           inventory (signals only)
//	sensitive-file <export.json> [...]  sensitive-file
//	                           inventory: .env/.git-style
//	                           files served (signals only)
//	cache-deception <export.json> [...]  cache-deception
//	                           inventory: private pages with
//	                           static suffixes (signals only)
//	oauth <export.json> [...]      OAuth inventory: implicit
//	                           flow, external redirect_uri,
//	                           missing PKCE (signals only)
//	jwt-alg <export.json> [...]    JWT header inventory:
//	                           alg=none / injection-shaped
//	                           kid served (signals only)
//	host-inject <export.json> [...]  host-injection
//	                           inventory (signals only)
//	proto-pollution <export.json> [...]  prototype-pollution
//	                           inventory: __proto__ keys
//	                           served (signals only)
//	safety-policy [--allow <host,host>] <export.json> [...]
//	                           offline replay-safety audit:
//	                           secrets in URLs, credentials
//	                           across hosts, scope escapes,
//	                           unsafe writes (signals only)
//	signals [--spec <spec.json>] [--json] [--sarif <report.sarif>] [--md <report.md>] [--html <report.html>] [--calibration <label=truth.json:signals.json>] <export.json> [...]
//	                           unified signal roll-up over
//	                           every inventory module,
//	                           loudest first (signals only)
//	plant-canary --identities <f> --owner <label> --allow-writes [--allow <host,host>] --create-method <POST|PUT> --create-url <url> --create-body <json with {{marker}}> --read-url <url, may contain {{id}}> --marker-file <path> [--out-export <export.json>] [--force]
//	                           plant + read-back verify a canary object
//	lab-recipes [--lab <name>]   lab canary-planting recipes
//	evidence-index [--out <index.md>] <packs-dir>
//	                           index + validate evidence packs
//	mutate-plan --owner-id <id> --other-id <id> [--include-type-confusion] [--out <mutations.json>] <export.json> [...]
//	                           draft ID-swap mutations (offline)
//	draft-plan --owner <label> [--peer <label>] [--out <plan.json>] <export.json> [...]
//	                           draft authz-matrix plan from recordings
//	plan-lint <plan.json> [...]   offline authz-matrix plan lint
//	matrix-report --owner <label> --as <label> --in <matrix.json> [--out <report.md>]
//	                           matrix JSON to client Markdown report
//	client-report [--title <title>] [--client <name>] [--date <date>] [--matrix <matrix.json>] [--coverage <perm-coverage.json>] [--coverage-diff <perm-diff.json>] [--coverage-trend <perm-trend.json>] [--telemetry <telemetry-bola.json>] [--fp-triage <fp-triage.json>] [--norm-audit <norm-audit.json>] [--mutation-audit <mutation-audit.json>] [--owner <label>] [--as <label>] [--taxonomy] [--format md|html] [--out <report>] <pack.json> [...]
//	                           evidence packs + matrix JSON to one client report (confirmed only)
//	authz-matrix --identities <f> --owner <label> --as <label> --allow-writes [--allow <host,host>] [--marker-file <path>] --plan <plan.json> [--json-out <file>]
//	                           batch write/delete authorization matrix
//	verify-write --identities <f> --owner <label> --as <label> --allow-writes [--allow <host,host>] --marker-file <path> --read-url <url> [--read-method <GET|POST|QUERY>] [--read-body <graphql query or QUERY filter json>] --write-method <PUT|PATCH|DELETE|POST> --write-url <url> [--write-body <json>] [--restore-method <PUT|POST|PATCH>] [--restore-url <url>] [--restore-body <json, may contain {{marker}}>] [--post-reads <1-5>] [--settle-ms <0-10000>] [--out-dir <dir>] | markerless delete: --object-token <fragment> --control-token <fragment> [--second-write-url <url> --second-object-token <fragment>] (no --marker-file)
//	                           write/delete BOLA state verification
//	verify-action --identities <f> --admin <label> --as <label> [--method <m>] --url <url> [--body <body>] [--header <Name: value>]... [--marker-file <path>] [--expect-contains <value>] [--expect-absent <value>] [--verify-url <url>] [--restore-method <m>] [--restore-url <url>] [--restore-body <body>] [--allow <host,host>] [--allow-writes] [--out-dir <dir>] [--json-out <file>]
//	                           vertical (BFLA) function-level verification
//	replay --identities <f> --owner <label> --as <label> [--allow <host,host>] [--allow-writes] [--out-dir <dir>] [--baseline-export <export.json>] <owner-export.json> [...]
//	                           cross-identity replay + oracle verdicts (Week 3)
//	proof-contract <pack.json>     validate an evidence
//	                           pack against the offline
//	                           proof contract (no replay)
//	calibrate <truth.json> <signals.json>
//	                           score signals against seeded
//	                           lab ground truth (precision,
//	                           recall, F1; signals only)
//	api-cost <export.json> [...]   API4 resource-consumption
//	                           inventory: large pages,
//	                           unpaginated lists, expensive
//	                           GraphQL, large/repeated
//	                           answers (signals only)
//	webhook <export.json> [...]    webhook-trust inventory:
//	                           callback destination
//	                           category, unsigned-looking
//	                           receivers (headers are not
//	                           recorded), cross-identity
//	                           registration (signals only)
//	signed-url <export.json> [...] presigned-URL lifetime
//	                           inventory: proven expiry
//	                           lifetime, no-expiry links
//	                           (signals only)
//	header-policy <export.json> [...] cache/CORS +
//	                           hardening posture + session-
//	                           cookie flags from recorded
//	                           headers (opt-in capture;
//	                           absent judged only when
//	                           captured; signals only)
//	api-key-leak <export.json> [...] API-key/token
//	                           leakage inventory: provider
//	                           prefix shapes in URLs,
//	                           bodies and error responses,
//	                           cross-identity/public
//	                           exposure by value hash
//	                           (signals only)
//	deserial <export.json> [...] unsafe-deserialization
//	                           inventory: Java/PHP/.NET/
//	                           YAML/pickle markers served
//	                           (split from xxe; signals
//	                           only)
//	zombie-api <export.json> [...]  deprecated/zombie-API
//	                           inventory: deprecation
//	                           evidence, old versions still
//	                           served, non-production hosts
//	                           (signals only)
//	business-flow <export.json> [...]  sensitive business-flow
//	                           inventory: client-priced
//	                           checkouts, negative
//	                           quantities, repeated one-time
//	                           flows, skipped steps
//	                           (signals only)
//	pageable <export.json> [...]  unbounded-pagination
//	                           inventory (59th): large pages,
//	                           deep offsets, unpaged lists and
//	                           large unpaged bodies served
//	                           (signals only)
//	pii-leak <export.json> [...]  excessive-data-exposure
//	                           inventory (60th): secret and
//	                           personal-data fields, PII-shaped
//	                           values in served responses;
//	                           values never recorded
//	                           (signals only)
//	search-filter <export.json> [...]  expensive-search
//	                           inventory (61st): search
//	                           endpoints, deep filter nesting,
//	                           sort parameters, wildcard terms
//	                           (signals only)
//	race-guard <export.json> [...] race-condition /
//	                           limit-overrun inventory
//	                           (62nd): duplicate one-time
//	                           successes, missing
//	                           idempotency guards
//	                           (signals only)
//	amplify <export.json> [...]  request-amplification
//	                           inventory (63rd): GraphQL
//	                           batching, aliasing and
//	                           REST array packs served
//	                           (signals only)
//	path-norm <export.json> [...] path-normalisation
//	                           inventory (64th):
//	                           non-canonical path
//	                           spellings served, esp.
//	                           where canonical refused
//	                           (signals only)
//	csrf-guard <export.json> [...] CSRF-defence inventory
//	                           (65th): cookie-auth state
//	                           changes with no Origin/
//	                           token/SameSite defence
//	                           (signals only)
//	cache-poison <export.json> [...] web-cache-poisoning
//	                           inventory (66th): unkeyed
//	                           headers on shared-
//	                           cacheable responses
//	                           (signals only)
//	hpp <export.json> [...]      parameter-pollution
//	                           inventory (67th):
//	                           duplicated query/form/
//	                           JSON parameters served
//	                           (signals only)
//	grpc-guard <export.json> [...] gRPC surface inventory
//	                           (68th): reflection,
//	                           sensitive methods,
//	                           plaintext h2c (signals
//	                           only)
//	soap-guard <export.json> [...] SOAP service inventory
//	                           (69th): WSDL disclosure,
//	                           missing WS-Security,
//	                           action mismatch
//	                           (signals only)
//	rate-limit <export.json> [...] rate-limit posture
//	                           inventory (70th):
//	                           sensitive endpoints,
//	                           throttle evidence and
//	                           headers (signals only)
//	session-fix <export.json> [...] session-fixation /
//	                           rotation inventory
//	                           (71st): pre-auth session
//	                           surviving login, session
//	                           IDs in URLs, logout
//	                           clearing (signals only)
//	inject-mark <export.json> [...] injection-processing
//	                           markers (72nd): error
//	                           signatures in 2xx /
//	                           probe-correlated,
//	                           NoSQL operators served
//	                           (signals only)
//	method-override <export.json> [...] method-override
//	                           tunnelling inventory
//	                           (73rd): _method and
//	                           override headers
//	                           (signals only)
//	param-type <export.json> [...] parameter type-juggling
//	                           inventory (74th):
//	                           operator objects,
//	                           multi-type parameters
//	                           (signals only)
//	sri <export.json> [...]    subresource-integrity /
//	                           mixed-content inventory
//	                           (75th): cross-origin
//	                           scripts without SRI,
//	                           http subresources on
//	                           https pages (signals only)
//	login-form <export.json> [...] credential-form
//	                           inventory (76th):
//	                           password over http /
//	                           via GET, action
//	                           downgrade (signals only)
//	frame-guard <export.json> [...] iframe framing
//	                           inventory (77th):
//	                           cross-origin frames
//	                           without sandbox,
//	                           escape combo, http
//	                           framing (signals only)
//	referrer-leak <export.json> [...] referrer-leakage
//	                           inventory (78th):
//	                           sensitive URL params
//	                           + cross-origin
//	                           subresources (signals only)
//	cookie-prefix <export.json> [...] cookie name-prefix
//	                           inventory (79th):
//	                           __Host-/__Secure-
//	                           contract violations
//	                           (signals only)
//	smuggle-guard <export.json> [...] http request-smuggling framing inventory
//	                           (80th): CL+TE both served, obfuscated Transfer-Encoding names, response framing
//	                           (signals only)
//	csp-guard <export.json> [...] content-security-policy quality inventory
//	                           (81th): missing/report-only CSP, unsafe-inline/eval, wildcard/data: script sources (shape-only recording)
//	                           (signals only)
//	isolation-guard <export.json> [...] cross-origin isolation inventory
//	                           (82th): COOP/COEP/CORP shapes, Permissions-Policy wildcard grants
//	                           (signals only)
//	captcha-guard <export.json> [...] anti-automation inventory
//	                           (83th): sensitive flows with no captcha marker, replayed captcha tokens
//	                           (signals only)
//	jsonp-guard <export.json> [...] jsonp inventory
//	                           (84th): callback parameters answered as JavaScript / reflected / on sensitive paths
//	                           (signals only)
//	dom-sink <export.json> [...] dom xss sink inventory
//	                           (85th): source+sink co-occurrence, eval family, javascript: URIs
//	                           (signals only)
//	postmessage-guard <export.json> [...] postmessage inventory
//	                           (86th): listeners without origin checks, wildcard targetOrigin
//	                           (signals only)
//	js-lib <export.json> [...] outdated js library inventory
//	                           (87th): versioned script URLs below known-fixed/EOL thresholds
//	                           (signals only)
//	dir-listing <export.json> [...] directory-listing inventory
//	                           (88th): autoindex bodies served, listing markers behind a 403
//	                           (signals only)
//	saml-guard <export.json> [...] saml shape inventory
//	                           (89th): unsigned assertion shape, external RelayState, plaintext SAML
//	                           (signals only)
//	otp-guard <export.json> [...] one-time-code shape inventory
//	                           (90th): codes in URLs, short codes accepted, attempt volume without throttling
//	                           (signals only)
//	csv-guard <export.json> [...] csv formula-injection inventory
//	                           (91th): served CSV exports with formula-leading cells
//	                           (signals only)
//	password-policy <export.json> [...] password-policy form inventory
//	csp-report <export.json> [...] csp-report endpoint inventory
//	trusted-types <export.json> [...] trusted-types inventory
//	document-domain <export.json> [...] document-domain inventory
//	window-open <export.json> [...] window-open inventory
//	location-guard <export.json> [...] location inventory
//	fetch-guard <export.json> [...] fetch inventory
//	xhr-guard <export.json> [...] xhr inventory
//	beacon-guard <export.json> [...] beacon inventory
//	eventsource-guard <export.json> [...] eventsource inventory
//	history-guard <export.json> [...] history inventory
//	notification-guard <export.json> [...] notification inventory
//	payment-guard <export.json> [...] payment-request inventory
//	credential-guard <export.json> [...] credential-management inventory
//	usb-guard <export.json> [...] webusb inventory
//	serial-guard <export.json> [...] web serial inventory
//	file-picker-guard <export.json> [...] file system access picker inventory
//	wake-lock-guard <export.json> [...] screen wake lock inventory
//	share-guard <export.json> [...] web share inventory
//	battery-guard <export.json> [...] battery status inventory
//	idle-guard <export.json> [...] idle detection inventory
//	contacts-guard <export.json> [...] contact picker inventory
//	presentation-guard <export.json> [...] presentation api inventory
//	pip-guard <export.json> [...] picture-in-picture inventory
//	fullscreen-guard <export.json> [...] fullscreen inventory
//	pointer-lock-guard <export.json> [...] pointer lock inventory
//	protocol-handler-guard <export.json> [...] protocol handler inventory
//	midi-guard <export.json> [...] web midi inventory
//	hid-guard <export.json> [...] webhid inventory
//	nfc-guard <export.json> [...] web nfc inventory
//	sensor-guard <export.json> [...] generic sensors inventory
//	speech-guard <export.json> [...] web speech inventory
//	gamepad-guard <export.json> [...] gamepad inventory
//	audio-guard <export.json> [...] web audio inventory
//	vibrate-guard <export.json> [...] vibration inventory
//	keyboard-guard <export.json> [...] keyboard lock inventory
//	web-locks-guard <export.json> [...] web locks inventory
//	broadcast-guard <export.json> [...] broadcastchannel inventory
//	push-guard <export.json> [...] push manager inventory
//	background-sync-guard <export.json> [...] background sync inventory
//	webtransport-guard <export.json> [...] webtransport inventory
//	webcodecs-guard <export.json> [...] webcodecs inventory
//	webgpu-guard <export.json> [...] webgpu inventory
//	webnn-guard <export.json> [...] webnn inventory
//	bluetooth-guard <export.json> [...] web bluetooth inventory
//	geolocation-guard <export.json> [...] geolocation inventory
//	motion-guard <export.json> [...] device motion/orientation inventory
//	indexeddb-guard <export.json> [...] indexeddb inventory
//	cache-storage-guard <export.json> [...] cache storage inventory
//	opfs-guard <export.json> [...] origin private file system inventory
//	media-recorder-guard <export.json> [...] mediarecorder inventory
//	display-media-guard <export.json> [...] screen capture inventory
//	webauthn-guard <export.json> [...] webauthn create inventory
//	worker-guard <export.json> [...] worker script inventory
//	svg-guard <export.json> [...] svg inventory
//	event-handler <export.json> [...] inline event-handler inventory
//	style-guard <export.json> [...] css inventory
//	import-map <export.json> [...] import-map inventory
//	speculation-rules <export.json> [...] speculation-rules inventory
//	rel-guard <export.json> [...] link-rel inventory
//	font-guard <export.json> [...] font inventory
//	media-guard <export.json> [...] media inventory
//	storage-guard <export.json> [...] web-storage inventory
//	device-guard <export.json> [...] powerful-api inventory
//	clipboard-guard <export.json> [...] clipboard inventory
//	webrtc-guard <export.json> [...] webrtc inventory
//	mixed-content <export.json> [...] mixed-content subresource inventory
//	form-transport <export.json> [...] form transport inventory
//	target-blank <export.json> [...] target-blank link inventory
//	iframe-sandbox <export.json> [...] iframe sandbox inventory
//	meta-refresh <export.json> [...] meta-refresh inventory
//	base-tag <export.json> [...] base-tag inventory
//	service-worker <export.json> [...] service-worker inventory
//	web-manifest <export.json> [...] web-manifest inventory
//	autocomplete-guard <export.json> [...] autocomplete inventory
//	download-guard <export.json> [...] download inventory
//	content-type-guard <export.json> [...] content-type inventory
//	charset-guard <export.json> [...] charset inventory
//	ping-guard <export.json> [...] anchor-ping inventory
//	                           (92th): signup/change forms with no/weak minlength guidance
//	                           (signals only)
//	bench [--iterations N] [--spec <spec.json>] <export.json> [...]
//	                           offline timing of the signals
//	                           roll-up over recordings
//	                           (total / per-iteration /
//	                           per-exchange ms; counts
//	                           deterministic, timing local)
//	similarity-bench [--iterations N]
//	ml-export [--v2] [--rows N] [--seed S] [--out <dataset.csv>]
//	                           ML ranking dataset export (structural features only)
//	ml-rank --weights <weights.json> --owner <label> --other <label> <export.json> [...]
//	gql-paths [--type <Type>] [--fields <a,b>] [--tested <keys>] <export.json> [...]  GraphQL multi-path probe plan (planning only)
//	bench-manifest <manifest.json> [arm=verdicts.json ...]  benchmark manifest seal/score
//	gql-live [--mode vulnerable|defended|partial] [--json] | --serve [--port N] [--marker-file <path>] [--identities-out <path>] | --dvga-url <loopback-url> --identities <f> --owner <label> --as <label> --allow-writes --dvga-operator-ack --marker-file <path> [--json]  controlled local GraphQL lab proof/demo (loopback); DVGA mode is operator-gated prep, real DVGA not yet run
//	delete-live [--mode M|--all] [--json] | --list-modes  controlled local DELETE lab proof (loopback)
//	autorize-import [--json|--csv] [--truth <ground-truth.json>|--truth-from-manifest <manifest.json>] [--truth-seal <sha256>] [--manifest-seal <sha256>] <verdicts.csv|verdicts.json> | --truth-from-manifest <manifest.json> [--manifest-seal <sha256>] --emit-truth  normalise/score Autorize verdicts (--emit-truth writes sealed ground truth)
//	taxonomy [--json] <findings.json>  operational BOLA family classification + summary (CLI 191, 2026-12-22)
//	negtest --out-dir <dir> [--workflow] [--force] [--json] <findings.json>  generate negative-authorization CI tests (CLI 192)
//	report-lint [--json|--sarif] <report.json>  client report quality gate (CLI 193)
//	soft200-judge [--json] <responses.json>  soft-200 enforcement judge (CLI 194)
//	verify-pack [--json] [--signature <file> --pubkey <hex>] <pack-dir> | --write-manifest [--force] [--json] <pack-dir> | --sign --signature-out <file> [--force] [--json] <pack-dir> | --keygen --key-out <file> [--force] [--json]  evidence pack integrity verify/seal (CLI 195)
//	profile-diff [--profile P] [--content-type CT] [--baseline <file> ...] [--json] <a-file> <b-file>  content-type profile body diff, triage only (CLI 196)
//	round2-plan [--json] <export.json> [...] | --shape --method M --path P [--content-type CT] [--body-kind K] [--allowlisted] [--omit-destructive]  verb/content-type mutation plan, planning only, redacted (CLI 197)
//	menu  interactive launcher [1]-[16] (CLI 198, 2026-12-23)
//	permplan [--json] <request.json> | --spec <spec.json> --identity <label>[=<role>] [--identity ...] [--json]  spec-driven role-pair permutation plan, planning only, no traffic sent (CLI 199, 2026-12-25)
//	perm-coverage [--json] [--require-complete] [--emit-untested] <plan.json> <executed.json>  permutation plan execution-coverage accounting, untested rows explicit, offline (CLI 200, 2026-12-26)
//	perm-diff [--json] [--fail-on-regression] [--fail-on-new-untested] [--fail-on-new-confirmed] [--min-coverage <pct>] [--max-change-percent <pct>] [--emit-worklist] <baseline-coverage.json> <current-coverage.json>  baseline-vs-current coverage diff, regression gate, offline (CLI 201, 2026-12-27)
//	perm-trend [--json] [--fail-on-flap] [--fail-on-any-regression] [--fail-on-coverage-drop] [--fail-on-final-confirmed] [--min-final-coverage <pct>] <coverage1.json> <coverage2.json> <coverage3.json> [...]  multi-snapshot coverage trend, flapping rows, offline (CLI 202, 2026-12-28)
//	telemetry-bola [--json] [--fail-on-violation] [--fail-on-state-changing] [--fail-on-enumeration] [--max-violations <n>] <telemetry.json>  passive access+auth+ownership join, violation labels, offline (CLI 203, 2026-12-29)
//	fp-triage [--json] [--fail-on-confirmed] [--fail-on-inconclusive] [--max-confirmed <n>] <cases.json>  false-positive triage: owner/attacker/unauthenticated marker proof, offline (CLI 204, 2026-12-30)
//	norm-audit [--json] [--fail-on-dangerous] [--fail-on-risky] [--fail-on-unexplained] [--max-dangerous <n>] <cases.json>  normalisation audit: private paths never stripped before diffing, offline (CLI 205, 2026-12-31)
//	mutation-audit [--json] [--fail-on-confirmed] [--fail-on-inconclusive] [--max-confirmed <n>] <cases.json>  mutation confirmation audit: marker/state effect only, offline (CLI 206, 2027-01-01)
//	                           rank candidates by ML priority (order only, oracle confirms)
//	                           offline verdict benchmark:
//	                           Autorize-equivalent similarity
//	                           baseline (reimplementation —
//	                           not Autorize, not Burp) vs the
//	                           deterministic oracle over the
//	                           built-in synthetic corpus
//	                           (precision/recall/FP/FN +
//	                           judging time; no live claim)
//
// The mass-assignment prober deliberately has no subcommand: it
// consumes a *recorded* update Exchange — method, URL and the
// original JSON body of an identity's own update — and no set of CLI
// flags can supply that body honestly (see DESIGN.md, "CLI").
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/accessmatrix"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/actionlevel"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/adminpath"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/amplify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/apicost"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/apikeyleak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/audioguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/authasym"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/autocompleteguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/basetag"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/batteryguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/beaconguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bench"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bizflow"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bluetoothguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/broadcastguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bulk"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cachedeception"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cachepoison"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cachestorageguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/calibrate"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/captchaguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/chainleak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/charsetguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/clipboardguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/contactsguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/contenttypeguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cookieprefix"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/corspreflight"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/crawl"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/credentialguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cspguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cspreportguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/csrfguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/csvguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/debugpath"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/depgraph"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/deserial"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/deviceguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/dirlisting"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/displaymediaguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/documentdomain"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/domsink"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/downloadguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/enumeration"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/errorleak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/eventhandler"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/eventsourceguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/existoracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/exposure"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/fetchguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/fieldvis"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/filepickerguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/fontguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/formtransport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/frameguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/gamepadguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/geolocationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/grants"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/grpcguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/headerpolicy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/hidguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/historyguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/hostinject"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/hpp"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/idanalysis"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/identities"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/idleguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/iframesandbox"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/importmapguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/indexeddbguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/injectmark"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/isolationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jslib"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonpguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jwtalg"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jwtclaims"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/keyboardguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/locationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/locksguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/loginform"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/loginthrottle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mediaguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mediarecorderguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/metarefresh"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/methodmix"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/methodoverride"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/midiguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mixedcontent"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/motionguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/nfcguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/notificationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oauth"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/opfsguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/otpguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pageable"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/paramtype"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/passwordpolicy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pathnorm"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/paymentguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/piileak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pingguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pipguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pointerlockguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/postmessageguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/presentationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/protocolhandlerguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/protopollution"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pushguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/raceguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ratelimit"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/rebind"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recovery"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/redirect"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/referrerleak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/relguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/report"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/safetypolicy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/samlguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sarif"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/screenguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/searchfilter"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/secondpath"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sensitivefile"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sensorguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/serialguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/serviceworker"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/session"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sessionfix"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/shadow"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/shareguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signedurl"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/smuggleguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/soapguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/specsecurity"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/speculationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/speechguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sri"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ssrf"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/storageguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/styleguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/svgguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/syncguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/targetblank"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/tenantid"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/trusttypesguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/upload"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/usbguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/versiondrift"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/vibrateguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/wakelockguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webauthnguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webcodecsguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webgpuguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webhook"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webmanifest"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webnnguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webrtcguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/websocket"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webtransportguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/windowopenguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/workerguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/workflow"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/xhrguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/xloc"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/xxe"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/zombieapi"
)

// version mirrors b0la_hunt3r/__init__.py __version__.
// A var since 2026-12-24 so release builds stamp the
// real version: go build -ldflags "-X main.version=1.0.0"
// (stamp evidence.ToolVersion the same way so packs and
// --version agree). Default is the pre-release 0.1.0.
var version = "0.1.0"

// banner is the Kali-style banner, preserved from the Python CLI.
const banner = `
 ____   ___  _        _       _   _ _   _ _   _ _____ _____ ____
| __ ) / _ \| |      / \     | | | | | | | \ | |_   _|___ /|  _ \
|  _ \| | | | |     / _ \    | |_| | | | |  \| | | |   |_ \| |_) |
| |_) | |_| | |___ / ___ \   |  _  | |_| | |\  | | |  ___) |  _ <
|____/ \___/|_____/_/   \_\  |_| |_|\___/|_| \_| |_| |____/|_| \_\
        verification-first BOLA hunter — no finding without proof
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is the single production entry point for every
// subcommand, so it owns the stdout write check for all
// of them (lane I 2027-01-01): a report or gate verdict
// that could not be written must exit 2, never 0/1/3 —
// the same bug the audit commands fixed individually,
// closed here for the remaining gate-bearing and
// report-printing commands (profile-diff, report-lint,
// verify-pack, replay, matrix, the guard inventories,
// legacy banner, menu, ...) without touching each one.
// Exit 2 already means failure, so it is left as-is.
func run(argv []string, stdout, stderr io.Writer) int {
	cw := &checkedWriter{w: stdout}
	return checkedExit(cw, stderr, runDispatch(argv, cw, stderr))
}

func runDispatch(argv []string, stdout, stderr io.Writer) int {
	if len(argv) > 0 {
		switch argv[0] {
		case "menu":
			return cmdMenuArgs(argv[1:], stdout, stderr)
		case "permplan":
			return cmdPermplan(argv[1:], stdout, stderr)
		case "perm-coverage":
			return cmdPermCoverage(argv[1:], stdout, stderr)
		case "perm-diff":
			return cmdPermDiff(argv[1:], stdout, stderr)
		case "perm-trend":
			return cmdPermTrend(argv[1:], stdout, stderr)
		case "telemetry-bola":
			return cmdTelemetryBola(argv[1:], stdout, stderr)
		case "fp-triage":
			return cmdFPTriage(argv[1:], stdout, stderr)
		case "norm-audit":
			return cmdNormAudit(argv[1:], stdout, stderr)
		case "mutation-audit":
			return cmdMutationAudit(argv[1:], stdout, stderr)
		case "validate-config":
			return cmdValidateConfig(argv[1:], stdout, stderr)
		case "login":
			return cmdLogin(argv[1:], stdout, stderr)
		case "record":
			return cmdRecord(argv[1:], stdout, stderr)
		case "analyze":
			return cmdAnalyze(argv[1:], stdout, stderr)
		case "coverage":
			return cmdCoverage(argv[1:], stdout, stderr)
		case "exposure":
			return cmdExposure(argv[1:], stdout, stderr)
		case "jwt-claims":
			return cmdJwtClaims(argv[1:], stdout, stderr)
		case "depgraph":
			return cmdDepgraph(argv[1:], stdout, stderr)
		case "import-har":
			return cmdImportHar(argv[1:], stdout, stderr)
		case "ids":
			return cmdIds(argv[1:], stdout, stderr)
		case "spec-security":
			return cmdSpecSecurity(argv[1:], stdout, stderr)
		case "auth-asym":
			return cmdAuthAsym(argv[1:], stdout, stderr)
		case "xloc":
			return cmdXloc(argv[1:], stdout, stderr)
		case "existoracle":
			return cmdExistoracle(argv[1:], stdout, stderr)
		case "grants":
			return cmdGrants(argv[1:], stdout, stderr)
		case "secondpath":
			return cmdSecondpath(argv[1:], stdout, stderr)
		case "bulk":
			return cmdBulk(argv[1:], stdout, stderr)
		case "actionlevel":
			return cmdActionlevel(argv[1:], stdout, stderr)
		case "shadow":
			return cmdShadow(argv[1:], stdout, stderr)
		case "versiondrift":
			return cmdVersiondrift(argv[1:], stdout, stderr)
		case "adminpath":
			return cmdAdminpath(argv[1:], stdout, stderr)
		case "fieldvis":
			return cmdFieldvis(argv[1:], stdout, stderr)
		case "tenantid":
			return cmdTenantid(argv[1:], stdout, stderr)
		case "redirect":
			return cmdRedirect(argv[1:], stdout, stderr)
		case "enumeration":
			return cmdEnumeration(argv[1:], stdout, stderr)
		case "errorleak":
			return cmdErrorleak(argv[1:], stdout, stderr)
		case "methodmix":
			return cmdMethodmix(argv[1:], stdout, stderr)
		case "chainleak":
			return cmdChainleak(argv[1:], stdout, stderr)
		case "workflow":
			return cmdWorkflow(argv[1:], stdout, stderr)
		case "rebind":
			return cmdRebind(argv[1:], stdout, stderr)
		case "graphql":
			return cmdGraphql(argv[1:], stdout, stderr)
		case "websocket":
			return cmdWebsocket(argv[1:], stdout, stderr)
		case "recovery":
			return cmdRecovery(argv[1:], stdout, stderr)
		case "upload":
			return cmdUpload(argv[1:], stdout, stderr)
		case "login-throttle":
			return cmdLoginThrottle(argv[1:], stdout, stderr)
		case "ssrf":
			return cmdSSRF(argv[1:], stdout, stderr)
		case "debugpath":
			return cmdDebugpath(argv[1:], stdout, stderr)
		case "xxe":
			return cmdXXE(argv[1:], stdout, stderr)
		case "cors-preflight":
			return cmdCorsPreflight(argv[1:], stdout, stderr)
		case "sensitive-file":
			return cmdSensitiveFile(argv[1:], stdout, stderr)
		case "cache-deception":
			return cmdCacheDeception(argv[1:], stdout, stderr)
		case "oauth":
			return cmdOAuth(argv[1:], stdout, stderr)
		case "jwt-alg":
			return cmdJWTAlg(argv[1:], stdout, stderr)
		case "host-inject":
			return cmdHostInject(argv[1:], stdout, stderr)
		case "proto-pollution":
			return cmdProtoPollution(argv[1:], stdout, stderr)
		case "safety-policy":
			return cmdSafetyPolicy(argv[1:], stdout, stderr)
		case "signals":
			return cmdSignals(argv[1:], stdout, stderr)
		case "replay":
			return cmdReplay(argv[1:], stdout, stderr)
		case "plant-canary":
			return cmdPlantCanary(argv[1:], stdout, stderr)
		case "verify-write":
			return cmdVerifyWrite(argv[1:], stdout, stderr)
		case "verify-action":
			return cmdVerifyAction(argv[1:], stdout, stderr)
		case "authz-matrix":
			return cmdAuthzMatrix(argv[1:], stdout, stderr)
		case "plan-lint":
			return cmdPlanLint(argv[1:], stdout, stderr)
		case "matrix-report":
			return cmdMatrixReport(argv[1:], stdout, stderr)
		case "client-report":
			return cmdClientReport(argv[1:], stdout, stderr)
		case "draft-plan":
			return cmdDraftPlan(argv[1:], stdout, stderr)
		case "lab-recipes":
			return cmdLabRecipes(argv[1:], stdout, stderr)
		case "evidence-index":
			return cmdEvidenceIndex(argv[1:], stdout, stderr)
		case "mutate-plan":
			return cmdMutatePlan(argv[1:], stdout, stderr)
		case "proof-contract":
			return cmdProofContract(argv[1:], stdout, stderr)
		case "calibrate":
			return cmdCalibrate(argv[1:], stdout, stderr)
		case "api-cost":
			return cmdAPICost(argv[1:], stdout, stderr)
		case "webhook":
			return cmdWebhook(argv[1:], stdout, stderr)
		case "signed-url":
			return cmdSignedURL(argv[1:], stdout, stderr)
		case "header-policy":
			return cmdHeaderPolicy(argv[1:], stdout, stderr)
		case "api-key-leak":
			return cmdAPIKeyLeak(argv[1:], stdout, stderr)
		case "deserial":
			return cmdDeserial(argv[1:], stdout, stderr)
		case "zombie-api":
			return cmdZombieAPI(argv[1:], stdout, stderr)
		case "business-flow":
			return cmdBusinessFlow(argv[1:], stdout, stderr)
		case "pageable":
			return cmdPageable(argv[1:], stdout, stderr)
		case "pii-leak":
			return cmdPIILeak(argv[1:], stdout, stderr)
		case "search-filter":
			return cmdSearchFilter(argv[1:], stdout, stderr)
		case "race-guard":
			return cmdRaceGuard(argv[1:], stdout, stderr)
		case "amplify":
			return cmdAmplify(argv[1:], stdout, stderr)
		case "path-norm":
			return cmdPathNorm(argv[1:], stdout, stderr)
		case "csrf-guard":
			return cmdCSRFGuard(argv[1:], stdout, stderr)
		case "cache-poison":
			return cmdCachePoison(argv[1:], stdout, stderr)
		case "hpp":
			return cmdHPP(argv[1:], stdout, stderr)
		case "grpc-guard":
			return cmdGRPCGuard(argv[1:], stdout, stderr)
		case "soap-guard":
			return cmdSOAPGuard(argv[1:], stdout, stderr)
		case "rate-limit":
			return cmdRateLimit(argv[1:], stdout, stderr)
		case "session-fix":
			return cmdSessionFix(argv[1:], stdout, stderr)
		case "inject-mark":
			return cmdInjectMark(argv[1:], stdout, stderr)
		case "method-override":
			return cmdMethodOverride(argv[1:], stdout, stderr)
		case "param-type":
			return cmdParamType(argv[1:], stdout, stderr)
		case "sri":
			return cmdSRI(argv[1:], stdout, stderr)
		case "login-form":
			return cmdLoginForm(argv[1:], stdout, stderr)
		case "frame-guard":
			return cmdFrameGuard(argv[1:], stdout, stderr)
		case "referrer-leak":
			return cmdReferrerLeak(argv[1:], stdout, stderr)
		case "cookie-prefix":
			return cmdCookiePrefix(argv[1:], stdout, stderr)
		case "smuggle-guard":
			return cmdSmuggleGuard(argv[1:], stdout, stderr)
		case "csp-guard":
			return cmdCSPGuard(argv[1:], stdout, stderr)
		case "isolation-guard":
			return cmdIsolationGuard(argv[1:], stdout, stderr)
		case "captcha-guard":
			return cmdCaptchaGuard(argv[1:], stdout, stderr)
		case "jsonp-guard":
			return cmdJSONPGuard(argv[1:], stdout, stderr)
		case "dom-sink":
			return cmdDOMSink(argv[1:], stdout, stderr)
		case "postmessage-guard":
			return cmdPostMessageGuard(argv[1:], stdout, stderr)
		case "js-lib":
			return cmdJSLib(argv[1:], stdout, stderr)
		case "dir-listing":
			return cmdDirListing(argv[1:], stdout, stderr)
		case "saml-guard":
			return cmdSAMLGuard(argv[1:], stdout, stderr)
		case "otp-guard":
			return cmdOTPGuard(argv[1:], stdout, stderr)
		case "csv-guard":
			return cmdCSVGuard(argv[1:], stdout, stderr)
		case "password-policy":
			return cmdPasswordPolicy(argv[1:], stdout, stderr)
		case "csp-report":
			return cmdCSPReportGuard(argv[1:], stdout, stderr)
		case "trusted-types":
			return cmdTrustTypesGuard(argv[1:], stdout, stderr)
		case "document-domain":
			return cmdDocumentDomain(argv[1:], stdout, stderr)
		case "window-open":
			return cmdWindowOpenGuard(argv[1:], stdout, stderr)
		case "location-guard":
			return cmdLocationGuard(argv[1:], stdout, stderr)
		case "fetch-guard":
			return cmdFetchGuard(argv[1:], stdout, stderr)
		case "xhr-guard":
			return cmdXHRGuard(argv[1:], stdout, stderr)
		case "beacon-guard":
			return cmdBeaconGuard(argv[1:], stdout, stderr)
		case "eventsource-guard":
			return cmdEventSourceGuard(argv[1:], stdout, stderr)
		case "history-guard":
			return cmdHistoryGuard(argv[1:], stdout, stderr)
		case "notification-guard":
			return cmdNotificationGuard(argv[1:], stdout, stderr)
		case "payment-guard":
			return cmdPaymentGuard(argv[1:], stdout, stderr)
		case "credential-guard":
			return cmdCredentialGuard(argv[1:], stdout, stderr)
		case "usb-guard":
			return cmdUsbGuard(argv[1:], stdout, stderr)
		case "serial-guard":
			return cmdSerialGuard(argv[1:], stdout, stderr)
		case "file-picker-guard":
			return cmdFilePickerGuard(argv[1:], stdout, stderr)
		case "wake-lock-guard":
			return cmdWakeLockGuard(argv[1:], stdout, stderr)
		case "share-guard":
			return cmdShareGuard(argv[1:], stdout, stderr)
		case "battery-guard":
			return cmdBatteryGuard(argv[1:], stdout, stderr)
		case "idle-guard":
			return cmdIdleGuard(argv[1:], stdout, stderr)
		case "contacts-guard":
			return cmdContactsGuard(argv[1:], stdout, stderr)
		case "presentation-guard":
			return cmdPresentationGuard(argv[1:], stdout, stderr)
		case "pip-guard":
			return cmdPipGuard(argv[1:], stdout, stderr)
		case "fullscreen-guard":
			return cmdFullscreenGuard(argv[1:], stdout, stderr)
		case "pointer-lock-guard":
			return cmdPointerLockGuard(argv[1:], stdout, stderr)
		case "protocol-handler-guard":
			return cmdProtocolHandlerGuard(argv[1:], stdout, stderr)
		case "midi-guard":
			return cmdMidiGuard(argv[1:], stdout, stderr)
		case "hid-guard":
			return cmdHidGuard(argv[1:], stdout, stderr)
		case "nfc-guard":
			return cmdNfcGuard(argv[1:], stdout, stderr)
		case "sensor-guard":
			return cmdSensorGuard(argv[1:], stdout, stderr)
		case "speech-guard":
			return cmdSpeechGuard(argv[1:], stdout, stderr)
		case "gamepad-guard":
			return cmdGamepadGuard(argv[1:], stdout, stderr)
		case "audio-guard":
			return cmdAudioGuard(argv[1:], stdout, stderr)
		case "vibrate-guard":
			return cmdVibrateGuard(argv[1:], stdout, stderr)
		case "keyboard-guard":
			return cmdKeyboardGuard(argv[1:], stdout, stderr)
		case "web-locks-guard":
			return cmdWebLocksGuard(argv[1:], stdout, stderr)
		case "broadcast-guard":
			return cmdBroadcastGuard(argv[1:], stdout, stderr)
		case "push-guard":
			return cmdPushGuard(argv[1:], stdout, stderr)
		case "background-sync-guard":
			return cmdBackgroundSyncGuard(argv[1:], stdout, stderr)
		case "webtransport-guard":
			return cmdWebtransportGuard(argv[1:], stdout, stderr)
		case "webcodecs-guard":
			return cmdWebcodecsGuard(argv[1:], stdout, stderr)
		case "webgpu-guard":
			return cmdWebgpuGuard(argv[1:], stdout, stderr)
		case "webnn-guard":
			return cmdWebnnGuard(argv[1:], stdout, stderr)
		case "bluetooth-guard":
			return cmdBluetoothGuard(argv[1:], stdout, stderr)
		case "geolocation-guard":
			return cmdGeolocationGuard(argv[1:], stdout, stderr)
		case "motion-guard":
			return cmdMotionGuard(argv[1:], stdout, stderr)
		case "indexeddb-guard":
			return cmdIndexeddbGuard(argv[1:], stdout, stderr)
		case "cache-storage-guard":
			return cmdCacheStorageGuard(argv[1:], stdout, stderr)
		case "opfs-guard":
			return cmdOpfsGuard(argv[1:], stdout, stderr)
		case "media-recorder-guard":
			return cmdMediaRecorderGuard(argv[1:], stdout, stderr)
		case "display-media-guard":
			return cmdDisplayMediaGuard(argv[1:], stdout, stderr)
		case "webauthn-guard":
			return cmdWebauthnGuard(argv[1:], stdout, stderr)
		case "worker-guard":
			return cmdWorkerGuard(argv[1:], stdout, stderr)
		case "svg-guard":
			return cmdSVGGuard(argv[1:], stdout, stderr)
		case "event-handler":
			return cmdEventHandler(argv[1:], stdout, stderr)
		case "style-guard":
			return cmdStyleGuard(argv[1:], stdout, stderr)
		case "import-map":
			return cmdImportMapGuard(argv[1:], stdout, stderr)
		case "speculation-rules":
			return cmdSpeculationGuard(argv[1:], stdout, stderr)
		case "rel-guard":
			return cmdRelGuard(argv[1:], stdout, stderr)
		case "font-guard":
			return cmdFontGuard(argv[1:], stdout, stderr)
		case "media-guard":
			return cmdMediaGuard(argv[1:], stdout, stderr)
		case "storage-guard":
			return cmdStorageGuard(argv[1:], stdout, stderr)
		case "device-guard":
			return cmdDeviceGuard(argv[1:], stdout, stderr)
		case "clipboard-guard":
			return cmdClipboardGuard(argv[1:], stdout, stderr)
		case "webrtc-guard":
			return cmdWebRTCGuard(argv[1:], stdout, stderr)
		case "mixed-content":
			return cmdMixedContent(argv[1:], stdout, stderr)
		case "form-transport":
			return cmdFormTransport(argv[1:], stdout, stderr)
		case "target-blank":
			return cmdTargetBlank(argv[1:], stdout, stderr)
		case "iframe-sandbox":
			return cmdIframeSandbox(argv[1:], stdout, stderr)
		case "meta-refresh":
			return cmdMetaRefresh(argv[1:], stdout, stderr)
		case "base-tag":
			return cmdBaseTag(argv[1:], stdout, stderr)
		case "service-worker":
			return cmdServiceWorker(argv[1:], stdout, stderr)
		case "web-manifest":
			return cmdWebManifest(argv[1:], stdout, stderr)
		case "autocomplete-guard":
			return cmdAutocompleteGuard(argv[1:], stdout, stderr)
		case "download-guard":
			return cmdDownloadGuard(argv[1:], stdout, stderr)
		case "content-type-guard":
			return cmdContentTypeGuard(argv[1:], stdout, stderr)
		case "charset-guard":
			return cmdCharsetGuard(argv[1:], stdout, stderr)
		case "ping-guard":
			return cmdPingGuard(argv[1:], stdout, stderr)
		case "bench":
			return cmdBench(argv[1:], stdout, stderr)
		case "similarity-bench":
			return cmdSimilarityBench(argv[1:], stdout, stderr)
		case "ml-export":
			return cmdMLExport(argv[1:], stdout, stderr)
		case "ml-rank":
			return cmdMLRank(argv[1:], stdout, stderr)
		case "gql-paths":
			return cmdGQLPaths(argv[1:], stdout, stderr)
		case "bench-manifest":
			return cmdBenchManifest(argv[1:], stdout, stderr)
		case "gql-live":
			return cmdGQLLive(argv[1:], stdout, stderr)
		case "delete-live":
			return cmdDeleteLive(argv[1:], stdout, stderr)
		case "autorize-import":
			return cmdAutorizeImport(argv[1:], stdout, stderr)
		case "taxonomy":
			return cmdTaxonomy(argv[1:], stdout, stderr)
		case "negtest":
			return cmdNegtest(argv[1:], stdout, stderr)
		case "report-lint":
			return cmdReportLint(argv[1:], stdout, stderr)
		case "soft200-judge":
			return cmdSoft200Judge(argv[1:], stdout, stderr)
		case "verify-pack":
			return cmdVerifyPack(argv[1:], stdout, stderr)
		case "profile-diff":
			return cmdProfileDiff(argv[1:], stdout, stderr)
		case "round2-plan":
			return cmdMutationPlan(argv[1:], stdout, stderr)
		case "--version", "-version":
			if len(argv) > 1 {
				// Trailing arguments are never
				// silently ignored (lane I
				// 2026-12-31); the extra argument
				// itself is not echoed.
				fmt.Fprintln(stderr, "usage: b0la-hunt3r --version")
				return 2
			}
			fmt.Fprintf(stdout, "B0LA-HUNT3R %s\n", version)
			return 0
		}
	}
	return legacyMain(argv, stdout, stderr)
}

// legacyMain preserves the Python CLI's original front end: banner,
// status with no target, scope check with a bare target.
func legacyMain(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	var target string
	for _, a := range argv {
		if strings.HasPrefix(a, "-") {
			fmt.Fprintf(stderr, "unrecognised argument: %s\n", flagNameOnly(a))
			return 2
		}
		if target != "" {
			// Exactly one bare target is
			// scope-checked; keeping only the
			// last positional silently dropped
			// an earlier (possibly out-of-scope)
			// target or a mistyped subcommand
			// (lane I 2026-12-31). The extra
			// argument is not echoed: it may
			// carry a credential in its query.
			fmt.Fprintln(stderr, "ERROR: exactly one target URL may be given")
			return 2
		}
		target = a
	}

	fmt.Fprint(stdout, banner)
	if target == "" {
		fmt.Fprintln(stdout, "Status: recorder, ownership map, session values, mass-assignment")
		fmt.Fprintln(stdout, "prober, spec coverage, the access matrix, the exposure")
		fmt.Fprintln(stdout, "detector, the JWT claim inventory, the spec dependency")
		fmt.Fprintln(stdout, "graph, login flows with session management and the")
		fmt.Fprintln(stdout, "per-identity crawl driver are built and wired into the")
		fmt.Fprintln(stdout, "subcommands below. Week 3 cross-identity replay +")
		fmt.Fprintln(stdout, "deterministic oracle are live (replay subcommand).")
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "Usage:")
		fmt.Fprintln(stdout, "  b0la-hunt3r <target-url>                  scope-check a target")
		fmt.Fprintln(stdout, "  b0la-hunt3r validate-config <file>        check an identities file")
		fmt.Fprintln(stdout, "  b0la-hunt3r login --flows <f> --creds <c> --out <identities.yaml>")
		fmt.Fprintln(stdout, "  b0la-hunt3r record --flows <f> --creds <c> --out-dir <dir> [--seeds-file <file>] [--workers N] [--headers] <url> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r analyze [--sarif <report.sarif>] <export.json> [...]   map + matrix + verdicts")
		fmt.Fprintln(stdout, "  b0la-hunt3r coverage --spec <spec.json> <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r exposure --spec <spec.json> <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r jwt-claims <identities.yaml>")
		fmt.Fprintln(stdout, "  b0la-hunt3r depgraph --spec <spec.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r import-har <file.har> --as <label> --out <export.json> [--headers]")
		fmt.Fprintln(stdout, "  b0la-hunt3r ids <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r spec-security --spec <spec.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r auth-asym --spec <spec.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r xloc <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r existoracle <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r grants <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r secondpath <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r bulk --spec <spec.json> <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r actionlevel <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r shadow --spec <spec.json> <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r versiondrift <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r adminpath <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r fieldvis <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r tenantid <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r redirect <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r enumeration <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r errorleak <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r methodmix <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r chainleak <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r workflow <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r rebind <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r graphql <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r websocket <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r recovery <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r upload <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r login-throttle <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r ssrf <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r debugpath <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r xxe <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r cors-preflight <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r sensitive-file <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r cache-deception <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r oauth <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r jwt-alg <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r host-inject <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r proto-pollution <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r safety-policy [--allow <host,host>] <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r signals [--spec <spec.json>] [--json] [--sarif <report.sarif>] [--md <report.md>] [--html <report.html>] [--calibration <label=truth.json:signals.json>] <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r replay --identities <f> --owner <label> --as <label> [--allow <host,host>] [--allow-writes] [--out-dir <dir>] [--baseline-export <export.json>] <owner-export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r plant-canary --identities <f> --owner <label> --allow-writes [--allow <host,host>] --create-method <POST|PUT> --create-url <url> --create-body <json with {{marker}}> --read-url <url, may contain {{id}}> --marker-file <path> [--out-export <export.json>] [--force]")
		fmt.Fprintln(stdout, "  b0la-hunt3r lab-recipes [--lab <name>]")
		fmt.Fprintln(stdout, "  b0la-hunt3r evidence-index [--out <index.md>] <packs-dir>")
		fmt.Fprintln(stdout, "  b0la-hunt3r mutate-plan --owner-id <id> --other-id <id> [--include-type-confusion] [--out <mutations.json>] <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r draft-plan --owner <label> [--peer <label>] [--out <plan.json>] <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r plan-lint <plan.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r matrix-report --owner <label> --as <label> --in <matrix.json> [--out <report.md>]")
		fmt.Fprintln(stdout, "  b0la-hunt3r client-report [--title <title>] [--client <name>] [--date <date>] [--matrix <matrix.json>] [--coverage <perm-coverage.json>] [--coverage-diff <perm-diff.json>] [--coverage-trend <perm-trend.json>] [--telemetry <telemetry-bola.json>] [--fp-triage <fp-triage.json>] [--norm-audit <norm-audit.json>] [--mutation-audit <mutation-audit.json>] [--owner <label>] [--as <label>] [--taxonomy] [--format md|html] [--out <report>] <pack.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r authz-matrix --identities <f> --owner <label> --as <label> --allow-writes [--allow <host,host>] [--marker-file <path>] --plan <plan.json> [--json-out <file>]")
		fmt.Fprintln(stdout, "  b0la-hunt3r verify-write --identities <f> --owner <label> --as <label> --allow-writes [--allow <host,host>] --marker-file <path> --read-url <url> [--read-method <GET|POST|QUERY>] [--read-body <graphql query or QUERY filter json>] --write-method <PUT|PATCH|DELETE|POST> --write-url <url> [--write-body <json>] [--restore-method <PUT|POST|PATCH>] [--restore-url <url>] [--restore-body <json, may contain {{marker}}>] [--post-reads <1-5>] [--settle-ms <0-10000>] [--out-dir <dir>] | markerless delete: --object-token <fragment> --control-token <fragment> [--second-write-url <url> --second-object-token <fragment>] (no --marker-file)")
		fmt.Fprintln(stdout, "  b0la-hunt3r verify-action --identities <f> --admin <label> --as <label> [--method <m>] --url <url> [--body <body, may contain {{marker}}>] [--header <Name: value>]... [--marker-file <path>] [--expect-contains <value>] [--expect-absent <value>] [--verify-url <url, may contain {{marker}}>] [--restore-method <m>] [--restore-url <url>] [--restore-body <body>] [--allow <host,host>] [--allow-writes] [--out-dir <dir>] [--json-out <file>]")
		fmt.Fprintln(stdout, "  b0la-hunt3r proof-contract <pack.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r calibrate <truth.json> <signals.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r api-cost <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r webhook <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r signed-url <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r header-policy <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r api-key-leak <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r deserial <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r zombie-api <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r business-flow <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r pageable <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r pii-leak <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r search-filter <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r race-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r amplify <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r path-norm <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r csrf-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r cache-poison <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r hpp <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r grpc-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r soap-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r rate-limit <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r session-fix <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r inject-mark <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r method-override <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r param-type <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r sri <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r login-form <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r frame-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r referrer-leak <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r cookie-prefix <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r smuggle-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r csp-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r isolation-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r captcha-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r jsonp-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r dom-sink <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r postmessage-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r js-lib <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r dir-listing <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r saml-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r otp-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r csv-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r password-policy <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r csp-report <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r trusted-types <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r document-domain <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r window-open <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r location-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r fetch-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r xhr-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r beacon-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r eventsource-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r history-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r notification-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r payment-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r credential-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r usb-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r serial-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r file-picker-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r wake-lock-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r share-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r battery-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r idle-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r contacts-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r presentation-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r pip-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r fullscreen-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r pointer-lock-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r protocol-handler-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r midi-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r hid-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r nfc-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r sensor-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r speech-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r gamepad-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r audio-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r vibrate-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r keyboard-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r web-locks-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r broadcast-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r push-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r background-sync-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r webtransport-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r webcodecs-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r webgpu-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r webnn-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r bluetooth-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r geolocation-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r motion-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r indexeddb-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r cache-storage-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r opfs-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r media-recorder-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r display-media-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r webauthn-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r worker-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r svg-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r event-handler <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r style-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r import-map <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r speculation-rules <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r rel-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r font-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r media-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r storage-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r device-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r clipboard-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r webrtc-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r mixed-content <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r form-transport <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r target-blank <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r iframe-sandbox <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r meta-refresh <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r base-tag <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r service-worker <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r web-manifest <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r autocomplete-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r download-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r content-type-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r charset-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r ping-guard <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r bench [--iterations N] [--spec <spec.json>] <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r similarity-bench [--iterations N]")
		fmt.Fprintln(stdout, "  b0la-hunt3r ml-export [--v2] [--rows N] [--seed S] [--out <dataset.csv>]")
		fmt.Fprintln(stdout, "  b0la-hunt3r ml-rank --weights <weights.json> --owner <label> --other <label> <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r gql-paths [--type <Type>] [--fields <a,b>] [--tested <keys>] <export.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r bench-manifest <manifest.json> [arm=verdicts.json ...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r gql-live [--mode vulnerable|defended|partial] [--json] | --serve [--port N] [--marker-file <path>] [--identities-out <path>] | --dvga-url <loopback-url> --identities <f> --owner <label> --as <label> --allow-writes --dvga-operator-ack --marker-file <path> [--json]")
		fmt.Fprintln(stdout, "  b0la-hunt3r delete-live [--mode <mode>|--all] [--json] | --list-modes [--json]")
		fmt.Fprintln(stdout, "  b0la-hunt3r autorize-import [--json|--csv] [--truth <ground-truth.json>|--truth-from-manifest <manifest.json>] [--truth-seal <sha256>] [--manifest-seal <sha256>] <verdicts.csv|verdicts.json> | --truth-from-manifest <manifest.json> [--manifest-seal <sha256>] --emit-truth")
		fmt.Fprintln(stdout, "  b0la-hunt3r taxonomy [--json] <findings.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r negtest --out-dir <dir> [--workflow] [--force] [--json] <findings.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r report-lint [--json|--sarif] <report.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r soft200-judge [--json] <responses.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r verify-pack [--json] [--signature <file> --pubkey <hex>] <pack-dir> | --write-manifest [--force] [--json] <pack-dir> | --sign --signature-out <file> [--force] [--json] <pack-dir> | --keygen --key-out <file> [--force] [--json]")
		fmt.Fprintln(stdout, "  b0la-hunt3r profile-diff [--profile P] [--content-type CT] [--baseline <file> ...] [--json] <a-file> <b-file>")
		fmt.Fprintln(stdout, "  b0la-hunt3r round2-plan [--json] <export.json> [...] | --shape --method M --path P [--content-type CT] [--body-kind K] [--allowlisted] [--omit-destructive]")
		fmt.Fprintln(stdout, "  b0la-hunt3r menu")
		fmt.Fprintln(stdout, "  b0la-hunt3r permplan [--json] <request.json> | --spec <spec.json> --identity <label>[=<role>] [--identity ...] [--json]")
		fmt.Fprintln(stdout, "  b0la-hunt3r perm-coverage [--json] [--require-complete] [--emit-untested] <plan.json> <executed.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r perm-diff [--json] [--fail-on-regression] [--fail-on-new-untested] [--fail-on-new-confirmed] [--min-coverage <pct>] [--max-change-percent <pct>] [--emit-worklist] <baseline-coverage.json> <current-coverage.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r perm-trend [--json] [--fail-on-flap] [--fail-on-any-regression] [--fail-on-coverage-drop] [--fail-on-final-confirmed] [--min-final-coverage <pct>] <coverage1.json> <coverage2.json> <coverage3.json> [...]")
		fmt.Fprintln(stdout, "  b0la-hunt3r telemetry-bola [--json] [--fail-on-violation] [--fail-on-state-changing] [--fail-on-enumeration] [--max-violations <n>] <telemetry.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r fp-triage [--json] [--fail-on-confirmed] [--fail-on-inconclusive] [--max-confirmed <n>] <cases.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r norm-audit [--json] [--fail-on-dangerous] [--fail-on-risky] [--fail-on-unexplained] [--max-dangerous <n>] <cases.json>")
		fmt.Fprintln(stdout, "  b0la-hunt3r mutation-audit [--json] [--fail-on-confirmed] [--fail-on-inconclusive] [--max-confirmed <n>] <cases.json>")
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "Try the bundled sample:  b0la-hunt3r analyze examples/sample-export.json")
		return 0
	}

	if _, err := scope.DefaultScope().Check(target); err != nil {
		fmt.Fprintf(stderr, "REFUSED: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "Target in scope: %s\n", models.RedactURL(target))
	fmt.Fprintln(stdout, "Scope check only — record traffic with the Recorder (see labs/),")
	fmt.Fprintln(stdout, "then run `b0la-hunt3r analyze <export.json>` over the export.")
	return 0
}

// loadExports loads every export file; it prints the error and
// returns nil on the first file that cannot be read as a Recorder
// export (mirrors the Python CLI's _load_exports).
func loadExports(paths []string, stderr io.Writer) []models.Exchange {
	exchanges := []models.Exchange{}
	for _, path := range paths {
		loaded, err := recorder.LoadExchanges(path)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read export: %s\n", errNoEcho(err, path))
			return nil
		}
		exchanges = append(exchanges, loaded...)
	}
	return exchanges
}

// parseSpecFlag extracts a required --spec <path> flag and the
// remaining positional arguments; it prints a usage line and
// returns false when the flag is missing or a positional looks
// like a flag. Wave 12: --spec=<path> is accepted, a duplicate
// --spec is a usage error, and an empty or spaced flag-like
// value is a missing value.
func parseSpecFlag(argv []string, usage string, stderr io.Writer) (string, []string, bool) {
	var spec string
	var positional []string
	for i := 0; i < len(argv); i++ {
		if name, value, glued := strings.Cut(argv[i], "="); name == "--spec" {
			if spec != "" {
				fmt.Fprintln(stderr, usage)
				return "", nil, false
			}
			if !glued {
				if i+1 >= len(argv) || argv[i+1] == "" ||
					strings.HasPrefix(argv[i+1], "--") {
					fmt.Fprintln(stderr, usage)
					return "", nil, false
				}
				i++
				value = argv[i]
			}
			if value == "" {
				fmt.Fprintln(stderr, usage)
				return "", nil, false
			}
			spec = value
			continue
		}
		if strings.HasPrefix(argv[i], "-") {
			fmt.Fprintln(stderr, usage)
			return "", nil, false
		}
		positional = append(positional, argv[i])
	}
	if spec == "" {
		fmt.Fprintln(stderr, usage)
		return "", nil, false
	}
	return spec, positional, true
}

// loadSpec reads an OpenAPI spec (JSON or YAML) for the --spec
// commands; it prints the error and returns nil on failure.
func loadSpec(path string, stderr io.Writer) map[string]any {
	spec, err := coverage.LoadSpec(path)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read spec: %s\n", errNoEcho(err, path))
		return nil
	}
	return spec
}

// cmdAnalyze builds the ownership map and access matrix from
// recorded exports and classifies every exchange (mirrors the
// Python `analyze` subcommand). The Go-only `--sarif <path>`
// flag additionally writes the flagged verdicts as a SARIF
// 2.1.0 log (internal/sarif) for CI / Code Scanning ingestion.
func cmdAnalyze(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	// --sarif <path> may appear anywhere among the export
	// paths. Wave 12: --sarif=<path> is accepted, a
	// duplicate --sarif or an unknown flag is a usage
	// error (its value is never echoed), and an empty or
	// spaced flag-like value is a missing value. The
	// caller's argv is not mutated.
	sarifPath := ""
	var paths []string
	for i := 0; i < len(argv); i++ {
		if name, value, glued := strings.Cut(argv[i], "="); name == "--sarif" {
			if sarifPath != "" {
				fmt.Fprintln(stderr, "usage: b0la-hunt3r analyze [--sarif <report.sarif>] <export.json> [...]")
				return 2
			}
			if !glued {
				if i+1 >= len(argv) || argv[i+1] == "" ||
					strings.HasPrefix(argv[i+1], "--") {
					fmt.Fprintln(stderr, "usage: b0la-hunt3r analyze [--sarif <report.sarif>] <export.json> [...]")
					return 2
				}
				i++
				value = argv[i]
			}
			if value == "" {
				fmt.Fprintln(stderr, "usage: b0la-hunt3r analyze [--sarif <report.sarif>] <export.json> [...]")
				return 2
			}
			sarifPath = value
			continue
		}
		if strings.HasPrefix(argv[i], "--") {
			fmt.Fprintln(stderr, "usage: b0la-hunt3r analyze [--sarif <report.sarif>] <export.json> [...]")
			return 2
		}
		paths = append(paths, argv[i])
	}
	argv = paths
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r analyze [--sarif <report.sarif>] <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}

	own := ownership.NewOwnershipMap()
	for _, exchange := range exchanges {
		own.Observe(exchange)
	}
	matrix, err := accessmatrix.BuildAccessMatrix(own, nil, nil)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot build access matrix: %v\n", err)
		return 2
	}
	type flaggedVerdict struct {
		exchange models.Exchange
		verdict  models.AccessVerdict
	}
	counts := map[string]int{}
	var flagged []flaggedVerdict
	for _, exchange := range exchanges {
		for _, verdict := range accessmatrix.VerdictsForExchange(matrix, own, exchange) {
			counts[verdict.Verdict]++
			if verdict.Verdict != "as_expected" {
				flagged = append(flagged, flaggedVerdict{exchange, verdict})
			}
		}
	}

	var labels []string
	for _, exchange := range exchanges {
		found := false
		for _, label := range labels {
			if label == exchange.IdentityLabel {
				found = true
				break
			}
		}
		if !found {
			labels = append(labels, exchange.IdentityLabel)
		}
	}

	fmt.Fprintln(stdout, "\033[36m\033[1mB0LA-HUNT3R analysis\033[0m")
	fmt.Fprintf(stdout, "  exports: %d file(s), %d exchanges\n", len(argv), len(exchanges))
	fmt.Fprintf(stdout, "  identities seen: %s\n", strings.Join(labels, ", "))
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "\033[36m\033[1mOwnership map\033[0m")
	objects := own.AllObjects()
	fmt.Fprintf(stdout, "  objects: %d\n", len(objects))
	for _, label := range labels {
		owned := own.ObjectsOwnedBy(label)
		if len(owned) > 0 {
			fmt.Fprintf(stdout, "    %s: %d objects\n", label, len(owned))
		}
	}
	conflicts := own.Conflicts()
	sharedConflicts := own.SharedConflicts()
	fmt.Fprintf(stdout, "  true conflicts: %d (%d on shared/public objects — not BOLA targets)\n", len(conflicts), len(sharedConflicts))
	for _, conflict := range own.NonSharedConflicts() {
		fmt.Fprintf(stdout, "    object %s: owner %s kept, also claimed by %s\n", conflict[0], conflict[1], conflict[2])
	}
	if len(sharedConflicts) > 0 {
		fmt.Fprintln(stdout, "  shared-object conflicts (public content, not BOLA targets):")
		for _, conflict := range sharedConflicts {
			fmt.Fprintf(stdout, "    object %s: owner %s kept, also claimed by %s\n", conflict[0], conflict[1], conflict[2])
		}
	}
	fmt.Fprintf(stdout, "  shared objects: %d\n", len(own.SharedObjects()))
	fmt.Fprintf(stdout, "  ambiguous bare IDs: %d\n", len(own.AmbiguousIDs()))
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "\033[36m\033[1mAccess matrix\033[0m")
	expectations := matrix.Expectations()
	allowed := 0
	for _, exp := range expectations {
		if exp.Expected == "allowed" {
			allowed++
		}
	}
	fmt.Fprintf(stdout, "  expectations: %d (allowed %d, denied %d)\n", len(expectations), allowed, len(expectations)-allowed)
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "\033[36m\033[1mVerdicts\033[0m")
	for _, name := range []string{"as_expected", "inconclusive", "policy_violation"} {
		col := "\033[32m\033[1m"
		if name == "policy_violation" {
			col = "\033[31m\033[1m"
		}
		if name == "inconclusive" {
			col = "\033[33m\033[1m"
		}
		fmt.Fprintf(stdout, "  %s%s: %d\033[0m\n", col, name, counts[name])
	}
	if len(flagged) > 0 {
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "\033[36m\033[1mFlagged verdicts (policy_violation and inconclusive, in full)\033[0m")
		for _, item := range flagged {
			verdict := item.verdict
			col := "\033[33m\033[1m"
			if verdict.Verdict == "policy_violation" {
				col = "\033[31m\033[1m"
			}
			fmt.Fprintf(stdout, "  %s[%s]\033[0m \033[1m%s -> object %s (expected %s)\033[0m\n", col, verdict.Verdict, verdict.IdentityLabel, verdict.ObjectID, verdict.Expected)
			fmt.Fprintf(stdout, "      %s %s -> HTTP %d\n", item.exchange.Method, models.RedactURL(item.exchange.URL), item.exchange.Status)
			fmt.Fprintf(stdout, "      %s\n", verdict.Detail)
		}
	}
	if sarifPath != "" {
		flaggedSarif := make([]sarif.FlaggedVerdict, 0, len(flagged))
		for _, item := range flagged {
			flaggedSarif = append(flaggedSarif, sarif.FlaggedVerdict{
				Verdict: item.verdict,
				Method:  item.exchange.Method,
				URL:     item.exchange.URL,
				Status:  item.exchange.Status,
			})
		}
		if err := sarif.WriteLog(sarifPath, flaggedSarif, nil); err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot write SARIF report: %v\n", err)
			return 2
		}
		fmt.Fprintf(stdout, "\nSARIF report: %s (%d results)\n", sarifPath, len(flaggedSarif))
	}
	return 0
}

// cmdCoverage diffs an OpenAPI spec's operations against recorded
// exports (mirrors the Python `coverage` subcommand).
func cmdCoverage(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r coverage --spec <spec.json> <export.json> [...]"
	specPath, exports, ok := parseSpecFlag(argv, usage, stderr)
	if !ok || len(exports) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	spec := loadSpec(specPath, stderr)
	if spec == nil {
		return 2
	}
	exchanges := loadExports(exports, stderr)
	if exchanges == nil {
		return 2
	}

	operations := coverage.SpecOperations(spec)
	report := coverage.CoverageReport(operations, exchanges)
	covered := 0
	for _, entry := range report {
		if entry.Hits > 0 {
			covered++
		}
	}
	labelSet := map[string]bool{}
	for _, exchange := range exchanges {
		labelSet[exchange.IdentityLabel] = true
	}
	labels := make([]string, 0, len(labelSet))
	for label := range labelSet {
		labels = append(labels, label)
	}
	sort.Strings(labels)

	fmt.Fprintln(stdout, "Coverage against the supplied spec")
	fmt.Fprintf(stdout, "  operations in spec: %d\n", len(operations))
	fmt.Fprintf(stdout, "  covered: %d   uncovered: %d\n", covered, len(report)-covered)
	fmt.Fprintln(stdout, "  by identity:")
	for _, label := range labels {
		hits := 0
		for _, entry := range report {
			for _, coveredBy := range entry.CoveredBy {
				if coveredBy == label {
					hits++
					break
				}
			}
		}
		fmt.Fprintf(stdout, "    %s: %d operations\n", label, hits)
	}
	if len(report)-covered > 0 {
		fmt.Fprintln(stdout, "  uncovered operations:")
		for _, entry := range report {
			if entry.Hits != 0 {
				continue
			}
			suffix := ""
			if entry.Operation.OperationID != "" {
				suffix = " (" + entry.Operation.OperationID + ")"
			}
			fmt.Fprintf(stdout, "    %s %s%s\n", entry.Operation.Method, entry.Operation.Path, suffix)
		}
	}
	return 0
}

// cmdExposure scans recorded exports for excessive data exposure
// (mirrors the Python `exposure` subcommand). Field paths only —
// values are never printed.
func cmdExposure(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r exposure --spec <spec.json> <export.json> [...]"
	specPath, exports, ok := parseSpecFlag(argv, usage, stderr)
	if !ok || len(exports) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	spec := loadSpec(specPath, stderr)
	if spec == nil {
		return 2
	}
	exchanges := loadExports(exports, stderr)
	if exchanges == nil {
		return 2
	}

	report := exposure.ScanExchanges(exchanges, spec)
	counts := map[string]int{}
	for _, finding := range report.Findings {
		counts[finding.Kind]++
	}
	fmt.Fprintln(stdout, "Exposure scan against the supplied spec")
	fmt.Fprintf(stdout, "  exchanges: %d (scanned %d, skipped non-2xx %d, skipped non-JSON %d)\n",
		len(exchanges), report.Scanned, report.SkippedNon2xx, report.SkippedNonJSON)
	fmt.Fprintf(stdout, "  operations without a declared response schema: %d\n", len(report.OperationsWithoutSchema))
	for _, operation := range report.OperationsWithoutSchema {
		fmt.Fprintf(stdout, "    %s\n", operation)
	}
	fmt.Fprintf(stdout, "  findings: %d (undeclared_field %d, sensitive_field %d)\n",
		len(report.Findings), counts["undeclared_field"], counts["sensitive_field"])
	for _, finding := range report.Findings {
		declared := "unknown"
		if finding.Declared != nil {
			if *finding.Declared {
				declared = "declared"
			} else {
				declared = "UNDECLARED"
			}
		}
		fmt.Fprintf(stdout, "  [%s] %s %s (%s; seen by %s, x%d)\n",
			finding.Kind, finding.Operation, finding.FieldPath, declared,
			strings.Join(finding.Identities, ", "), finding.Occurrences)
	}
	return 0
}

// cmdJwtClaims builds the passive JWT claim inventory per identity
// from an identities file (mirrors the Python `jwt-claims`
// subcommand). Claim names and types only — token values are never
// printed.
func cmdJwtClaims(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	if len(argv) != 1 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r jwt-claims <identities.yaml>")
		return 2
	}
	ids, err := identities.LoadIdentities(argv[0])
	if err != nil {
		fmt.Fprintf(stderr, "INVALID CONFIG: %s\n", errNoEcho(err, argv[0]))
		return 2
	}
	var inventories []models.JwtClaimInventory
	for _, identity := range ids {
		inventory := jwtclaims.InventoryForIdentity(identity)
		if inventory == nil {
			fmt.Fprintf(stdout, "  - %s: no parseable JWT carried\n", identity.Label)
			continue
		}
		inventories = append(inventories, *inventory)
		names := []string{}
		for _, claim := range inventory.Claims {
			names = append(names, claim.Path)
		}
		algorithm := inventory.Algorithm
		if algorithm == "" {
			algorithm = "(none)"
		}
		expiry := "NO"
		if inventory.HasExpiry {
			expiry = "yes"
		}
		fmt.Fprintf(stdout, "  - %s: alg %s, expiry %s\n", identity.Label, algorithm, expiry)
		fmt.Fprintf(stdout, "      claims: %s\n", strings.Join(names, ", "))
		if len(inventory.AuthzClaims) > 0 {
			fmt.Fprintf(stdout, "      authorisation-weight claims: %s\n", strings.Join(inventory.AuthzClaims, ", "))
		}
		if len(inventory.IDClaims) > 0 {
			fmt.Fprintf(stdout, "      identifying claims: %s\n", strings.Join(inventory.IDClaims, ", "))
		}
	}
	if len(inventories) >= 2 {
		compared := jwtclaims.CompareInventories(inventories)
		fmt.Fprintln(stdout, "  cross-identity comparison:")
		fmt.Fprintf(stdout, "    differing claims: %s\n", joinOrNone(compared.DifferingClaims))
		fmt.Fprintf(stdout, "    shared authorisation-weight claims: %s\n", joinOrNone(compared.SharedAuthzClaims))
		fmt.Fprintf(stdout, "    tokens without expiry: %s\n", joinOrNone(compared.NoExpiry))
	}
	fmt.Fprintln(stdout, "  (claim names and types only — token values are never printed)")
	return 0
}

// cmdDepgraph infers the producer -> consumer dependency graph
// from an OpenAPI spec (mirrors the Python `depgraph` subcommand).
func cmdDepgraph(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r depgraph --spec <spec.json>"
	specPath, positional, ok := parseSpecFlag(argv, usage, stderr)
	if !ok || len(positional) != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	spec := loadSpec(specPath, stderr)
	if spec == nil {
		return 2
	}
	graph := depgraph.BuildDependencyGraph(spec)
	fmt.Fprintf(stdout, "Dependency graph for %s\n", specPath)
	fmt.Fprintf(stdout, "  edges: %d\n", len(graph.Edges))
	for _, edge := range graph.Edges {
		fmt.Fprintf(stdout, "  %s %s --(%s)--> %s %s\n",
			edge.Producer.Method, edge.Producer.Path, edge.IDField,
			edge.Consumer.Method, edge.Consumer.Path)
	}
	fmt.Fprintf(stdout, "  unresolved consumers: %d\n", len(graph.Unresolved))
	for _, operation := range graph.Unresolved {
		fmt.Fprintf(stdout, "    %s %s\n", operation.Method, operation.Path)
	}
	return 0
}

// cmdIds profiles identifier formats per endpoint family from
// recorded exports (mirrors the Python `ids` subcommand).
// Descriptive statistics only — a profile is context, never a
// finding.
func cmdIds(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r ids <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	own := ownership.NewOwnershipMap()
	for _, exchange := range exchanges {
		own.Observe(exchange)
	}
	profiles := idanalysis.ProfileFamilies(own)
	fmt.Fprintln(stdout, "Identifier-format profiles")
	if len(profiles) == 0 {
		fmt.Fprintln(stdout, "  no family-scoped objects in the exports")
		return 0
	}
	for _, profile := range profiles {
		fmt.Fprintf(stdout, "  %s\n", profile.Family)
		predictable := "no"
		if profile.Predictable {
			predictable = "yes"
		}
		fmt.Fprintf(stdout, "    ids: %d, kind: %s, predictable: %s\n", profile.Count, profile.Kind, predictable)
		if profile.MinID != "" {
			fmt.Fprintf(stdout, "    range: %s .. %s\n", profile.MinID, profile.MaxID)
		}
		if profile.EntropyBits != 0 {
			fmt.Fprintf(stdout, "    entropy (rough): ~%s bits\n", pythonFloat(profile.EntropyBits))
		}
		fmt.Fprintf(stdout, "    samples: %s\n", strings.Join(profile.Sample, ", "))
		fmt.Fprintf(stdout, "    %s\n", profile.Note)
	}
	return 0
}

// cmdSpecSecurity inventories the declared authentication of an
// OpenAPI spec (mirrors the Python `spec-security` subcommand).
func cmdSpecSecurity(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r spec-security --spec <spec.json>"
	specPath, positional, ok := parseSpecFlag(argv, usage, stderr)
	if !ok || len(positional) != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	spec := loadSpec(specPath, stderr)
	if spec == nil {
		return 2
	}
	schemes := specsecurity.SecuritySchemes(spec)
	inventory := specsecurity.SpecSecurityInventory(spec)
	counts := map[string]int{}
	for _, item := range inventory {
		counts[item.State]++
	}
	fmt.Fprintf(stdout, "Spec security inventory for %s\n", specPath)
	fmt.Fprintf(stdout, "  schemes defined: %d\n", len(schemes))
	names := make([]string, 0, len(schemes))
	for name := range schemes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(stdout, "    %s: %s\n", name, schemes[name])
	}
	fmt.Fprintf(stdout, "  operations: %d\n", len(inventory))
	for _, state := range []string{"secured", "global", "public", "undeclared"} {
		fmt.Fprintf(stdout, "    %s: %d\n", state, counts[state])
	}
	for _, state := range []string{"public", "undeclared"} {
		for _, item := range inventory {
			if item.State == state {
				fmt.Fprintf(stdout, "  %s: %s %s\n", state, item.Method, item.Path)
			}
		}
	}
	if dangling := specsecurity.DanglingSchemeReferences(spec); len(dangling) > 0 {
		fmt.Fprintf(stdout, "  dangling scheme references: %s\n", strings.Join(dangling, ", "))
	}
	return 0
}

// cmdAuthAsym flags read-vs-write authorisation asymmetries in an
// OpenAPI spec: write operations whose declared auth is weaker than
// the GET on the same path (see internal/authasym). A flag is a
// signal for the replay engine, not a finding — the spec may lie,
// and only the Week 4 oracle can confirm a write actually succeeds
// cross-identity. Exit 0 whether or not asymmetries are found.
func cmdAuthAsym(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r auth-asym --spec <spec.json>"
	specPath, positional, ok := parseSpecFlag(argv, usage, stderr)
	if !ok || len(positional) != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	spec := loadSpec(specPath, stderr)
	if spec == nil {
		return 2
	}
	inventory := specsecurity.SpecSecurityInventory(spec)
	found := authasym.FindAsymmetries(inventory)
	fmt.Fprintf(stdout, "Read-vs-write authorisation asymmetries for %s\n", specPath)
	fmt.Fprintf(stdout, "  operations checked: %d\n", len(inventory))
	fmt.Fprintf(stdout, "  asymmetries: %d\n", len(found))
	for _, a := range found {
		fmt.Fprintf(stdout, "  %s: %s %s (%s) vs %s %s (%s)\n",
			a.Kind, a.ReadMethod, a.Path, a.ReadState, a.WriteMethod, a.Path, a.WriteState)
		fmt.Fprintf(stdout, "    %s\n", a.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: every write declares auth at least as strong as its read")
	}
	fmt.Fprintln(stdout, "  note: asymmetries are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdXloc inventories identifier conflicts across parameter
// locations in recorded exports (see internal/xloc): the same
// identifier with different values in path vs query vs body, a
// parameter repeated with different values in one location, or
// an ID parameter carrying an array of IDs. A flag is a signal
// for the replay engine, not a finding — only the Week 4 oracle
// can confirm a conflicting value actually reaches another
// user's object. Exit 0 whether or not conflicts are found.
func cmdXloc(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r xloc <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := xloc.FindConflicts(exchanges)
	fmt.Fprintln(stdout, "Identifier-conflict inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  conflicts: %d\n", len(found))
	for _, c := range found {
		fmt.Fprintf(stdout, "  [%s] %s %s (%s)\n", c.Kind, c.Method, models.RedactURL(c.URL), c.IdentityLabel)
		fmt.Fprintf(stdout, "    parameter %q\n", c.Parameter)
		for _, loc := range []string{"path", "query", "body"} {
			if values, ok := c.Locations[loc]; ok {
				fmt.Fprintf(stdout, "      %s: %s\n", loc, strings.Join(values, ", "))
			}
		}
		fmt.Fprintf(stdout, "    %s\n", c.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no identifier carries conflicting values across locations")
	}
	fmt.Fprintln(stdout, "  note: conflicts are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdExistoracle runs the existence-oracle analysis over recorded
// exports (see internal/existoracle): per endpoint template, whether
// the 403/404 error responses distinguish "exists but not yours"
// from "does not exist" — by status, by normalised body, or across
// the two classes. A flag is a signal, not a finding — only the
// Week 4 oracle can confirm a foreign object is actually
// enumerable. Exit 0 whether or not any split is found.
func cmdExistoracle(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r existoracle <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := existoracle.Analyze(exchanges)
	fmt.Fprintln(stdout, "Existence-oracle analysis")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  templates with 403/404 errors: %d\n", len(found))
	for _, a := range found {
		counts := []string{}
		for _, sc := range a.StatusCounts() {
			counts = append(counts, fmt.Sprintf("%d: %d", sc[0], sc[1]))
		}
		fmt.Fprintf(stdout, "  %s [%s] (errors: %d, %s)\n", a.Template, a.Verdict, a.ErrorCount, strings.Join(counts, ", "))
		if len(a.Bodies403) > 0 {
			fmt.Fprintf(stdout, "    403 bodies: %s\n", strings.Join(a.Bodies403, " | "))
		}
		if len(a.Bodies404) > 0 {
			fmt.Fprintf(stdout, "    404 bodies: %s\n", strings.Join(a.Bodies404, " | "))
		}
		fmt.Fprintf(stdout, "    %s\n", a.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no 403/404 error responses in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdGrants runs the standing-grant inventory over recorded
// exports (see internal/grants): follow/subscribe/watch/share
// grants and whether each was revoked, re-validated, or kept
// delivering after revocation. A flag is a signal, not a
// finding — only the Week 4 oracle can confirm a grant that
// outlives revocation. Exit 0 whether or not any grant is found.
func cmdGrants(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r grants <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := grants.Analyze(exchanges)
	fmt.Fprintln(stdout, "Standing-grant inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  grants found: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, g := range found {
		byVerdict[g.Verdict]++
	}
	for _, verdict := range []string{
		grants.VerdictOutlivesRevocation,
		grants.VerdictRevokedCleanly,
		grants.VerdictRevalidated,
		grants.VerdictUnvalidated,
		grants.VerdictInconclusive,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, g := range found {
		object := g.ObjectID
		if object == "" {
			object = "(unscoped)"
		}
		fmt.Fprintf(stdout, "  %s %s by %s on %s [%s] (beneficiary: %s)\n", g.Kind, g.Endpoint, g.IdentityLabel, object, g.Verdict, g.Beneficiary)
		fmt.Fprintf(stdout, "    %s\n", g.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no grant-creating requests in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSecondpath runs the second-path inventory over recorded
// exports (see internal/secondpath): object families reachable
// through more than one route — nested routes, bulk endpoints,
// exports, search, webhooks — with per-path evidence of any
// authorisation check. A flag is a signal, not a finding — only
// the Week 4 oracle can confirm a second path actually serves
// another user's object. Exit 0 whether or not any family is
// found.
func cmdSecondpath(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r secondpath <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := secondpath.Analyze(exchanges)
	fmt.Fprintln(stdout, "Second-path inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  families with second paths: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, f := range found {
		byVerdict[f.Verdict]++
	}
	for _, verdict := range []string{
		secondpath.VerdictChecked,
		secondpath.VerdictUnchecked,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, f := range found {
		fmt.Fprintf(stdout, "  object %s [%s] (primary: %s)\n", f.ObjectID, f.Verdict, f.Primary)
		for _, p := range f.Paths {
			extra := ""
			if p.Kind == secondpath.KindBulk {
				extra = fmt.Sprintf(", max batch %d", p.MaxBatch)
				if p.PartialSuccess {
					extra += ", 207 observed"
				}
			}
			fmt.Fprintf(stdout, "    [%s] %s (%d exchanges, %s%s)\n", p.Kind, p.Template, p.Exchanges, joinOrNone(p.Identities), extra)
			fmt.Fprintf(stdout, "      %s\n", p.Detail(f.ObjectID))
		}
		fmt.Fprintf(stdout, "    %s\n", f.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: every object observed was reached through a single route")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdBulk runs the bulk-endpoint inventory over a spec and
// recorded exports (see internal/bulk): batch operations
// taking arrays of IDs, their declared auth against the
// single-item sibling, and whether per-item outcomes are
// visible at all. A flag is a signal, not a finding — only
// the Week 4 oracle can confirm a batch route actually serves
// another user's items. Exit 0 whether or not any bulk
// operation is declared.
func cmdBulk(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r bulk --spec <spec.json> <export.json> [...]"
	specPath, positional, ok := parseSpecFlag(argv, usage, stderr)
	if !ok || len(positional) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	spec := loadSpec(specPath, stderr)
	if spec == nil {
		return 2
	}
	exchanges := loadExports(positional, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := bulk.Analyze(spec, exchanges)
	fmt.Fprintln(stdout, "Bulk-endpoint inventory")
	fmt.Fprintf(stdout, "  spec: %s\n", specPath)
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  bulk operations: %d\n", len(found))
	byAuth := map[string]int{}
	byVisibility := map[string]int{}
	for _, b := range found {
		byAuth[b.AuthVerdict]++
		byVisibility[b.Visibility]++
	}
	for _, verdict := range []string{
		bulk.AuthWeaker, bulk.AuthMatches, bulk.AuthStronger, bulk.AuthNoSibling,
	} {
		if n := byAuth[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, verdict := range []string{
		bulk.VisibilityVisible, bulk.VisibilityUnverifiable, bulk.VisibilityUnexercised,
	} {
		if n := byVisibility[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, b := range found {
		fmt.Fprintf(stdout, "  %s %s [%s, %s] (%s/%s, hits: %d, max batch: %d)\n",
			b.Operation.Method, b.Operation.Path, b.AuthVerdict, b.Visibility,
			b.Shape, b.ItemKind, b.Hits, b.MaxBatch)
		fmt.Fprintf(stdout, "    %s\n", b.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: the spec declares no bulk operation")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdActionlevel runs the action-level BOLA inventory over
// recorded exports (see internal/actionlevel): per object
// family, which state-changing verbs were exercised, and
// whether any write landed cross-identity. A flag is a
// signal, not a finding — only the Week 4 oracle can confirm
// a write actually changed another user's object. Exit 0
// whether or not any family is found.
func cmdActionlevel(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r actionlevel <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := actionlevel.Analyze(exchanges)
	fmt.Fprintln(stdout, "Action-level BOLA inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  object families: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, f := range found {
		byVerdict[f.Verdict]++
	}
	for _, verdict := range []string{
		actionlevel.VerdictCrossWriteSucceeded,
		actionlevel.VerdictCrossWriteInconclusive,
		actionlevel.VerdictCrossWriteRefused,
		actionlevel.VerdictOwnOnly,
		actionlevel.VerdictUnexercised,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, f := range found {
		fmt.Fprintf(stdout, "  %s [%s] (objects: %d, reads: %d, writes: %d, identities: %s)\n",
			f.Template, f.Verdict, f.Objects, f.Reads, f.Writes, joinOrNone(f.Identities))
		for _, v := range f.Verbs {
			fmt.Fprintf(stdout, "    %s: %d attempt(s), %d success(es), %d refusal(s); cross-identity %d attempt(s), %d success(es), %d refusal(s)\n",
				v.Verb, v.Attempts, v.Successes, v.Refusals,
				v.CrossAttempts, v.CrossSuccesses, v.CrossRefusals)
		}
		fmt.Fprintf(stdout, "    %s\n", f.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no exchange named an object in its path")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdShadow runs the spec↔runtime drift inventory over a
// spec and recorded exports (see internal/shadow): shadow
// routes the spec does not declare, and zombie operations no
// recording exercised. A flag is a signal, not a finding —
// only the Week 4 oracle can confirm a shadow route actually
// serves another user's data. Exit 0 whether or not drift is
// found.
func cmdShadow(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r shadow --spec <spec.json> <export.json> [...]"
	specPath, positional, ok := parseSpecFlag(argv, usage, stderr)
	if !ok || len(positional) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	spec := loadSpec(specPath, stderr)
	if spec == nil {
		return 2
	}
	exchanges := loadExports(positional, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	report := shadow.Analyze(spec, exchanges)
	fmt.Fprintln(stdout, "Spec↔runtime drift inventory")
	fmt.Fprintf(stdout, "  spec: %s\n", specPath)
	fmt.Fprintf(stdout, "  exchanges scanned: %d (matched to declared operations: %d)\n", report.Exchanges, report.MatchedExchanges)
	fmt.Fprintf(stdout, "  declared operations: %d (exercised: %d, zombie: %d)\n", report.SpecOperations, report.ExercisedOps, len(report.Zombie))
	fmt.Fprintf(stdout, "  shadow routes: %d\n", len(report.Shadow))
	byVerdict := map[string]int{}
	for _, route := range report.Shadow {
		byVerdict[route.Verdict]++
	}
	for _, verdict := range []string{
		shadow.VerdictShadowOpen,
		shadow.VerdictShadowInconclusive,
		shadow.VerdictShadowRefused,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, route := range report.Shadow {
		fmt.Fprintf(stdout, "  %s %s [%s] (hits: %d, successes: %d, refusals: %d, identities: %s)\n",
			route.Method, route.Template, route.Verdict,
			route.Hits, route.Successes, route.Refusals, joinOrNone(route.Identities))
		fmt.Fprintf(stdout, "    %s\n", route.Detail())
	}
	if len(report.Shadow) == 0 {
		fmt.Fprintln(stdout, "  none: every recorded route is declared in the spec")
	}
	for _, zombie := range report.Zombie {
		fmt.Fprintf(stdout, "  %s %s [%s]\n", zombie.Operation.Method, zombie.Operation.Path, zombie.Verdict)
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdVersiondrift runs the API-version drift inventory over
// recorded exports (see internal/versiondrift): families
// served under more than one version variant, and whether
// refusal evidence is asymmetric between variants. A flag
// is a signal, not a finding — only the Week 4 oracle can
// confirm an open variant actually serves another user's
// data. Exit 0 whether or not any family is found.
func cmdVersiondrift(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r versiondrift <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := versiondrift.Analyze(exchanges)
	fmt.Fprintln(stdout, "API-version drift inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  multi-variant families: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, f := range found {
		byVerdict[f.Verdict]++
	}
	for _, verdict := range []string{
		versiondrift.VerdictAsymmetry,
		versiondrift.VerdictUniform,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, f := range found {
		fmt.Fprintf(stdout, "  %s [%s]\n", f.Template, f.Verdict)
		for _, v := range f.Variants {
			fmt.Fprintf(stdout, "    %s: %d hit(s), %d success(es), %d refusal(s), methods: %s, identities: %s\n",
				v.Name, v.Hits, v.Successes, v.Refusals,
				joinOrNone(v.Methods), joinOrNone(v.Identities))
		}
		fmt.Fprintf(stdout, "    %s\n", f.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: every family was observed under a single version variant")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdAdminpath runs the privileged-route (BFLA) inventory
// over recorded exports (see internal/adminpath): routes
// carrying an admin-ish segment, with refusal evidence. A
// flag is a signal, not a finding — recordings do not carry
// caller roles, so only a low-privilege probe plus the Week
// 4 oracle can confirm. Exit 0 whether or not any
// privileged route is found.
func cmdAdminpath(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r adminpath <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := adminpath.Analyze(exchanges)
	fmt.Fprintln(stdout, "Privileged-route (BFLA) inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  privileged routes: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, r := range found {
		byVerdict[r.Verdict]++
	}
	for _, verdict := range []string{
		adminpath.VerdictOpen,
		adminpath.VerdictInconclusive,
		adminpath.VerdictRefused,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, r := range found {
		fmt.Fprintf(stdout, "  %s [%s] (segment: %s, hits: %d, successes: %d, write successes: %d, refusals: %d, validation failures: %d, methods: %s, identities: %s)\n",
			r.Template, r.Verdict, r.Segment, r.Hits, r.Successes,
			r.WriteSuccesses, r.Refusals, r.ValidationFailures,
			joinOrNone(r.Methods), joinOrNone(r.Identities))
		fmt.Fprintf(stdout, "    %s\n", r.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no recorded route carries a privileged segment")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdFieldvis runs the response field-visibility inventory
// over recorded exports (see internal/fieldvis): per
// template, sensitive-named fields served and whether field
// sets differ between identities. Field names only, never
// values. A flag is a signal, not a finding — only the Week
// 4 oracle can confirm whose data the fields describe. Exit
// 0 whether or not any template is flagged.
func cmdFieldvis(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r fieldvis <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := fieldvis.Analyze(exchanges)
	fmt.Fprintln(stdout, "Response field-visibility inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  templates with JSON fields: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, t := range found {
		byVerdict[t.Verdict]++
	}
	for _, verdict := range []string{
		fieldvis.VerdictSensitive,
		fieldvis.VerdictDiffers,
		fieldvis.VerdictUniform,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, t := range found {
		if t.Verdict == fieldvis.VerdictUniform {
			continue
		}
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s)\n",
			t.Method, t.Template, t.Verdict, joinOrNone(t.Identities))
		for _, identity := range t.Identities {
			fmt.Fprintf(stdout, "    %s fields: %s\n", identity, joinOrNone(t.FieldsByID[identity]))
		}
		fmt.Fprintf(stdout, "    %s\n", t.Detail())
	}
	if byVerdict[fieldvis.VerdictSensitive]+byVerdict[fieldvis.VerdictDiffers] == 0 {
		fmt.Fprintln(stdout, "  none: no sensitive-named fields and no per-identity field differences")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdTenantid runs the client-supplied tenant-identifier
// inventory over recorded exports (see internal/tenantid):
// tenant-shaped IDs taken from the query string or request
// body, and whether one identity sent several distinct
// values. Values are never printed. A flag is a signal, not
// a finding — the server may ignore the field and derive
// the tenant from the session. Exit 0 whether or not any
// entry is found.
func cmdTenantid(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r tenantid <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := tenantid.Analyze(exchanges)
	fmt.Fprintln(stdout, "Client-supplied tenant-ID inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  tenant-ID entries: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, e := range found {
		byVerdict[e.Verdict]++
	}
	for _, verdict := range []string{
		tenantid.VerdictVaries,
		tenantid.VerdictClientSupplied,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s (%s) [%s] (hits: %d, successes: %d, refusals: %d, max distinct values per identity: %d, identities: %s)\n",
			e.Template, e.Field, e.Location, e.Verdict, e.Hits,
			e.Successes, e.Refusals, e.MaxDistinct, joinOrNone(e.Identities))
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no request carried a tenant-shaped identifier from the client")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdRedirect runs the open-redirect parameter inventory
// over recorded exports (see internal/redirect):
// redirect-shaped parameters, value shapes, external hosts,
// and whether a 3xx followed. A flag is a signal, not a
// finding — the export has no Location header, so only a
// live probe can confirm the redirect target. Exit 0
// whether or not any entry is found.
func cmdRedirect(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r redirect <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := redirect.Analyze(exchanges)
	fmt.Fprintln(stdout, "Open-redirect parameter inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  redirect parameters: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, e := range found {
		byVerdict[e.Verdict]++
	}
	for _, verdict := range []string{
		redirect.VerdictExternalObserved,
		redirect.VerdictExternalSent,
		redirect.VerdictRelativeOnly,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s (%s) [%s] (hits: %d, redirects: %d, external hosts: %s, identities: %s)\n",
			e.Template, e.Param, e.Location, e.Verdict, e.Hits,
			e.Redirects, joinOrNone(e.ExternalHosts), joinOrNone(e.Identities))
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no request carried a redirect-shaped parameter")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdEnumeration runs the ID-enumeration pattern inventory
// over recorded exports (see internal/enumeration): per
// identity and family, distinct numeric IDs and walk shape.
// A flag is a signal, not a finding — a crawler or export
// walks IDs identically; ownership decides. Exit 0 whether
// or not any entry is found.
func cmdEnumeration(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r enumeration <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := enumeration.Analyze(exchanges)
	fmt.Fprintln(stdout, "ID-enumeration pattern inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  enumeration entries: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, e := range found {
		byVerdict[e.Verdict]++
	}
	for _, verdict := range []string{
		enumeration.VerdictWalk,
		enumeration.VerdictSpread,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (distinct IDs: %d, longest run: %d, monotonic steps: %d, successes: %d, refusals: %d)\n",
			e.Identity, e.Family, e.Verdict, e.DistinctIDs,
			e.LongestRun, e.MonotonicSteps, e.Successes, e.Refusals)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no identity touched five or more distinct numeric IDs in any family")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdErrorleak runs the verbose-error disclosure inventory
// over recorded exports (see internal/errorleak): leak
// categories matched in error bodies, per template.
// Category names only — body text is never printed. A flag
// is a signal, not a finding. Exit 0 whether or not any
// leak is found.
func cmdErrorleak(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r errorleak <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := errorleak.Analyze(exchanges)
	fmt.Fprintln(stdout, "Verbose-error disclosure inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  templates with errors: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, e := range found {
		byVerdict[e.Verdict]++
	}
	for _, verdict := range []string{
		errorleak.VerdictLeak,
		errorleak.VerdictGeneric,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, e := range found {
		if e.Verdict == errorleak.VerdictGeneric {
			continue
		}
		categories := []string{}
		for name, count := range e.Categories {
			categories = append(categories, fmt.Sprintf("%s x%d", name, count))
		}
		sort.Strings(categories)
		fmt.Fprintf(stdout, "  %s [%s] (errors: %d, leak hits: %d, categories: %s)\n",
			e.Template, e.Verdict, e.ErrorHits, e.LeakHits, joinOrNone(categories))
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if byVerdict[errorleak.VerdictLeak] == 0 {
		fmt.Fprintln(stdout, "  none: no error body matched a leak category")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdMethodmix runs the HTTP verb-mix inventory over
// recorded exports (see internal/methodmix): templates
// where an unusual method was observed, and whether it
// succeeded while a standard method was refused. A flag is
// a signal, not a finding. Exit 0 whether or not any entry
// is found.
func cmdMethodmix(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r methodmix <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := methodmix.Analyze(exchanges)
	fmt.Fprintln(stdout, "HTTP verb-mix inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  templates with unusual methods: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, e := range found {
		byVerdict[e.Verdict]++
	}
	for _, verdict := range []string{
		methodmix.VerdictAsymmetry,
		methodmix.VerdictOpen,
		methodmix.VerdictRefused,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, e := range found {
		parts := []string{}
		for _, m := range e.Methods {
			parts = append(parts, fmt.Sprintf("%s %d/%d ok", m.Method, m.Successes, m.Hits))
		}
		fmt.Fprintf(stdout, "  %s [%s] (%s)\n", e.Template, e.Verdict, joinOrNone(parts))
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no unusual method was observed on any template")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdChainleak runs the chained-disclosure inventory over
// recorded exports (see internal/chainleak): identifier values
// first disclosed to one identity and later used by another
// that never received them. Signals only, never findings.
func cmdChainleak(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r chainleak <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := chainleak.Analyze(exchanges)
	fmt.Fprintln(stdout, "Chained-disclosure inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  chained entries: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, e := range found {
		byVerdict[e.Verdict]++
	}
	for _, verdict := range []string{
		chainleak.VerdictServed,
		chainleak.VerdictInconclusive,
		chainleak.VerdictRefused,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s [%s] (%s -> %s, field %s, uses: %d, served: %d, refused: %d)\n",
			e.Template, e.Verdict, e.SourceIdentity, e.UsingIdentity, e.Field, e.Uses, e.Served, e.Refused)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no identifier crossed identities without own disclosure")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdWorkflow runs the workflow-context inventory over
// recorded exports (see internal/workflow): state-transition
// action routes and whether the same object was transitioned
// by more than one identity. Signals only, never findings.
func cmdWorkflow(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r workflow <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := workflow.Analyze(exchanges)
	fmt.Fprintln(stdout, "Workflow-context (state-transition) inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  transition templates: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, e := range found {
		byVerdict[e.Verdict]++
	}
	for _, verdict := range []string{
		workflow.VerdictCrossServed,
		workflow.VerdictServed,
		workflow.VerdictRefusedOnly,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s [%s] (transitions: %s, hits: %d, served: %d, refused: %d, objects: %d, crossed: %d)\n",
			e.Template, e.Verdict, joinOrNone(e.Transitions), e.Hits, e.Served, e.Refused, e.DistinctObjects, e.CrossObjects)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no state-transition route was observed")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdRebind runs the object-rebinding inventory over
// recorded exports (see internal/rebind): named foreign-key
// references sent in state-changing requests, split by
// disclosure provenance. Signals only, never findings.
func cmdRebind(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r rebind <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := rebind.Analyze(exchanges)
	fmt.Fprintln(stdout, "Object-rebinding inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  rebinding entries: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, e := range found {
		byVerdict[e.Verdict]++
	}
	for _, verdict := range []string{
		rebind.VerdictCrossServed,
		rebind.VerdictCrossInconclusive,
		rebind.VerdictUnknownServed,
		rebind.VerdictUnknownInconc,
		rebind.VerdictCrossRefused,
		rebind.VerdictUnknownRefused,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, e := range found {
		source := e.SourceIdentity
		if source == "" {
			source = "unknown"
		}
		fmt.Fprintf(stdout, "  %s %s [%s] (field %s, %s, %s -> %s, hits: %d, served: %d, refused: %d, values: %d)\n",
			e.Method, e.Template, e.Verdict, e.Field, e.Location, source, e.UsingIdentity, e.Hits, e.Served, e.Refused, e.DistinctValues)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no cross-identity or unknown-provenance reference binding was observed")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdGraphql runs the GraphQL access-control inventory over
// recorded exports (see internal/graphql): operations, root
// fields, cross-identity object-ID values, introspection and
// sensitive-field selection. Signals only, never findings.
func cmdGraphql(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r graphql <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := graphql.Analyze(exchanges)
	fmt.Fprintln(stdout, "GraphQL access-control inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  GraphQL root fields: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, e := range found {
		byVerdict[e.Verdict]++
	}
	for _, verdict := range []string{
		graphql.VerdictGlobalIDCrossServed,
		graphql.VerdictCrossIDServed,
		graphql.VerdictIntrospectionServed,
		graphql.VerdictTypeConfusion,
		graphql.VerdictSensitiveServed,
		graphql.VerdictMutationMulti,
		graphql.VerdictNodeGlobalIDServed,
		graphql.VerdictGlobalIDServed,
		graphql.VerdictServed,
		graphql.VerdictInconclusive,
		graphql.VerdictRefusedOnly,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (%s, identities: %s, hits: %d, served: %d, refused: %d, inconclusive: %d)\n",
			e.Operation, e.RootField, e.Verdict, e.Endpoint,
			strings.Join(e.Identities, ","), e.Hits, e.Served, e.Refused, e.Inconclusive)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no GraphQL operations were observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings \u2014 the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdWebsocket inventories the recorded WebSocket surface
// (see internal/websocket). Recordings carry no headers, so
// upgrade auth/Origin checks are not observable and never
// claimed. Signals only.
func cmdWebsocket(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r websocket <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := websocket.Analyze(exchanges)
	fmt.Fprintln(stdout, "WebSocket surface inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  socket endpoints: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s [%s] (identities: %s, hits: %d)\n",
			e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no WebSocket endpoints were observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdRecovery inventories recorded account-recovery flows
// (see internal/recovery): reset tokens in URLs/responses
// and enumeration splits. Signals only.
func cmdRecovery(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r recovery <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := recovery.Analyze(exchanges)
	fmt.Fprintln(stdout, "Account-recovery inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  recovery endpoints: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no account-recovery endpoints were observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdUpload inventories recorded file-upload surface
// (see internal/upload). Signals only.
func cmdUpload(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r upload <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := upload.Analyze(exchanges)
	fmt.Fprintln(stdout, "File-upload surface inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  upload endpoints: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no file-upload endpoints were observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdLoginThrottle inventories recorded login throttling
// (see internal/loginthrottle). Signals only.
func cmdLoginThrottle(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r login-throttle <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := loginthrottle.Analyze(exchanges)
	fmt.Fprintln(stdout, "Login-throttling inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  auth endpoints: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no auth endpoints were observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSSRF inventories recorded SSRF surface
// (see internal/ssrf). Signals only.
func cmdSSRF(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r ssrf <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := ssrf.Analyze(exchanges)
	fmt.Fprintln(stdout, "SSRF surface inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  destination parameters: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Param, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no client-supplied destination parameters were observed")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdDebugpath inventories recorded traffic (see internal/debugpath).
// Signals only.
func cmdDebugpath(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r debugpath <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := debugpath.Analyze(exchanges)
	fmt.Fprintln(stdout, "Debug/info endpoint inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  debug endpoints: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdXXE inventories recorded traffic (see internal/xxe).
// Signals only.
func cmdXXE(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r xxe <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := xxe.Analyze(exchanges)
	fmt.Fprintln(stdout, "XXE marker inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  marker endpoints: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdCorsPreflight inventories recorded traffic (see internal/corspreflight).
// Signals only.
func cmdCorsPreflight(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r cors-preflight <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := corspreflight.Analyze(exchanges)
	fmt.Fprintln(stdout, "CORS preflight inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  preflight endpoints: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSensitiveFile inventories recorded traffic (see internal/sensitivefile).
// Signals only.
func cmdSensitiveFile(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r sensitive-file <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := sensitivefile.Analyze(exchanges)
	fmt.Fprintln(stdout, "Sensitive-file inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  sensitive files: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdCacheDeception inventories recorded traffic (see internal/cachedeception).
// Signals only.
func cmdCacheDeception(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r cache-deception <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := cachedeception.Analyze(exchanges)
	fmt.Fprintln(stdout, "Web-cache-deception inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  cache-deception shapes: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdOAuth inventories recorded OAuth/OIDC flows
// (see internal/oauth). Signals only.
func cmdOAuth(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r oauth <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := oauth.Analyze(exchanges)
	fmt.Fprintln(stdout, "OAuth/OIDC flow inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  oauth endpoints: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdJWTAlg inventories recorded traffic (see internal/jwtalg).
// Signals only.
func cmdJWTAlg(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r jwt-alg <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := jwtalg.Analyze(exchanges)
	fmt.Fprintln(stdout, "JWT algorithm inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  jwt endpoints: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdHostInject inventories recorded traffic (see internal/hostinject).
// Signals only.
func cmdHostInject(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r host-inject <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := hostinject.Analyze(exchanges)
	fmt.Fprintln(stdout, "Host-injection inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  host-injection shapes: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdProtoPollution inventories recorded traffic (see internal/protopollution).
// Signals only.
func cmdProtoPollution(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r proto-pollution <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := protopollution.Analyze(exchanges)
	fmt.Fprintln(stdout, "Prototype-pollution inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  proto-pollution shapes: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdAPICost inventories recorded traffic (see
// internal/apicost). Signals only.
func cmdAPICost(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r api-cost <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := apicost.Analyze(exchanges)
	fmt.Fprintln(stdout, "API4 resource-consumption inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  costly shapes: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdWebhook inventories recorded traffic (see
// internal/webhook). Signals only; signature headers are
// not recorded.
func cmdWebhook(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r webhook <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := webhook.Analyze(exchanges)
	fmt.Fprintln(stdout, "Webhook-trust inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  webhook shapes: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSignedURL inventories recorded traffic (see
// internal/signedurl). Signals only.
func cmdSignedURL(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r signed-url <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := signedurl.Analyze(exchanges)
	fmt.Fprintln(stdout, "Presigned-URL lifetime inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  presigned URLs: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdHeaderPolicy judges recorded header policy (see
// internal/headerpolicy): cache privacy, credentialed
// CORS, hardening posture and session-cookie flags from
// opt-in header records. Absent hardening headers are
// judged only when capture was on; uncaptured exchanges
// are counted unjudgeable, never claimed clean. Signals
// only.
func cmdHeaderPolicy(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r header-policy <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := headerpolicy.Analyze(exchanges)
	cov := headerpolicy.CoverageOf(exchanges)
	fmt.Fprintln(stdout, "Header-policy inventory (recorded header policy only)")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", cov.Scanned)
	fmt.Fprintf(stdout, "  cache judged: %d, CORS judged: %d, hardening judged: %d, cookie judged: %d, frame CSP-only (unjudgeable): %d, unjudgeable (no header capture): %d\n",
		cov.CacheJudged, cov.CORSJudged, cov.HardeningJudged,
		cov.CookieJudged, cov.FrameCSPOnly, cov.Unjudgeable)
	fmt.Fprintf(stdout, "  header-policy signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no header-policy violation was visible in the recorded header values")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdAPIKeyLeak inventories key-shaped values in
// recorded traffic (see internal/apikeyleak): provider
// prefix shapes and labelled secret fields in URLs,
// bodies and error responses, judged by value hash for
// cross-identity and public exposure. Values are never
// printed. Signals only.
func cmdAPIKeyLeak(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r api-key-leak <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := apikeyleak.Analyze(exchanges)
	fmt.Fprintln(stdout, "API-key leakage inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  key shapes: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdDeserial inventories unsafe-deserialization markers
// in recorded traffic (see internal/deserial; split
// from xxe in wave 7). Signals only.
func cmdDeserial(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r deserial <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := deserial.Analyze(exchanges)
	fmt.Fprintln(stdout, "Deserialization marker inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  marker endpoints: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Endpoint, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdZombieAPI inventories deprecated/zombie APIs in
// recorded traffic (see internal/zombieapi): deprecation
// evidence, old versions still served, non-production
// hosts. Signals only.
func cmdZombieAPI(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r zombie-api <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := zombieapi.Analyze(exchanges)
	fmt.Fprintln(stdout, "Deprecated/zombie-API inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  zombie families: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			strings.Join(e.Methods, ","), e.Template, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdBusinessFlow inventories sensitive business flows
// in recorded traffic (see internal/bizflow):
// client-priced checkouts, negative quantities,
// repeated one-time flows, skipped workflow steps.
// Signals only.
func cmdBusinessFlow(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r business-flow <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := bizflow.Analyze(exchanges)
	fmt.Fprintln(stdout, "Sensitive business-flow inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  business-flow signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Flow, e.Template, e.Verdict, strings.Join(e.Identities, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdPageable inventories unbounded pagination in
// recorded traffic (see internal/pageable): large pages,
// deep offsets, unpaged lists and large unpaged bodies.
// Signals only.
func cmdPageable(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r pageable <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := pageable.Analyze(exchanges)
	fmt.Fprintln(stdout, "Unbounded-pagination inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  pagination signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdPIILeak inventories excessive data exposure in
// recorded traffic (see internal/piileak): secret and
// personal-data fields, and PII-shaped values under
// generic field names. Values are never printed.
// Signals only.
func cmdPIILeak(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r pii-leak <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := piileak.Analyze(exchanges)
	fmt.Fprintln(stdout, "Excessive-data-exposure inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  exposure signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSearchFilter inventories expensive search shapes
// in recorded traffic (see internal/searchfilter):
// search endpoints, deep filter nesting, sort
// parameters and wildcard terms. Signals only.
func cmdSearchFilter(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r search-filter <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := searchfilter.Analyze(exchanges)
	fmt.Fprintln(stdout, "Expensive-search inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  search signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdRaceGuard inventories race-condition / limit-overrun
// surface in recorded traffic (see internal/raceguard):
// one-time and balance endpoints, duplicate identical
// successes, missing idempotency guards. Signals only.
func cmdRaceGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r race-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := raceguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Race-condition surface inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  race signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdAmplify inventories request amplification in
// recorded traffic (see internal/amplify): GraphQL array
// batching, field aliasing and REST array packs packing
// many operations into one HTTP request. Signals only.
func cmdAmplify(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r amplify <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := amplify.Analyze(exchanges)
	fmt.Fprintln(stdout, "Request-amplification inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  amplification signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdPathNorm inventories path-normalisation spellings in
// recorded traffic (see internal/pathnorm): non-canonical
// path variants served, especially where the canonical
// spelling was refused for the same identity. Signals only.
func cmdPathNorm(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r path-norm <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := pathnorm.Analyze(exchanges)
	fmt.Fprintln(stdout, "Path-normalisation inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  path signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdCSRFGuard inventories CSRF defences in
// recorded traffic (see internal/csrfguard): cookie-auth
// state-changing requests served with no Origin/Referer,
// token header or SameSite defence visible.
// Signals only.
func cmdCSRFGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r csrf-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := csrfguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "CSRF-defence inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  csrf signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdCachePoison inventories web-cache-poisoning
// surface in recorded traffic (see internal/cachepoison):
// unkeyed headers on shared-cacheable responses, foreign-
// host reflection, cacheable private shapes.
// Signals only.
func cmdCachePoison(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r cache-poison <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := cachepoison.Analyze(exchanges)
	fmt.Fprintln(stdout, "Web-cache-poisoning surface inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  cache-poisoning signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdHPP inventories HTTP parameter pollution in recorded
// traffic (see internal/hpp): duplicated query, form and
// JSON parameters and query/body collisions served 2xx.
// Values are never printed. Signals only.
func cmdHPP(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r hpp <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := hpp.Analyze(exchanges)
	fmt.Fprintln(stdout, "Parameter-pollution inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  pollution signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdGRPCGuard inventories gRPC surface in recorded
// traffic (see internal/grpcguard): server reflection,
// sensitive methods, plaintext transport, error detail.
// Signals only.
func cmdGRPCGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r grpc-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := grpcguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "gRPC surface inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  grpc signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSOAPGuard inventories SOAP service surface in
// recorded traffic (see internal/soapguard): WSDL
// disclosure, sensitive operations without WS-Security,
// SOAPAction mismatch, fault detail categories.
// Signals only.
func cmdSOAPGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r soap-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := soapguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "SOAP service surface inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  soap signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdRateLimit inventories rate-limit posture in
// recorded traffic (see internal/ratelimit): sensitive
// and expensive endpoints, 429/Retry-After/RateLimit
// evidence. Recordings carry no timestamps, so hit
// counts are not rates.
// Signals only.
func cmdRateLimit(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r rate-limit <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := ratelimit.Analyze(exchanges)
	fmt.Fprintln(stdout, "Rate-limit posture inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  rate-limit signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSafetyPolicy runs the offline replay-safety audit over
// recorded exports (see internal/safetypolicy): secrets in
// URLs, the same credential sent to multiple hosts,
// redirects leaving scope, scope escapes, and recorded
// writes that would be unsafe to replay. Signals only.
func cmdSafetyPolicy(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r safety-policy [--allow <host,host>] <export.json> [...]"
	var allowed []string
	var exports []string
	for i := 0; i < len(argv); i++ {
		// Wave 12: --allow=<host,host> is accepted (the
		// flag stays repeatable); an empty or spaced
		// flag-like value is a missing value.
		if name, value, glued := strings.Cut(argv[i], "="); name == "--allow" {
			if !glued {
				if i+1 >= len(argv) || argv[i+1] == "" ||
					strings.HasPrefix(argv[i+1], "--") {
					fmt.Fprintln(stderr, usage)
					return 2
				}
				i++
				value = argv[i]
			}
			if value == "" {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			for _, h := range strings.Split(value, ",") {
				if h = strings.TrimSpace(h); h != "" {
					allowed = append(allowed, h)
				}
			}
			continue
		}
		if strings.HasPrefix(argv[i], "-") {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		exports = append(exports, argv[i])
	}
	if len(exports) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	exchanges := loadExports(exports, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := safetypolicy.Analyze(exchanges, allowed)
	scov := safetypolicy.CoverageOf(exchanges)
	fmt.Fprintln(stdout, "Safety-policy audit (offline, recorded traffic only)")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  credential-header presence judged: %d, unjudgeable (no header capture): %d\n",
		scov.HeaderJudged, scov.Unjudgeable)
	fmt.Fprintf(stdout, "  safety signals: %d\n", len(found))
	byVerdict := map[string]int{}
	for _, e := range found {
		byVerdict[e.Verdict]++
	}
	for _, verdict := range []string{
		safetypolicy.VerdictCredentialCrossHost,
		safetypolicy.VerdictCredentialHeader,
		safetypolicy.VerdictSecretInURL,
		safetypolicy.VerdictRedirectLeavesScope,
		safetypolicy.VerdictDestructiveWrite,
		safetypolicy.VerdictScopeEscape,
		safetypolicy.VerdictUnsafeWrite,
	} {
		if n := byVerdict[verdict]; n > 0 {
			fmt.Fprintf(stdout, "  %s: %d\n", verdict, n)
		}
	}
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s [%s] (identities: %s, hosts: %s, hits: %d)\n",
			e.Subject, e.Verdict, strings.Join(e.Identities, ","),
			strings.Join(e.Hosts, ","), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: no replay-safety hazard was visible in the recordings (header values are never recorded; credential-header forwarding is judged by presence only, and only with header capture)")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSignals runs the unified signal roll-up over recorded
// exports (see internal/signals): every inventory module's
// non-quiet verdicts in one list, loudest first. The
// optional --spec adds the spec-side shadow and bulk
// inventories. Signals are not findings. Exit 0 whether or
// not any signal is found.
func cmdSignals(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r signals [--spec <spec.json>] [--json] [--sarif <report.sarif>] [--md <report.md>] [--html <report.html>] [--calibration <label=truth.json:signals.json>] <export.json> [...]"
	var specPath string
	var sarifPath string
	var mdPath string
	var htmlPath string
	var calibrationSpecs []string
	var jsonOut bool
	var exports []string
	// Wave 12: --name=value is accepted, duplicate flags
	// are usage errors (--calibration stays repeatable),
	// a glued value on --json is refused, and an empty or
	// spaced flag-like value is a missing value.
	seen := map[string]bool{}
	for i := 0; i < len(argv); i++ {
		name, value, glued := strings.Cut(argv[i], "=")
		switch name {
		case "--json":
			if glued || seen[name] {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			seen[name] = true
			jsonOut = true
		case "--spec", "--md", "--html", "--calibration", "--sarif":
			if seen[name] && name != "--calibration" {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			seen[name] = true
			if !glued {
				if i+1 >= len(argv) || argv[i+1] == "" ||
					strings.HasPrefix(argv[i+1], "--") {
					fmt.Fprintln(stderr, usage)
					return 2
				}
				i++
				value = argv[i]
			}
			if value == "" {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			switch name {
			case "--spec":
				specPath = value
			case "--md":
				mdPath = value
			case "--html":
				htmlPath = value
			case "--calibration":
				calibrationSpecs = append(calibrationSpecs, value)
			case "--sarif":
				sarifPath = value
			}
		default:
			if strings.HasPrefix(argv[i], "-") {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			exports = append(exports, argv[i])
		}
	}
	if len(exports) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	exchanges := loadExports(exports, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	var spec map[string]any
	if specPath != "" {
		spec = loadSpec(specPath, stderr)
		if spec == nil {
			return 2
		}
	}
	found := signals.Collect(exchanges, spec)
	if sarifPath != "" {
		inputs := make([]sarif.SignalInput, 0, len(found))
		for _, signal := range found {
			inputs = append(inputs, sarif.SignalInput{
				Module: signal.Module, Verdict: signal.Verdict,
				Subject: signal.Subject, Detail: signal.Detail,
				Remediation: signals.Remediation(signal.Module, signal.Verdict),
				Loud:        signal.Loud,
			})
		}
		if err := sarif.WriteSignalLog(sarifPath, inputs); err != nil {
			fmt.Fprintf(stderr, "ERROR: write SARIF report: %s\n", errNoEcho(err, sarifPath))
			return 2
		}
	}
	if mdPath != "" {
		md := report.Markdown(found, report.Meta{
			ExchangesScanned: len(exchanges), SpecIncluded: spec != nil,
		})
		if err := writeFileAtomicPerm(mdPath, []byte(md), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: write Markdown report: %s\n", errNoEcho(err, mdPath))
			return 2
		}
	}
	if htmlPath != "" {
		var calibrations []report.Calibration
		for _, specArg := range calibrationSpecs {
			label, paths, ok := strings.Cut(specArg, "=")
			truthPath, signalsPath, ok2 := strings.Cut(paths, ":")
			if !ok || !ok2 || label == "" || truthPath == "" || signalsPath == "" {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			truthData, err := os.ReadFile(truthPath)
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: cannot read ground truth: %s\n", errNoEcho(err, truthPath))
				return 2
			}
			signalsData, err := os.ReadFile(signalsPath)
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: cannot read signals: %s\n", errNoEcho(err, signalsPath))
				return 2
			}
			cases, err := calibrate.ParseTruth(truthData)
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return 2
			}
			observed, err := calibrate.ParseSignals(signalsData)
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return 2
			}
			calReport, err := calibrate.Analyze(cases, observed)
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return 2
			}
			m := calReport.Overall
			calibrations = append(calibrations, report.Calibration{
				Label: label, Precision: formatMetric(m.Precision),
				Recall: formatMetric(m.Recall), F1: formatMetric(m.F1),
				TP: m.TruePositives, FP: m.FalsePositives,
				FN: m.FalseNegatives, TN: m.TrueNegatives,
			})
		}
		html := report.HTMLWithCalibration(found, report.Meta{
			ExchangesScanned: len(exchanges), SpecIncluded: spec != nil,
		}, calibrations)
		if err := writeFileAtomicPerm(htmlPath, []byte(html), 0o644); err != nil {
			fmt.Fprintf(stderr, "ERROR: write HTML report: %s\n", errNoEcho(err, htmlPath))
			return 2
		}
	}
	if jsonOut {
		type jsonSignal struct {
			Module  string `json:"module"`
			Verdict string `json:"verdict"`
			Subject string `json:"subject"`
			Loud    bool   `json:"loud"`
		}
		// Dedupe on the full signal, Detail included:
		// two signals can share module, verdict, subject
		// and loudness yet differ in Detail (secondpath
		// reports one signal per object reached through
		// the same route). Deduping on the printed fields
		// alone silently dropped 7 of 11 secondpath
		// signals from the crAPI JSON (2026-12-11) while
		// the text roll-up listed all 34. The output
		// schema is unchanged.
		type dedupeKey struct {
			jsonSignal
			Detail string
		}
		seen := map[dedupeKey]bool{}
		outSignals := []jsonSignal{}
		for _, signal := range found {
			item := jsonSignal{Module: signal.Module, Verdict: signal.Verdict, Subject: signal.Subject, Loud: signal.Loud}
			key := dedupeKey{item, signal.Detail}
			if seen[key] {
				continue
			}
			seen[key] = true
			outSignals = append(outSignals, item)
		}
		encoded, err := json.MarshalIndent(map[string]any{
			"schema_version": calibrate.SchemaVersion,
			"signals":        outSignals,
		}, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: encode signals: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, string(encoded))
		return 0
	}
	fmt.Fprintln(stdout, "Unified signal roll-up")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	if spec != nil {
		fmt.Fprintln(stdout, "  spec-side inventories included: shadow, bulk")
	}
	fmt.Fprintf(stdout, "  %s\n", signals.Summary(found))
	for _, s := range found {
		marker := " "
		if s.Loud {
			marker = "!"
		}
		fmt.Fprintf(stdout, "  %s [%s] %s %s\n", marker, s.Module, s.Subject, s.Verdict)
		fmt.Fprintf(stdout, "      %s\n", s.Detail)
		fmt.Fprintf(stdout, "      fix if confirmed: %s\n", signals.Remediation(s.Module, s.Verdict))
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: every inventory was quiet on these recordings")
	}
	fmt.Fprintln(stdout, "  note: signals are not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdProofContract validates an evidence pack against the
// offline proof contract (see internal/proofcontract).
// Contract only: nothing is replayed and no finding is
// confirmed here. Exit 0 when valid, 1 when the pack
// breaks the contract, 2 on usage/read/parse errors.
func cmdProofContract(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r proof-contract <pack.json>"
	if len(argv) != 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	data, err := os.ReadFile(argv[0])
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read proof pack: %s\n", errNoEcho(err, argv[0]))
		return 2
	}
	pack, err := proofcontract.Parse(data)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	result := proofcontract.Validate(pack)
	fmt.Fprintln(stdout, "Proof contract validation (offline, no replay)")
	fmt.Fprintf(stdout, "  schema_version: %d\n", pack.SchemaVersion)
	fmt.Fprintf(stdout, "  oracle verdict: %s\n", pack.Oracle.Verdict)
	if result.Valid {
		fmt.Fprintln(stdout, "  valid: pack meets the evidence-pack contract")
		return 0
	}
	fmt.Fprintf(stdout, "  invalid: %d problem(s)\n", len(result.Problems))
	for _, problem := range result.Problems {
		fmt.Fprintf(stdout, "    - %s\n", problem)
	}
	return 1
}

// cmdCalibrate scores observed signals against seeded lab
// ground truth (see internal/calibrate). It prints a
// deterministic calibration attestation with input hashes,
// overall and per-module precision/recall/F1, false
// positives, false negatives, verdict mismatches and
// unlabelled coverage gaps. Signals are not findings.
func cmdCalibrate(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r calibrate <truth.json> <signals.json>"
	if len(argv) != 2 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	truthData, err := os.ReadFile(argv[0])
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read ground truth: %s\n", errNoEcho(err, argv[0]))
		return 2
	}
	signalsData, err := os.ReadFile(argv[1])
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read signals: %s\n", errNoEcho(err, argv[1]))
		return 2
	}
	cases, err := calibrate.ParseTruth(truthData)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	observed, err := calibrate.ParseSignals(signalsData)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	report, err := calibrate.Analyze(cases, observed)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	truthHash := sha256.Sum256(truthData)
	signalsHash := sha256.Sum256(signalsData)
	fmt.Fprintln(stdout, "Signal calibration")
	fmt.Fprintf(stdout, "  truth sha256: %s\n", hex.EncodeToString(truthHash[:]))
	fmt.Fprintf(stdout, "  signals sha256: %s\n", hex.EncodeToString(signalsHash[:]))
	fmt.Fprintf(stdout, "  duplicate cases ignored: %d\n", report.DuplicateCases)
	fmt.Fprintf(stdout, "  duplicate signals ignored: %d\n", report.DuplicateSignals)
	printMetrics := func(label string, m calibrate.Metrics) {
		fmt.Fprintf(stdout, "  %s: TP %d, FP %d, FN %d, TN %d, precision %s, recall %s, F1 %s",
			label, m.TruePositives, m.FalsePositives, m.FalseNegatives, m.TrueNegatives,
			formatMetric(m.Precision), formatMetric(m.Recall), formatMetric(m.F1))
		if m.HighNoise {
			fmt.Fprint(stdout, " [high noise]")
		}
		fmt.Fprintln(stdout)
	}
	printMetrics("overall", report.Overall)
	for _, module := range report.Modules {
		printMetrics(module.Module, module.Metrics)
	}
	printEntries := func(label string, entries []calibrate.Entry) {
		fmt.Fprintf(stdout, "  %s: %d\n", label, len(entries))
		for _, e := range entries {
			fmt.Fprintf(stdout, "    [%s] %s", e.Module, e.Subject)
			if e.Verdict != "" {
				fmt.Fprintf(stdout, " %s", e.Verdict)
			}
			if e.CaseID != "" {
				fmt.Fprintf(stdout, " (case %s)", e.CaseID)
			}
			if e.Detail != "" {
				fmt.Fprintf(stdout, " — %s", e.Detail)
			}
			fmt.Fprintln(stdout)
		}
	}
	printEntries("false positives", report.FalsePositives)
	printEntries("false negatives", report.FalseNegatives)
	printEntries("verdict mismatches", report.VerdictMismatches)
	printEntries("unlabelled signals", report.Unlabelled)
	fmt.Fprintln(stdout, "  note: calibration scores signals against seeded truth; signals are not findings")
	return 0
}

// cmdBench times the unified signal roll-up offline over
// recorded exports (see internal/bench): N iterations over
// the same exchanges, reporting total, per-iteration and
// per-exchange milliseconds. Counts are deterministic;
// timing is local to this machine and run. File loading is
// not timed. Exit 0 on success, 2 on usage/read errors.
func cmdBench(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r bench [--iterations N] [--spec <spec.json>] <export.json> [...]"
	args, err := bench.ParseArgs(argv)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		fmt.Fprintln(stderr, usage)
		return 2
	}
	exchanges := loadExports(args.Exports, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	var spec map[string]any
	if args.SpecPath != "" {
		spec = loadSpec(args.SpecPath, stderr)
		if spec == nil {
			return 2
		}
	}
	result, err := bench.Run(exchanges, spec, args.Iterations, nil)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	fmt.Fprint(stdout, result.Text())
	return 0
}

func formatMetric(value *float64) string {
	if value == nil || math.IsNaN(*value) || math.IsInf(*value, 0) {
		return "n/a"
	}
	// Endpoint guard (2026-12-23, verdictbench parity):
	// 0.9996 must not print as 1.000 beside a non-zero
	// error count, nor 0.0004 as 0.000.
	clamped := math.Min(1, math.Max(0, *value))
	text := strconv.FormatFloat(clamped, 'f', 3, 64)
	if clamped > 0 && text == "0.000" {
		return ">" + text
	}
	if clamped < 1 && text == "1.000" {
		return "<" + text
	}
	return text
}

func joinOrNone(values []string) string {
	if len(values) == 0 {
		return "(none)"
	}
	return strings.Join(values, ", ")
}

// pythonFloat formats a float the way Python's repr does for the
// values this CLI prints: shortest round-trip digits, with ".0"
// kept for integral values (Python prints 122.0, Go's %v prints
// 122). This keeps `ids` output byte-identical to the Python CLI.
func pythonFloat(value float64) string {
	text := strconv.FormatFloat(value, 'g', -1, 64)
	if !strings.ContainsAny(text, ".e") {
		text += ".0"
	}
	return text
}

func cmdValidateConfig(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	if len(argv) != 1 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r validate-config <file>")
		return 2
	}
	path := argv[0]
	ids, err := identities.LoadIdentities(path)
	if err != nil {
		fmt.Fprintf(stderr, "INVALID CONFIG: %s\n", errNoEcho(err, path))
		return 2
	}
	fmt.Fprintln(stdout, "Config OK")
	fmt.Fprintf(stdout, "  identities: %d\n", len(ids))
	for _, id := range ids {
		fmt.Fprintf(
			stdout, "  - %s: auth header names [%s], cookie names [%s]\n",
			id.Label, strings.Join(sortedKeys(id.AuthHeaders), ", "), strings.Join(sortedKeys(id.Cookies), ", "),
		)
	}
	fmt.Fprintln(stdout, "  (names only — auth values are never printed)")
	return 0
}

// loadManager builds a SessionManager from a flows file and a
// credentials file, shared by the `login` and `record` subcommands.
// It returns nil and an exit code (2) on any configuration problem.
func loadManager(flowsPath, credsPath string, stderr io.Writer) (*session.SessionManager, int) {
	flows, err := session.LoadLoginFlows(flowsPath)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot load login flows: %s\n", errNoEcho(err, flowsPath))
		return nil, 2
	}
	if len(flows) < identities.MinIdentities {
		fmt.Fprintf(stderr, "ERROR: login needs at least %d flows (one per identity); got %d\n", identities.MinIdentities, len(flows))
		return nil, 2
	}
	creds, err := session.LoadCredentials(credsPath)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot load credentials: %s\n", errNoEcho(err, credsPath))
		return nil, 2
	}
	manager := session.NewSessionManager(nil, scope.DefaultScope())
	for _, flow := range flows {
		cred, ok := creds[flow.Label]
		if !ok {
			fmt.Fprintf(stderr, "ERROR: no credentials for identity '%s'\n", flow.Label)
			return nil, 2
		}
		if err := manager.Add(flow, cred); err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot add login flow for '%s': %v\n", flow.Label, err)
			return nil, 2
		}
	}
	// Credentials without a flow are refused: a stray password must
	// never be silently ignored.
	for label := range creds {
		known := false
		for _, flow := range flows {
			if flow.Label == label {
				known = true
			}
		}
		if !known {
			fmt.Fprintf(stderr, "ERROR: credentials for '%s' have no login flow\n", label)
			return nil, 2
		}
	}
	return manager, 0
}

// cmdLogin logs in every identity from a flows file and writes the
// identities YAML the other subcommands consume (Week 2 session
// management). Credentials come from a separate file the operator
// keeps gitignored; only labels and status codes are ever printed.
func cmdLogin(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r login --flows <flows.yaml> --creds <creds.yaml> --out <identities.yaml>"
	flowsPath, credsPath, outPath, ok := parseLoginFlags(argv, usage, stderr)
	if !ok {
		return 2
	}
	manager, code := loadManager(flowsPath, credsPath, stderr)
	if code != 0 {
		return code
	}
	if err := manager.LoginAll(); err != nil {
		fmt.Fprintf(stderr, "ERROR: login failed: %v\n", err)
		return 1
	}
	var logged []models.Identity
	for _, label := range manager.Labels() {
		id, _ := manager.Identity(label)
		logged = append(logged, id)
	}
	if err := writeIdentitiesFile(logged, outPath); err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot write identities file: %s\n", errNoEcho(err, outPath))
		return 1
	}
	var labels []string
	for _, id := range logged {
		labels = append(labels, id.Label)
	}
	fmt.Fprintf(stdout, "Logged in: %s\n", strings.Join(labels, ", "))
	fmt.Fprintln(stdout, "identities file written (path withheld)")
	fmt.Fprintln(stdout, "(tokens are never printed)")
	return 0
}

// cmdRecord logs in every identity, visits each seed URL as each
// identity, and writes one Recorder export per identity into the
// out directory (`<label>.json`). A failed login or a failed visit
// exits 1 and writes nothing, so a partial crawl is never mistaken
// for a complete recording. Seed URLs come from the command line,
// from a --seeds-file (one URL per line; blank lines and lines
// starting with # are ignored), or both, in that order.
// --workers N parallelises the crawl within each identity (default
// 1, sequential); identities already run concurrently.
func cmdRecord(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r record --flows <flows.yaml> --creds <creds.yaml> --out-dir <dir> [--seeds-file <file>] [--workers N] [--headers] <url> [...]"
	flowsPath, credsPath, outDir, seedsFile, urls, workers, headers, ok := parseRecordFlags(argv, usage, stderr)
	if !ok {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if seedsFile != "" {
		fileURLs, err := loadSeedsFile(seedsFile)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot read seeds file: %s\n", errNoEcho(err, seedsFile))
			return 2
		}
		urls = append(fileURLs, urls...)
	}
	if len(urls) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	manager, code := loadManager(flowsPath, credsPath, stderr)
	if code != 0 {
		return code
	}
	if err := manager.LoginAll(); err != nil {
		fmt.Fprintf(stderr, "ERROR: login failed: %v\n", err)
		return 1
	}
	crawler := crawl.NewCrawler(nil, scope.DefaultScope(), manager)
	crawler.SetHeaderCapture(headers)
	recorded, err := crawler.RecordAllParallel(urls, workers)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: record failed: %v\n", err)
		return 1
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot create out directory: %s\n", errNoEcho(err, outDir))
		return 1
	}
	for _, label := range manager.Labels() {
		// The label comes from the flows file: a
		// traversal label ("../../evil") must not
		// walk the export out of --out-dir, and a
		// planted symlink at the export path must
		// not redirect it either.
		path, ok := recordExportPath(outDir, label)
		if !ok {
			fmt.Fprintln(stderr, "ERROR: identity label is not a safe export file name; refusing")
			return 1
		}
		if err := refuseSymlinkTarget(path); err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot write export: %s\n", errNoEcho(err, path))
			return 1
		}
		if err := recorder.DumpExchanges(recorded[label], path); err != nil {
			fmt.Fprintf(stderr, "ERROR: cannot write export: %s\n", errNoEcho(err, path))
			return 1
		}
		fmt.Fprintf(stdout, "Recorded: %s: %d exchanges\n", label, len(recorded[label]))
	}
	return 0
}

// parseRecordFlags extracts the --flows/--creds/--out-dir/--seeds-file
// flags and the positional seed URLs; it prints a usage line and
// returns false on any problem.
func parseRecordFlags(argv []string, usage string, stderr io.Writer) (flows, creds, outDir, seedsFile string, urls []string, workers int, headers bool, ok bool) {
	// Glued forms, duplicates and empty/flag-like
	// values refuse like every other command
	// (lane I 2026-12-31).
	argv, ok = normalizeValueFlags(argv,
		[]string{"--flows", "--creds", "--out-dir",
			"--seeds-file", "--workers"}, usage, stderr)
	if !ok {
		return "", "", "", "", nil, 0, false, false
	}
	workers = 1
	for i := 0; i < len(argv); i++ {
		var dst *string
		switch argv[i] {
		case "--flows":
			dst = &flows
		case "--creds":
			dst = &creds
		case "--out-dir":
			dst = &outDir
		case "--seeds-file":
			dst = &seedsFile
		case "--headers":
			if headers {
				fmt.Fprintln(stderr, usage)
				return "", "", "", "", nil, 0, false, false
			}
			headers = true
			continue
		case "--workers":
			if i+1 >= len(argv) {
				fmt.Fprintln(stderr, usage)
				return "", "", "", "", nil, 0, false, false
			}
			i++
			n, err := strconv.Atoi(argv[i])
			if err != nil || n < 1 {
				fmt.Fprintln(stderr, usage)
				return "", "", "", "", nil, 0, false, false
			}
			workers = n
			continue
		default:
			if strings.HasPrefix(argv[i], "-") {
				fmt.Fprintln(stderr, usage)
				return "", "", "", "", nil, 0, false, false
			}
			urls = append(urls, argv[i])
			continue
		}
		if i+1 >= len(argv) {
			fmt.Fprintln(stderr, usage)
			return "", "", "", "", nil, 0, false, false
		}
		i++
		*dst = argv[i]
	}
	if flows == "" || creds == "" || outDir == "" {
		fmt.Fprintln(stderr, usage)
		return "", "", "", "", nil, 0, false, false
	}
	return flows, creds, outDir, seedsFile, urls, workers, headers, true
}

// loadSeedsFile reads seed URLs from a file: one URL per line,
// blank lines and lines starting with # ignored, surrounding
// whitespace trimmed.
func loadSeedsFile(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var urls []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		urls = append(urls, line)
	}
	return urls, nil
}

// parseLoginFlags extracts the three required --flows/--creds/--out
// flags; it prints a usage line and returns false on any problem.
func parseLoginFlags(argv []string, usage string, stderr io.Writer) (flows, creds, out string, ok bool) {
	argv, ok = normalizeValueFlags(argv,
		[]string{"--flows", "--creds", "--out"}, usage, stderr)
	if !ok {
		return "", "", "", false
	}
	for i := 0; i < len(argv); i++ {
		var dst *string
		switch argv[i] {
		case "--flows":
			dst = &flows
		case "--creds":
			dst = &creds
		case "--out":
			dst = &out
		default:
			fmt.Fprintln(stderr, usage)
			return "", "", "", false
		}
		if i+1 >= len(argv) {
			fmt.Fprintln(stderr, usage)
			return "", "", "", false
		}
		i++
		*dst = argv[i]
	}
	if flows == "" || creds == "" || out == "" {
		fmt.Fprintln(stderr, usage)
		return "", "", "", false
	}
	return flows, creds, out, true
}

// writeIdentitiesFile writes identities in the loader's YAML format
// with 0600 permissions: the file holds live session tokens and must
// never be committed. Values are double-quoted; tokens are
// base64url, so no quoting edge cases arise.
func writeIdentitiesFile(ids []models.Identity, path string) error {
	var b strings.Builder
	b.WriteString("# Written by `b0la-hunt3r login`. LOCAL ONLY — never commit: it holds live session tokens.\n")
	b.WriteString("identities:\n")
	for _, id := range ids {
		fmt.Fprintf(&b, "  - label: %s\n", strconv.Quote(id.Label))
		if len(id.AuthHeaders) > 0 {
			b.WriteString("    auth_headers:\n")
			for _, name := range sortedKeys(id.AuthHeaders) {
				fmt.Fprintf(&b, "      %s: %s\n", name, strconv.Quote(id.AuthHeaders[name]))
			}
		}
		if len(id.Cookies) > 0 {
			b.WriteString("    cookies:\n")
			for _, name := range sortedKeys(id.Cookies) {
				fmt.Fprintf(&b, "      %s: %s\n", name, strconv.Quote(id.Cookies[name]))
			}
		}
	}
	return writeFileAtomicPerm(path, []byte(b.String()), 0o600)
}

// cmdImportHar converts a HAR capture into a Recorder export for one
// identity (mirrors the Python `import-har` subcommand): the
// capture's headers and cookies are dropped, never stored.
func cmdImportHar(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	const usage = "usage: b0la-hunt3r import-har <file.har> --as <label> --out <export.json> [--headers]"
	argv, ok := normalizeValueFlags(argv,
		[]string{"--as", "--out"}, usage, stderr)
	if !ok {
		return 2
	}
	var file, label, out string
	var headers bool
	for i := 0; i < len(argv); i++ {
		switch argv[i] {
		case "--headers":
			if headers {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			headers = true
		case "--as":
			if i+1 >= len(argv) {
				fmt.Fprintln(stderr, "usage: b0la-hunt3r import-har <file.har> --as <label> --out <export.json> [--headers]")
				return 2
			}
			i++
			label = argv[i]
		case "--out":
			if i+1 >= len(argv) {
				fmt.Fprintln(stderr, "usage: b0la-hunt3r import-har <file.har> --as <label> --out <export.json> [--headers]")
				return 2
			}
			i++
			out = argv[i]
		default:
			if strings.HasPrefix(argv[i], "-") || file != "" {
				fmt.Fprintln(stderr, "usage: b0la-hunt3r import-har <file.har> --as <label> --out <export.json> [--headers]")
				return 2
			}
			file = argv[i]
		}
	}
	if file == "" || label == "" || out == "" {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r import-har <file.har> --as <label> --out <export.json> [--headers]")
		return 2
	}
	exchanges, err := recorder.LoadHarWithHeaders(file, label, headers)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot import HAR: %s\n", errNoEcho(err, file))
		return 2
	}
	if err := refuseSymlinkTarget(out); err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot write export: %s\n", errNoEcho(err, out))
		return 2
	}
	if err := recorder.DumpExchanges(exchanges, out); err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot write export: %s\n", errNoEcho(err, out))
		return 2
	}
	fmt.Fprintf(stdout, "Imported %d exchanges as '%s'\n", len(exchanges), label)
	if headers {
		fmt.Fprintln(stdout, "  (header names/presence and allowlisted policy values stored; secret values and cookies dropped)")
	} else {
		fmt.Fprintln(stdout, "  (headers and cookies from the capture were dropped, not stored)")
	}
	return 0
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return []string{"(none)"}
	}
	return keys
}

// cmdSessionFix inventories session-fixation shapes in
// recorded traffic (see internal/sessionfix): pre-auth
// session cookies surviving login without rotation,
// session IDs in URLs, logout clearing behaviour.
// Signals only.
func cmdSessionFix(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r session-fix <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := sessionfix.Analyze(exchanges)
	fmt.Fprintln(stdout, "Session-fixation inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  sessionfix signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdInjectMark inventories injection-processing markers
// in recorded traffic (see internal/injectmark): error
// signatures in 2xx or probe-correlated responses, NoSQL
// operator objects accepted. Signals only.
func cmdInjectMark(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r inject-mark <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := injectmark.Analyze(exchanges)
	fmt.Fprintln(stdout, "Injection-marker inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  injectmark signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdMethodOverride inventories HTTP method-override
// tunnelling in recorded traffic (see
// internal/methodoverride): _method parameters and
// override headers carrying mutating verbs through
// GET/POST. Signals only.
func cmdMethodOverride(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r method-override <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := methodoverride.Analyze(exchanges)
	fmt.Fprintln(stdout, "Method-override inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  methodoverride signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdParamType inventories parameter type-juggling shapes
// in recorded traffic (see internal/paramtype): operator
// objects smuggled through bracket syntax and parameters
// served in multiple type families. Signals only.
func cmdParamType(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r param-type <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := paramtype.Analyze(exchanges)
	fmt.Fprintln(stdout, "Parameter type-juggling inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  paramtype signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Param, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSRI inventories subresource-integrity and
// mixed-content shapes in recorded HTML (see
// internal/sri): cross-origin scripts/styles without
// integrity hashes and http subresources on https pages.
// Signals only.
func cmdSRI(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r sri <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := sri.Analyze(exchanges)
	fmt.Fprintln(stdout, "Subresource-integrity inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  sri signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdLoginForm inventories credential-form shapes in
// recorded HTML (see internal/loginform): password forms
// over http, via GET, or downgrading from https.
// Signals only.
func cmdLoginForm(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r login-form <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := loginform.Analyze(exchanges)
	fmt.Fprintln(stdout, "Credential-form inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  loginform signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdFrameGuard inventories iframe framing shapes in
// recorded HTML (see internal/frameguard): cross-origin
// frames without a sandbox, the allow-scripts +
// allow-same-origin escape combo, http framing.
// Signals only.
func cmdFrameGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r frame-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := frameguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Iframe framing inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  frameguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdReferrerLeak inventories referrer-leakage shapes in
// recorded HTML (see internal/referrerleak): sensitive
// URL parameters on pages loading cross-origin
// subresources. Signals only.
func cmdReferrerLeak(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r referrer-leak <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := referrerleak.Analyze(exchanges)
	fmt.Fprintln(stdout, "Referrer-leakage inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  referrerleak signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdCookiePrefix inventories RFC 6265bis cookie
// name-prefix contract violations in recorded Set-Cookie
// attribute flags (see internal/cookieprefix): __Host-
// cookies without Secure / Path=/ or with Domain, and
// __Secure- cookies without Secure. Signals only; cookie
// names and values are never recorded.
func cmdCookiePrefix(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r cookie-prefix <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := cookieprefix.Analyze(exchanges)
	fmt.Fprintln(stdout, "Cookie name-prefix inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  cookieprefix signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSmuggleGuard inventories CL+TE both served, obfuscated Transfer-Encoding names, response framing
// (see internal/smuggleguard). Signals only.
func cmdSmuggleGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r smuggle-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := smuggleguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "HTTP request-smuggling framing inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  smuggleguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdCSPGuard inventories missing/report-only CSP, unsafe-inline/eval, wildcard/data: script sources (shape-only recording)
// (see internal/cspguard). Signals only.
func cmdCSPGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r csp-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := cspguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Content-Security-Policy quality inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  cspguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdIsolationGuard inventories COOP/COEP/CORP shapes, Permissions-Policy wildcard grants
// (see internal/isolationguard). Signals only.
func cmdIsolationGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r isolation-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := isolationguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Cross-origin isolation inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  isolationguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdCaptchaGuard inventories sensitive flows with no captcha marker, replayed captcha tokens
// (see internal/captchaguard). Signals only.
func cmdCaptchaGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r captcha-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := captchaguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Anti-automation inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  captchaguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdJSONPGuard inventories callback parameters answered as JavaScript / reflected / on sensitive paths
// (see internal/jsonpguard). Signals only.
func cmdJSONPGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r jsonp-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := jsonpguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "JSONP inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  jsonpguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdDOMSink inventories source+sink co-occurrence, eval family, javascript: URIs
// (see internal/domsink). Signals only.
func cmdDOMSink(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r dom-sink <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := domsink.Analyze(exchanges)
	fmt.Fprintln(stdout, "DOM XSS sink inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  domsink signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdPostMessageGuard inventories listeners without origin checks, wildcard targetOrigin
// (see internal/postmessageguard). Signals only.
func cmdPostMessageGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r postmessage-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := postmessageguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "postMessage inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  postmessageguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdJSLib inventories versioned script URLs below known-fixed/EOL thresholds
// (see internal/jslib). Signals only.
func cmdJSLib(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r js-lib <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := jslib.Analyze(exchanges)
	fmt.Fprintln(stdout, "Outdated JS library inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  jslib signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdDirListing inventories autoindex bodies served, listing markers behind a 403
// (see internal/dirlisting). Signals only.
func cmdDirListing(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r dir-listing <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := dirlisting.Analyze(exchanges)
	fmt.Fprintln(stdout, "Directory-listing inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  dirlisting signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSAMLGuard inventories unsigned assertion shape, external RelayState, plaintext SAML
// (see internal/samlguard). Signals only.
func cmdSAMLGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r saml-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := samlguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "SAML shape inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  samlguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdOTPGuard inventories codes in URLs, short codes accepted, attempt volume without throttling
// (see internal/otpguard). Signals only.
func cmdOTPGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r otp-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := otpguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "One-time-code shape inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  otpguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdCSVGuard inventories served CSV exports with formula-leading cells
// (see internal/csvguard). Signals only.
func cmdCSVGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r csv-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := csvguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "CSV formula-injection inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  csvguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdPasswordPolicy inventories signup/change forms with no/weak minlength guidance
// (see internal/passwordpolicy). Signals only.
func cmdPasswordPolicy(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r password-policy <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := passwordpolicy.Analyze(exchanges)
	fmt.Fprintln(stdout, "Password-policy form inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  passwordpolicy signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdMixedContent inventories recorded shapes (see internal/mixedcontent). Signals only.
func cmdMixedContent(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r mixed-content <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := mixedcontent.Analyze(exchanges)
	fmt.Fprintln(stdout, "Mixed-content subresource inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  mixedcontent signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdFormTransport inventories recorded shapes (see internal/formtransport). Signals only.
func cmdFormTransport(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r form-transport <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := formtransport.Analyze(exchanges)
	fmt.Fprintln(stdout, "Form transport inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  formtransport signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdTargetBlank inventories recorded shapes (see internal/targetblank). Signals only.
func cmdTargetBlank(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r target-blank <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := targetblank.Analyze(exchanges)
	fmt.Fprintln(stdout, "Target-blank link inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  targetblank signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdIframeSandbox inventories recorded shapes (see internal/iframesandbox). Signals only.
func cmdIframeSandbox(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r iframe-sandbox <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := iframesandbox.Analyze(exchanges)
	fmt.Fprintln(stdout, "Iframe sandbox inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  iframesandbox signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdMetaRefresh inventories recorded shapes (see internal/metarefresh). Signals only.
func cmdMetaRefresh(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r meta-refresh <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := metarefresh.Analyze(exchanges)
	fmt.Fprintln(stdout, "Meta-refresh inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  metarefresh signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdBaseTag inventories recorded shapes (see internal/basetag). Signals only.
func cmdBaseTag(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r base-tag <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := basetag.Analyze(exchanges)
	fmt.Fprintln(stdout, "Base-tag inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  basetag signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdServiceWorker inventories recorded shapes (see internal/serviceworker). Signals only.
func cmdServiceWorker(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r service-worker <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := serviceworker.Analyze(exchanges)
	fmt.Fprintln(stdout, "Service-worker inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  serviceworker signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdWebManifest inventories recorded shapes (see internal/webmanifest). Signals only.
func cmdWebManifest(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r web-manifest <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := webmanifest.Analyze(exchanges)
	fmt.Fprintln(stdout, "Web-manifest inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  webmanifest signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdAutocompleteGuard inventories recorded shapes (see internal/autocompleteguard). Signals only.
func cmdAutocompleteGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r autocomplete-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := autocompleteguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Autocomplete inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  autocompleteguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdDownloadGuard inventories recorded shapes (see internal/downloadguard). Signals only.
func cmdDownloadGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r download-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := downloadguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Download inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  downloadguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdContentTypeGuard inventories recorded shapes (see internal/contenttypeguard). Signals only.
func cmdContentTypeGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r content-type-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := contenttypeguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Content-type inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  contenttypeguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdCharsetGuard inventories recorded shapes (see internal/charsetguard). Signals only.
func cmdCharsetGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r charset-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := charsetguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Charset inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  charsetguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdPingGuard inventories recorded shapes (see internal/pingguard). Signals only.
func cmdPingGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r ping-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := pingguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Anchor-ping inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  pingguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdWorkerGuard inventories recorded shapes (see internal/workerguard). Signals only.
func cmdWorkerGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r worker-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := workerguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Worker script inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  workerguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSVGGuard inventories recorded shapes (see internal/svgguard). Signals only.
func cmdSVGGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r svg-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := svgguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "SVG inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  svgguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdEventHandler inventories recorded shapes (see internal/eventhandler). Signals only.
func cmdEventHandler(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r event-handler <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := eventhandler.Analyze(exchanges)
	fmt.Fprintln(stdout, "Inline event-handler inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  eventhandler signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdStyleGuard inventories recorded shapes (see internal/styleguard). Signals only.
func cmdStyleGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r style-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := styleguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "CSS inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  styleguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdImportMapGuard inventories recorded shapes (see internal/importmapguard). Signals only.
func cmdImportMapGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r import-map <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := importmapguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Import-map inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  importmapguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdSpeculationGuard inventories recorded shapes (see internal/speculationguard). Signals only.
func cmdSpeculationGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r speculation-rules <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := speculationguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Speculation-rules inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  speculationguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdRelGuard inventories recorded shapes (see internal/relguard). Signals only.
func cmdRelGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r rel-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := relguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Link-rel inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  relguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdFontGuard inventories recorded shapes (see internal/fontguard). Signals only.
func cmdFontGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r font-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := fontguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Font inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  fontguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdMediaGuard inventories recorded shapes (see internal/mediaguard). Signals only.
func cmdMediaGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r media-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := mediaguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Media inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  mediaguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdStorageGuard inventories recorded shapes (see internal/storageguard). Signals only.
func cmdStorageGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r storage-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := storageguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Web-storage inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  storageguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdDeviceGuard inventories recorded shapes (see internal/deviceguard). Signals only.
func cmdDeviceGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r device-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := deviceguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Powerful-API inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  deviceguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdClipboardGuard inventories recorded shapes (see internal/clipboardguard). Signals only.
func cmdClipboardGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r clipboard-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := clipboardguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Clipboard inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  clipboardguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdWebRTCGuard inventories recorded shapes (see internal/webrtcguard). Signals only.
func cmdWebRTCGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r webrtc-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := webrtcguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "WebRTC inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  webrtcguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdCSPReportGuard inventories recorded shapes (see internal/cspreportguard). Signals only.
func cmdCSPReportGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r csp-report <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := cspreportguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "CSP-report endpoint inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  cspreportguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdTrustTypesGuard inventories recorded shapes (see internal/trusttypesguard). Signals only.
func cmdTrustTypesGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r trusted-types <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := trusttypesguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Trusted-Types inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  trusttypesguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdDocumentDomain inventories recorded shapes (see internal/documentdomain). Signals only.
func cmdDocumentDomain(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r document-domain <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := documentdomain.Analyze(exchanges)
	fmt.Fprintln(stdout, "Document-domain inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  documentdomain signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdWindowOpenGuard inventories recorded shapes (see internal/windowopenguard). Signals only.
func cmdWindowOpenGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r window-open <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := windowopenguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Window-open inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  windowopenguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdLocationGuard inventories recorded shapes (see internal/locationguard). Signals only.
func cmdLocationGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r location-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := locationguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Location inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  locationguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdFetchGuard inventories recorded shapes (see internal/fetchguard). Signals only.
func cmdFetchGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r fetch-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := fetchguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Fetch inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  fetchguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdXHRGuard inventories recorded shapes (see internal/xhrguard). Signals only.
func cmdXHRGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r xhr-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := xhrguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "XHR inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  xhrguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdBeaconGuard inventories recorded shapes (see internal/beaconguard). Signals only.
func cmdBeaconGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r beacon-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := beaconguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Beacon inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  beaconguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdEventSourceGuard inventories recorded shapes (see internal/eventsourceguard). Signals only.
func cmdEventSourceGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r eventsource-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := eventsourceguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "EventSource inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  eventsourceguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdHistoryGuard inventories recorded shapes (see internal/historyguard). Signals only.
func cmdHistoryGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r history-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := historyguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "History inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  historyguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdNotificationGuard inventories recorded shapes (see internal/notificationguard). Signals only.
func cmdNotificationGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r notification-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := notificationguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Notification inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  notificationguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdPaymentGuard inventories recorded shapes (see internal/paymentguard). Signals only.
func cmdPaymentGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r payment-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := paymentguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Payment-request inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  paymentguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

// cmdCredentialGuard inventories recorded shapes (see internal/credentialguard). Signals only.
func cmdCredentialGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r credential-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := credentialguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Credential-management inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  credentialguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdUsbGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r usb-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := usbguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "WebUSB inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  usbguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdSerialGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r serial-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := serialguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Web Serial inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  serialguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdFilePickerGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r file-picker-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := filepickerguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "File System Access picker inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  filepickerguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdWakeLockGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r wake-lock-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := wakelockguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Screen Wake Lock inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  wakelockguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdShareGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r share-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := shareguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Web Share inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  shareguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdBatteryGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r battery-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := batteryguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Battery Status inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  batteryguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdIdleGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r idle-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := idleguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Idle Detection inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  idleguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdContactsGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r contacts-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := contactsguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Contact Picker inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  contactsguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdPresentationGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r presentation-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := presentationguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Presentation API inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  presentationguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdPipGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r pip-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := pipguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Picture-in-Picture inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  pipguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdFullscreenGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r fullscreen-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := screenguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Fullscreen inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  screenguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdPointerLockGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r pointer-lock-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := pointerlockguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Pointer Lock inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  pointerlockguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdProtocolHandlerGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r protocol-handler-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := protocolhandlerguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Protocol Handler inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  protocolhandlerguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdMidiGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r midi-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := midiguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Web MIDI inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  midiguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdHidGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r hid-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := hidguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "WebHID inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  hidguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdNfcGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r nfc-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := nfcguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Web NFC inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  nfcguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdSensorGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r sensor-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := sensorguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Generic Sensors inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  sensorguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdSpeechGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r speech-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := speechguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Web Speech inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  speechguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdGamepadGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r gamepad-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := gamepadguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Gamepad inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  gamepadguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdAudioGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r audio-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := audioguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Web Audio inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  audioguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdVibrateGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r vibrate-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := vibrateguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Vibration inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  vibrateguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdKeyboardGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r keyboard-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := keyboardguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Keyboard Lock inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  keyboardguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdWebLocksGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r web-locks-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := locksguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Web Locks inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  locksguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdBroadcastGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r broadcast-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := broadcastguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "BroadcastChannel inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  broadcastguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdPushGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r push-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := pushguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Push Manager inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  pushguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdBackgroundSyncGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r background-sync-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := syncguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Background Sync inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  syncguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdWebtransportGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r webtransport-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := webtransportguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "WebTransport inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  webtransportguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdWebcodecsGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r webcodecs-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := webcodecsguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "WebCodecs inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  webcodecsguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdWebgpuGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r webgpu-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := webgpuguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "WebGPU inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  webgpuguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdWebnnGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r webnn-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := webnnguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "WebNN inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  webnnguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdBluetoothGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r bluetooth-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := bluetoothguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Web Bluetooth inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  bluetoothguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdGeolocationGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r geolocation-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := geolocationguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Geolocation inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  geolocationguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdMotionGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r motion-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := motionguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Device Motion/Orientation inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  motionguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdIndexeddbGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r indexeddb-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := indexeddbguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "IndexedDB inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  indexeddbguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdCacheStorageGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r cache-storage-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := cachestorageguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Cache Storage inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  cachestorageguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdOpfsGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r opfs-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := opfsguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Origin Private File System inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  opfsguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdMediaRecorderGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r media-recorder-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := mediarecorderguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "MediaRecorder inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  mediarecorderguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdDisplayMediaGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r display-media-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := displaymediaguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "Screen Capture inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  displaymediaguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}

func cmdWebauthnGuard(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r webauthn-guard <export.json> [...]")
		return 2
	}
	exchanges := loadExports(argv, stderr)
	if exchanges == nil {
		return 2
	}
	if len(exchanges) == 0 {
		fmt.Fprintln(stderr, "ERROR: the exports contain no exchanges.")
		return 2
	}
	found := webauthnguard.Analyze(exchanges)
	fmt.Fprintln(stdout, "WebAuthn Create inventory")
	fmt.Fprintf(stdout, "  exchanges scanned: %d\n", len(exchanges))
	fmt.Fprintf(stdout, "  webauthnguard signals: %d\n", len(found))
	for _, e := range found {
		fmt.Fprintf(stdout, "  %s %s [%s] (identities: %s, hits: %d)\n",
			e.Method, e.Template, e.Verdict, strings.Join(e.Identities, ", "), e.Hits)
		fmt.Fprintf(stdout, "    %s\n", e.Detail())
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "  none: nothing observed in the recordings")
	}
	fmt.Fprintln(stdout, "  note: flags are signals, not findings — the oracle confirms them (see DESIGN.md)")
	return 0
}
