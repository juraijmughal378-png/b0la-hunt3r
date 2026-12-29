// Package negtest turns confirmed BOLA / broken-access-control
// findings into a negative authorization regression suite that
// can run in CI on every pull request: the highest-ROI fix after
// a BOLA pentest is proving, continuously, that the hole stays
// closed rather than re-discovering it at the next assessment.
//
// From finding descriptors (method, URL template with an {id}
// placeholder, owner identity, attacker identity, expected
// enforced statuses) Generate deterministically produces three
// artefacts describing the same cases:
//
//   - a runnable Go test file (net/http against an
//     env-configured base URL; no httptest, no embedded
//     secrets),
//   - an equivalent POSIX sh / curl script, and
//   - a JSON manifest of the cases.
//
// Every case asserts three things:
//
//  1. Owner positive control: the owner identity still
//     succeeds (and, for GET, the response carries the
//     canary), so a broken or removed endpoint — or a
//     wrong canary env var — cannot pass the negative
//     checks vacuously.
//  2. Unauthenticated: no credentials yields an enforced
//     status (401/403/404, configurable) and no canary.
//  3. Cross-identity: the attacker identity yields an
//     enforced status (403/404) AND the response body
//     does not contain the owner's canary marker.
//
// Order is owner, unauthenticated, cross-identity for
// read-only cases. For state-changing cases (POST, PUT,
// PATCH, DELETE) the negative legs run first and the
// owner leg last: the owner leg can consume a one-shot
// transition (cancel, delete), after which the negative
// legs meet a state refusal and pass on a vulnerable
// target (lane G 2026-12-23 for DELETE, generalised
// review 2026-12-26); DELETE cases also sort after
// every non-destructive case.
//
// Secret discipline: bearer tokens, the canary marker and the
// base URL are read from environment variables at run time and
// are never embedded in any artefact. A missing env var fails
// the generated suite loudly instead of skipping, because a
// skipped negative test is indistinguishable from a pass in CI
// summaries. The descriptor therefore carries only the canary's
// env-var name, never its value.
//
// Injection discipline: descriptors are operator input that
// ends up inside generated source code, so every field is
// validated against a strict allowlist (methods, identity
// names, path shape, env-var names, package name) and every
// remaining free-text value (request body) is emitted only
// through a proper quoting function for its target language
// (Go %q, POSIX single-quote escaping, encoding/json). A
// crafted descriptor is rejected or rendered inert; it can
// never become code.
//
// Pure and offline: generation performs no network I/O, reads
// no clock and no environment, does not mutate its inputs, and
// is deterministic — the same descriptors in any order produce
// byte-identical artefacts.
package negtest

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Artefact file names Generate's output is meant to be written
// to. The Go file is a _test.go file so `go test ./...` in the
// target repository picks it up with no further wiring.
const (
	GoTestFilename   = "bola_negative_test.go"
	ShellFilename    = "bola_negative.sh"
	ManifestFilename = "bola_negative_manifest.json"
)

// Defaults applied when the corresponding field is empty.
const (
	DefaultPackageName = "negtestgen"
	DefaultBaseURLEnv  = "BOLA_NEGTEST_BASE_URL"

	tokenEnvPrefix  = "BOLA_NEGTEST_TOKEN_"
	canaryEnvPrefix = "BOLA_NEGTEST_CANARY_"

	maxFindings  = 500
	maxBodyBytes = 8192
)

// Finding is one confirmed access-control finding, described
// as the regression case that must keep passing after the fix.
// It deliberately contains no credential and no canary value:
// those are supplied to the generated suite via the
// environment.
type Finding struct {
	// ID is an optional stable slug ([a-z0-9-], starting with
	// a letter or digit) naming the case in subtests, the
	// shell script and the manifest. Derived from method and
	// path when empty. Explicit IDs must be unique.
	ID string
	// Method is the HTTP method (GET, POST, PUT, PATCH,
	// DELETE, HEAD or OPTIONS; case-insensitive on input,
	// normalised to upper case).
	Method string
	// URLTemplate is the object path, e.g.
	// "/api/v1/orders/{id}". It must be a bare path: no
	// scheme, host, query, fragment or userinfo (a query
	// string is where tokens leak into repos). At most one
	// {id} placeholder is allowed; omit it for function-level
	// (BFLA) endpoints that take no object id.
	URLTemplate string
	// ObjectID is the owner identity's object id substituted
	// for {id}. Required exactly when the template has {id};
	// restricted to unreserved path characters so it cannot
	// smuggle extra path segments or a query string.
	ObjectID string
	// Owner is the identity that legitimately owns the
	// object; Attacker is a different authenticated identity
	// that must be refused. Names are labels, not secrets:
	// [A-Za-z][A-Za-z0-9_-]*. The generated suite reads each
	// identity's bearer token from BOLA_NEGTEST_TOKEN_<NAME>.
	Owner    string
	Attacker string
	// CanaryEnv names the env var holding the canary marker
	// planted in the owner's object; the cross-identity
	// response body must not contain it. Derived as
	// BOLA_NEGTEST_CANARY_<CASE> when empty. The marker value
	// itself never enters a descriptor or an artefact.
	CanaryEnv string
	// EnforcedStatuses are the statuses the cross-identity
	// request must return. Restricted to 403/404: a 400
	// or 500 would let a validation error or a crash
	// masquerade as authorization, and a 401 means the
	// attacker credential itself was rejected (expired or
	// malformed token), so the authorization check was
	// never exercised and the leg would pass vacuously
	// (lane G 2026-12-23). Default [403 404] (404
	// preferred, so existence is not leaked).
	EnforcedStatuses []int
	// UnauthenticatedStatuses overrides
	// Options.UnauthenticatedStatuses for this case.
	// Restricted to 401/403/404.
	UnauthenticatedStatuses []int
	// OwnerStatuses are the statuses the owner positive
	// control must return; restricted to 2xx so "success"
	// cannot be redefined into an error. Default [200]; set
	// [201] for creates, [204] for deletes, and so on.
	OwnerStatuses []int
	// RequestBody is an optional payload for write methods,
	// sent identically by all three checks so authorization —
	// not body validation — is what differs between them.
	// Test data only: never put a real secret in it, it is
	// embedded in the artefacts (safely quoted).
	RequestBody string
	// ContentType defaults to application/json when a body
	// is present; it must be a bare type/subtype.
	ContentType string
	// Verdict and Rule are the oracle verdict/rule that
	// confirmed the finding, when the caller records
	// them (optional; absent keeps the historical
	// descriptor-only behaviour, and packnegtest remains
	// the gate for pack-derived cases). When supplied, a
	// non-confirmed verdict or a known non-confirming
	// rule (binding downgrade, shared baseline, ...)
	// refuses generation: a negative test pinning an
	// unproven hole would fail by design (lane AY
	// 2026-12-24). Unknown free-text rules bind nothing.
	Verdict string
	Rule    string
}

// Options tunes the generated suite as a whole.
type Options struct {
	// PackageName is the Go package clause of the generated
	// test file. Default DefaultPackageName. It must be a
	// valid, non-keyword Go identifier.
	PackageName string
	// BaseURLEnv names the env var the generated suite reads
	// the target base URL (scheme + host, e.g.
	// https://staging.example.com) from. Default
	// DefaultBaseURLEnv.
	BaseURLEnv string
	// UnauthenticatedStatuses are the statuses an
	// unauthenticated request must return, for cases without
	// their own override. Restricted to 401/403/404.
	// Default [401 403 404].
	UnauthenticatedStatuses []int
}

// Case is one validated, normalised regression case: a Finding
// with defaults applied, derived names resolved and the {id}
// placeholder substituted. Cases are sorted deterministically.
type Case struct {
	ID                      string
	TestName                string // Go subtest name (== ID)
	Method                  string
	URLTemplate             string
	ObjectID                string
	Path                    string // URLTemplate with {id} resolved
	Owner                   string
	Attacker                string
	OwnerTokenEnv           string
	AttackerTokenEnv        string
	CanaryEnv               string
	EnforcedStatuses        []int
	UnauthenticatedStatuses []int
	OwnerStatuses           []int
	RequestBody             string
	ContentType             string
}

// Suite is the generated regression suite: the normalised
// cases plus the three artefacts, ready to write to
// GoTestFilename, ShellFilename and ManifestFilename.
type Suite struct {
	PackageName string
	BaseURLEnv  string
	Cases       []Case
	GoTest      string
	ShellScript string
	Manifest    string
}

var (
	identityRE    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	idRE          = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	objectIDRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	envNameRE     = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)
	packageRE     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	contentTypeRE = regexp.MustCompile(`^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+$`)
)

var allowedMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "HEAD": true, "OPTIONS": true,
}

var goKeywords = map[string]bool{
	"break": true, "case": true, "chan": true, "const": true,
	"continue": true, "default": true, "defer": true,
	"else": true, "fallthrough": true, "for": true,
	"func": true, "go": true, "goto": true, "if": true,
	"import": true, "interface": true, "map": true,
	"package": true, "range": true, "return": true,
	"select": true, "struct": true, "switch": true,
	"type": true, "var": true,
}

// Generate validates findings, normalises them into sorted
// cases and renders the Go test file, shell script and JSON
// manifest. Any invalid descriptor is an error naming the
// offending case; nothing is silently dropped, because a
// silently dropped case is a regression test that does not
// exist while everyone believes it does.
func Generate(findings []Finding, opts Options) (Suite, error) {
	if len(findings) == 0 {
		return Suite{}, fmt.Errorf("negtest: no findings: a negative authorization suite with zero cases would pass vacuously")
	}
	if len(findings) > maxFindings {
		return Suite{}, fmt.Errorf("negtest: %d findings exceeds the %d-case limit", len(findings), maxFindings)
	}
	// Before any validator that quotes its input: a
	// secret-shaped descriptor value is refused with the
	// value withheld (wave3A 2026-12-22).
	if err := checkDescriptorSecrets(findings, opts); err != nil {
		return Suite{}, err
	}

	pkg := strings.TrimSpace(opts.PackageName)
	if pkg == "" {
		pkg = DefaultPackageName
	}
	if !packageRE.MatchString(pkg) || goKeywords[pkg] {
		return Suite{}, fmt.Errorf("negtest: package name %q is not a valid non-keyword Go identifier", opts.PackageName)
	}
	baseEnv := strings.TrimSpace(opts.BaseURLEnv)
	if baseEnv == "" {
		baseEnv = DefaultBaseURLEnv
	}
	if !envNameRE.MatchString(baseEnv) {
		return Suite{}, fmt.Errorf("negtest: base URL env var %q is not a valid environment variable name", opts.BaseURLEnv)
	}
	if dangerousEnvName(baseEnv) {
		return Suite{}, fmt.Errorf("negtest: base URL env var %q is a reserved execution-affecting name; choose a suite-specific name", baseEnv)
	}
	unauthDefault, err := statusSet(opts.UnauthenticatedStatuses, []int{401, 403, 404}, enforcedStatus, "options unauthenticated statuses")
	if err != nil {
		return Suite{}, err
	}

	cases := make([]Case, 0, len(findings))
	for i, f := range findings {
		c, err := normalize(f, unauthDefault)
		if err != nil {
			return Suite{}, fmt.Errorf("negtest: finding %d: %w", i, err)
		}
		cases = append(cases, c)
	}

	// Deterministic order regardless of input order, so the
	// artefacts diff cleanly in review when a finding is
	// added.
	sort.Slice(cases, func(i, j int) bool {
		a, b := cases[i], cases[j]
		// Destructive cases run last (lane G 2026-12-23):
		// a DELETE case sharing a seeded object with a
		// read/write case would otherwise destroy the
		// seed before those cases run and fail (or,
		// worse, vacuously pass) them.
		if da, db := a.Method == "DELETE", b.Method == "DELETE"; da != db {
			return db
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.URLTemplate != b.URLTemplate {
			return a.URLTemplate < b.URLTemplate
		}
		if a.ObjectID != b.ObjectID {
			return a.ObjectID < b.ObjectID
		}
		if a.Owner != b.Owner {
			return a.Owner < b.Owner
		}
		if a.Attacker != b.Attacker {
			return a.Attacker < b.Attacker
		}
		// Total order (review 2026-12-27): body and
		// every remaining identity field break ties,
		// else artefacts depend on input order.
		if a.RequestBody != b.RequestBody {
			return a.RequestBody < b.RequestBody
		}
		if a.ContentType != b.ContentType {
			return a.ContentType < b.ContentType
		}
		if a.CanaryEnv != b.CanaryEnv {
			return a.CanaryEnv < b.CanaryEnv
		}
		if a.OwnerTokenEnv != b.OwnerTokenEnv {
			return a.OwnerTokenEnv < b.OwnerTokenEnv
		}
		if a.AttackerTokenEnv != b.AttackerTokenEnv {
			return a.AttackerTokenEnv < b.AttackerTokenEnv
		}
		join := func(xs []int) string {
			parts := make([]string, len(xs))
			for i, x := range xs {
				parts[i] = strconv.Itoa(x)
			}
			return strings.Join(parts, ",")
		}
		if x, y := join(a.EnforcedStatuses), join(b.EnforcedStatuses); x != y {
			return x < y
		}
		if x, y := join(a.UnauthenticatedStatuses), join(b.UnauthenticatedStatuses); x != y {
			return x < y
		}
		if x, y := join(a.OwnerStatuses), join(b.OwnerStatuses); x != y {
			return x < y
		}
		return a.ID < b.ID
	})

	if err := checkDuplicates(cases); err != nil {
		return Suite{}, err
	}
	assignIDs(cases)
	if err := checkEnvCollisions(cases, baseEnv); err != nil {
		return Suite{}, err
	}

	suite := Suite{PackageName: pkg, BaseURLEnv: baseEnv, Cases: cases}
	goTest, err := renderGoTest(suite)
	if err != nil {
		return Suite{}, err
	}
	suite.GoTest = goTest
	suite.ShellScript = renderShell(suite)
	manifest, err := renderManifest(suite)
	if err != nil {
		return Suite{}, err
	}
	suite.Manifest = manifest
	return suite, nil
}

// foldRuleDisguise canonicalises lookalike spellings of
// an oracle rule name before the non-confirming check:
// every rune that is not a letter or digit becomes a
// plain separator, so punctuation, Unicode spaces/dashes
// and zero-width / bidi format characters between the
// words of a known rule name cannot disguise it. Without
// it "shared/baseline" or "shared\u200bbaseline"
// generated a suite for a downgraded finding (wave3 lane
// P 2026-12-25; NormalizeRuleName folds only - . space
// tab), and the first fold still let "shared+baseline",
// "shared—baseline" and "(shared_baseline)" through
// (wave4 lane U). Letters and digits pass through
// untouched — fullwidth and Cyrillic/Greek lookalikes
// included — so NormalizeRuleName's own folding still
// applies, and free-text prose keeps its extra words and
// binds nothing: only a spelling whose whole word
// sequence is a known rule name matches.
func foldRuleDisguise(rule string) string {
	return strings.Map(func(r rune) rune {
		// Combining marks only modify the letter they
		// ride on, and enclosed letters display as the
		// letter NormalizeRuleName folds them to: both
		// must reach it intact (review 2026-12-26:
		// separator-folding them first split
		// "access_refuse\u0301d" and erased the enclosed
		// letter of "ⓐccess_refused", generating a suite
		// for a downgraded finding).
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			return -1
		}
		if isInvisibleRune(r) {
			return ' '
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) ||
			isEnclosedLetter(r) {
			return r
		}
		// A separator, not a deletion: dropping it
		// would join "cache\u200bleak" into the
		// unknown "cacheleak" instead of cache_leak.
		return ' '
	}, rule)
}

// isEnclosedLetter reports whether r is an enclosed or
// decorated letter spelling proofcontract folds to the
// ASCII letter it displays (circled, parenthesised,
// squared, regional-indicator forms).
func isEnclosedLetter(r rune) bool {
	switch {
	case r >= '\u249c' && r <= '\u24e9':
		return true
	case r >= '\U0001f130' && r <= '\U0001f189':
		return true
	case r >= '\U0001f1e6' && r <= '\U0001f1ff':
		return true
	}
	return false
}

// isInvisibleRune reports whether r renders as nothing:
// format characters (zero-width space/joiner, soft hyphen,
// bidi controls, BOM, tag characters) and the invisible
// specials.
func isInvisibleRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) ||
		(r >= '\ufff0' && r <= '\ufff8') || r == '\u180e' ||
		// Blank fillers render with no glyph but are
		// letters/symbols by category, not Cf: Hangul
		// fillers and the braille blank (review
		// 2026-12-28 second pass).
		r == '\u115f' || r == '\u1160' || r == '\u3164' ||
		r == '\uffa0' || r == '\u2800'
}

// foldRuleDisguiseDroppingInvisible is foldRuleDisguise
// with invisible runes dropped instead of separator-folded:
// the other reading of a disguised name. Between words an
// invisible rune stands where a separator belongs
// ("shared\u200bbaseline"); inside a word it stands for
// nothing ("acce\u200bss_refused" reads access_refused).
// Separator-folding alone split the second spelling into
// an unknown name, generating a suite for a downgraded
// finding (review 2026-12-28). Visible punctuation still
// folds to a separator in both readings, so free-text
// prose binds nothing.
func foldRuleDisguiseDroppingInvisible(s string) string {
	return strings.Map(func(r rune) rune {
		if isInvisibleRune(r) {
			return -1
		}
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			return -1
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) ||
			isEnclosedLetter(r) {
			return r
		}
		return ' '
	}, s)
}

// normalisedRule is the canonical form the non-confirming
// guard compares against. Both readings of an invisible
// rune are tried (separator and dropped); a name that
// reads as a known rule under either binds, with a
// non-confirming reading winning over a confirming one.
// An unknown name returns the separator reading, as
// before.
func normalisedRule(s string) string {
	sep := proofcontract.NormalizeRuleName(foldRuleDisguise(s))
	dropped := proofcontract.NormalizeRuleName(
		foldRuleDisguiseDroppingInvisible(s))
	if dropped == sep {
		return sep
	}
	known := func(name string) bool {
		return proofcontract.IsConfirmingRule(name) ||
			proofcontract.IsNonConfirmingRule(name)
	}
	if proofcontract.IsNonConfirmingRule(dropped) &&
		!proofcontract.IsNonConfirmingRule(sep) {
		return dropped
	}
	if known(sep) {
		return sep
	}
	if known(dropped) {
		return dropped
	}
	return sep
}

func normalize(f Finding, unauthDefault []int) (Case, error) {
	c := Case{
		ID:          strings.TrimSpace(f.ID),
		Method:      strings.ToUpper(strings.TrimSpace(f.Method)),
		URLTemplate: strings.TrimSpace(f.URLTemplate),
		ObjectID:    strings.TrimSpace(f.ObjectID),
		Owner:       strings.TrimSpace(f.Owner),
		Attacker:    strings.TrimSpace(f.Attacker),
		CanaryEnv:   strings.TrimSpace(f.CanaryEnv),
		RequestBody: f.RequestBody,
		ContentType: strings.TrimSpace(f.ContentType),
	}
	if verdict := strings.ToLower(strings.TrimSpace(f.Verdict)); verdict != "" &&
		verdict != proofcontract.VerdictConfirmed {
		return Case{}, fmt.Errorf("verdict is not confirmed: only confirmed findings belong in a negative authorization suite")
	}
	if rule := normalisedRule(f.Rule); rule != "" &&
		proofcontract.IsNonConfirmingRule(rule) {
		return Case{}, fmt.Errorf("oracle rule %s does not confirm a finding: only confirmed findings belong in a negative authorization suite", rule)
	}
	if c.ID != "" && !idRE.MatchString(c.ID) {
		return Case{}, fmt.Errorf("id %q must match [a-z0-9][a-z0-9-]*", f.ID)
	}
	if !allowedMethods[c.Method] {
		return Case{}, fmt.Errorf("method %q is not one of GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS", f.Method)
	}
	if err := validateTemplate(c.URLTemplate); err != nil {
		return Case{}, err
	}
	hasID := strings.Contains(c.URLTemplate, "{id}")
	switch {
	case hasID && c.ObjectID == "":
		return Case{}, fmt.Errorf("url template %q has {id} but no object id was given", c.URLTemplate)
	case !hasID && c.ObjectID != "":
		return Case{}, fmt.Errorf("object id %q given but url template %q has no {id} placeholder", c.ObjectID, c.URLTemplate)
	case hasID && !objectIDRE.MatchString(c.ObjectID):
		return Case{}, fmt.Errorf("object id %q must match [A-Za-z0-9][A-Za-z0-9._~-]* (no slashes, query or escapes)", f.ObjectID)
	}
	c.Path = strings.Replace(c.URLTemplate, "{id}", c.ObjectID, 1)

	for _, who := range []struct{ role, name string }{
		{"owner", c.Owner}, {"attacker", c.Attacker},
	} {
		if !identityRE.MatchString(who.name) {
			return Case{}, fmt.Errorf("%s identity %q must match [A-Za-z][A-Za-z0-9_-]*", who.role, who.name)
		}
	}
	if c.Owner == c.Attacker {
		return Case{}, fmt.Errorf("owner and attacker are both %q: a cross-identity check needs two distinct identities", c.Owner)
	}
	c.OwnerTokenEnv = tokenEnvPrefix + envSuffix(c.Owner)
	c.AttackerTokenEnv = tokenEnvPrefix + envSuffix(c.Attacker)
	if c.OwnerTokenEnv == c.AttackerTokenEnv {
		return Case{}, fmt.Errorf("owner %q and attacker %q map to the same token env var %s", c.Owner, c.Attacker, c.OwnerTokenEnv)
	}
	if c.CanaryEnv != "" && !envNameRE.MatchString(c.CanaryEnv) {
		return Case{}, fmt.Errorf("canary env var %q is not a valid environment variable name", f.CanaryEnv)
	}
	if dangerousEnvName(c.CanaryEnv) {
		return Case{}, fmt.Errorf("canary env var %q is a reserved execution-affecting name; choose a suite-specific name", c.CanaryEnv)
	}

	var err error
	if c.EnforcedStatuses, err = statusSet(f.EnforcedStatuses, []int{403, 404}, crossIdentityStatus, "enforced statuses (403/404 only: 401 means the attacker credential was rejected, not that authorization was enforced)"); err != nil {
		return Case{}, err
	}
	if c.UnauthenticatedStatuses, err = statusSet(f.UnauthenticatedStatuses, unauthDefault, enforcedStatus, "unauthenticated statuses"); err != nil {
		return Case{}, err
	}
	if c.OwnerStatuses, err = statusSet(f.OwnerStatuses, []int{200}, ownerStatus, "owner statuses"); err != nil {
		return Case{}, err
	}

	if len(c.RequestBody) > maxBodyBytes {
		return Case{}, fmt.Errorf("request body is %d bytes, over the %d-byte limit", len(c.RequestBody), maxBodyBytes)
	}
	if strings.ContainsRune(c.RequestBody, '\x00') {
		return Case{}, fmt.Errorf("request body contains a NUL byte")
	}
	// The three artefacts must describe the same body:
	// invalid UTF-8 survives Go %q and shell quoting
	// byte-for-byte, but JSON manifest rendering
	// silently replaces it, so the manifest would audit
	// a different request than the suites send (review
	// 2026-12-29).
	if !utf8.ValidString(c.RequestBody) {
		return Case{}, fmt.Errorf("request body is not valid UTF-8: the JSON manifest cannot carry it byte-for-byte, so the artefacts would diverge")
	}
	if c.ContentType == "" && c.RequestBody != "" {
		c.ContentType = "application/json"
	}
	if c.ContentType != "" && !contentTypeRE.MatchString(c.ContentType) {
		return Case{}, fmt.Errorf("content type %q must be a bare type/subtype with no parameters", f.ContentType)
	}
	return c, nil
}

// validateTemplate accepts only a bare, well-formed path. The
// restrictions are the injection defence for the one field
// that is spliced into three generated languages: no scheme
// or host (the base URL comes from the environment), no query
// or fragment, no whitespace, controls, backslashes or quotes,
// no dot segments, no empty segments, no placeholder other
// than a single {id}, and percent-escapes must be well-formed
// hex.
func validateTemplate(t string) error {
	if t == "" {
		return fmt.Errorf("url template is empty")
	}
	if len(t) > 512 {
		return fmt.Errorf("url template is %d bytes, over the 512-byte limit", len(t))
	}
	if !strings.HasPrefix(t, "/") || strings.HasPrefix(t, "//") {
		return fmt.Errorf("url template %q must be a path starting with a single / (no scheme or host; the base URL comes from the environment)", t)
	}
	if n := strings.Count(t, "{id}"); n > 1 {
		return fmt.Errorf("url template %q has %d {id} placeholders, at most one is allowed", t, n)
	}
	rest := strings.Replace(t, "{id}", "", 1)
	if strings.ContainsAny(rest, "{}") {
		return fmt.Errorf("url template %q contains a placeholder other than {id}", t)
	}
	for i := 0; i < len(t); i++ {
		ch := t[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		case strings.ContainsRune("/-._~!$&'()*+,;=:@{}", rune(ch)):
		case ch == '%':
			if i+2 >= len(t) || !isHex(t[i+1]) || !isHex(t[i+2]) {
				return fmt.Errorf("url template %q has a malformed percent-escape at byte %d", t, i)
			}
			// Encoded dot/slash/backslash would smuggle a
			// dot segment or extra path segment past the
			// segment checks below once a proxy or
			// framework decodes it (review 2026-12-22):
			// "/api/%2e%2e/admin" is a ".." segment in
			// disguise. The {id} placeholder is where a
			// variable segment belongs.
			esc := strings.ToLower(t[i+1 : i+3])
			if esc == "2e" || esc == "2f" || esc == "5c" {
				return fmt.Errorf("url template %q contains a percent-encoded dot, slash or backslash (%%%s), which can smuggle a path segment", t, esc)
			}
			// Wave3A 2026-12-22: the same smuggling class
			// one layer out — encoded ?/#//; turn into a
			// query, fragment or matrix params after a
			// decoding proxy, encoded controls (NUL, CRLF,
			// ESC) into log/header injection, %252e-style
			// double encoding into a dot segment after a
			// second decode, and overlong UTF-8 (%c0%ae,
			// %c0%af, %c1%9c) into ./\ in lenient decoders.
			// None belongs in a reviewed template; the
			// variable segment is {id}.
			decoded := hexVal(t[i+1])<<4 | hexVal(t[i+2])
			if decoded < 0x20 || decoded == 0x7f ||
				esc == "3f" || esc == "23" || esc == "3b" {
				return fmt.Errorf("url template %q contains a percent-encoded control, ?, # or ; (%%%s), which can smuggle a query, fragment or matrix parameter", t, esc)
			}
			rest := strings.ToLower(t[i+3:])
			if esc == "25" && (strings.HasPrefix(rest, "2e") ||
				strings.HasPrefix(rest, "2f") ||
				strings.HasPrefix(rest, "5c")) {
				return fmt.Errorf("url template %q contains a double-encoded dot, slash or backslash, which can smuggle a path segment", t)
			}
			if (esc == "c0" && (strings.HasPrefix(rest, "%ae") ||
				strings.HasPrefix(rest, "%af"))) ||
				(esc == "c1" && strings.HasPrefix(rest, "%9c")) {
				return fmt.Errorf("url template %q contains an overlong UTF-8 encoding of a dot, slash or backslash, which can smuggle a path segment", t)
			}
			i += 2
		default:
			return fmt.Errorf("url template %q contains forbidden character %q (no query, fragment, whitespace, quotes or backslashes)", t, rune(ch))
		}
	}
	segs := strings.Split(t, "/")
	for i, seg := range segs[1:] {
		// A single trailing slash is legitimate (some APIs
		// route on it); an empty segment anywhere else means
		// "//", which proxies and frameworks normalise
		// inconsistently.
		if seg == "" && i != len(segs)-2 {
			return fmt.Errorf("url template %q contains an empty path segment (//)", t)
		}
		if seg == "." || seg == ".." {
			return fmt.Errorf("url template %q contains a %q path segment", t, seg)
		}
		// Matrix-param disguise (wave3A 2026-12-22):
		// frameworks that strip ;params route "..;x" as
		// the ".." segment the check above refused.
		if head, _, found := strings.Cut(seg, ";"); found &&
			(head == "." || head == "..") {
			return fmt.Errorf("url template %q contains a %q path segment with matrix parameters", t, head)
		}
	}
	return nil
}

func isHex(ch byte) bool {
	return ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f' || ch >= 'A' && ch <= 'F'
}

func hexVal(ch byte) int {
	switch {
	case ch >= '0' && ch <= '9':
		return int(ch - '0')
	case ch >= 'a' && ch <= 'f':
		return int(ch-'a') + 10
	default:
		return int(ch-'A') + 10
	}
}

func enforcedStatus(s int) bool { return s == 401 || s == 403 || s == 404 }

// crossIdentityStatus is the enforced set for the
// authenticated cross-identity leg: 403/404 only. A 401
// there proves authentication failed, not that
// authorization held (lane G 2026-12-23).
func crossIdentityStatus(s int) bool { return s == 403 || s == 404 }
func ownerStatus(s int) bool         { return s >= 200 && s <= 299 }

// statusSet validates, de-duplicates and sorts a status list,
// applying def when the operator supplied none. The input
// slice is never mutated.
func statusSet(in, def []int, ok func(int) bool, what string) ([]int, error) {
	if len(in) == 0 {
		return append([]int(nil), def...), nil
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(in))
	for _, s := range in {
		if !ok(s) {
			return nil, fmt.Errorf("%s: status %d is not allowed here", what, s)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Ints(out)
	return out, nil
}

// checkDuplicates rejects exact duplicate cases, duplicate
// explicit IDs, and identity names that collide once folded
// into token env var names ("alice-b" vs "alice_b" would read
// the same token and silently test one identity against
// itself).
func checkDuplicates(cases []Case) error {
	seenCase := map[string]bool{}
	seenID := map[string]bool{}
	envIdentity := map[string]string{}
	for _, c := range cases {
		// Body/content-type/canary/statuses are part of
		// case identity (lane G 2026-12-23): two GraphQL
		// operations on POST /graphql differ only in
		// body and are distinct regression cases, not
		// duplicates. An exact re-supply still collides.
		key := strings.Join([]string{c.Method, c.URLTemplate, c.ObjectID, c.Owner, c.Attacker,
			c.RequestBody, c.ContentType, c.CanaryEnv,
			fmt.Sprint(c.EnforcedStatuses), fmt.Sprint(c.UnauthenticatedStatuses),
			fmt.Sprint(c.OwnerStatuses)}, "\x00")
		if seenCase[key] {
			return fmt.Errorf("negtest: duplicate case %s %s (owner %q, attacker %q)", c.Method, c.URLTemplate, c.Owner, c.Attacker)
		}
		seenCase[key] = true
		if c.ID != "" {
			if seenID[c.ID] {
				return fmt.Errorf("negtest: duplicate finding id %q", c.ID)
			}
			seenID[c.ID] = true
		}
		for _, pair := range [][2]string{
			{c.OwnerTokenEnv, c.Owner},
			{c.AttackerTokenEnv, c.Attacker},
		} {
			if prev, ok := envIdentity[pair[0]]; ok && prev != pair[1] {
				return fmt.Errorf("negtest: identities %q and %q both map to token env var %s", prev, pair[1], pair[0])
			}
			envIdentity[pair[0]] = pair[1]
		}
	}
	return nil
}

// assignIDs fills in derived IDs (and the default canary env
// var) after sorting, suffixing collisions deterministically
// (-2, -3, ...) so subtest names stay unique and stable.
func assignIDs(cases []Case) {
	used := map[string]bool{}
	for _, c := range cases {
		if c.ID != "" {
			used[c.ID] = true
		}
	}
	for i := range cases {
		if cases[i].ID == "" {
			base := deriveID(cases[i])
			id := base
			for n := 2; used[id]; n++ {
				id = fmt.Sprintf("%s-%d", base, n)
			}
			cases[i].ID = id
			used[id] = true
		}
		cases[i].TestName = cases[i].ID
		if cases[i].CanaryEnv == "" {
			cases[i].CanaryEnv = canaryEnvPrefix + envSuffix(cases[i].ID)
		}
	}
}

// deriveID builds a slug like "get-api-v1-orders-id" from the
// method and template. The template is already validated, so
// only [a-z0-9-] can survive the fold.
func deriveID(c Case) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(c.Method))
	for _, seg := range strings.Split(c.URLTemplate, "/") {
		if seg == "" {
			continue
		}
		var s strings.Builder
		lastDash := false
		for _, r := range strings.ToLower(seg) {
			switch {
			case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
				s.WriteRune(r)
				lastDash = false
			default:
				if s.Len() > 0 && !lastDash {
					s.WriteByte('-')
					lastDash = true
				}
			}
		}
		slug := strings.Trim(s.String(), "-")
		if slug != "" {
			b.WriteByte('-')
			b.WriteString(slug)
		}
	}
	id := b.String()
	if len(id) > 64 {
		id = strings.Trim(id[:64], "-")
	}
	return id
}

// envSuffix folds an identity name or case ID into an
// environment-variable suffix: upper case, every non
// alphanumeric byte becomes an underscore.
func envSuffix(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}
