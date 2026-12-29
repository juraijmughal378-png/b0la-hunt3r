// Package bolataxonomy classifies a confirmed access-control
// finding into an operational family: the shape of the broken
// check, which is what decides where the fix belongs and how a
// report should group findings.
//
// The motivation is the 2026-12-22 research note on
// arXiv:2605.25865 (Kaur, 2026), which classified confirmed
// HackerOne IDOR / improper-access-control disclosures and
// found action-level BOLA — unauthorised state-changing actions
// on another user's object — at 41.7% of confirmed cases,
// direct-object access co-dominant with it, vertical
// (function-level) cases at 11.9%, and GraphQL Global IDs a
// systematic source of cross-identity object access. A report
// that only says "BOLA" hides which of those shapes a client
// actually has, and each shape has a different fix.
//
// Honest labelling: the families below are B0LA-HUNT3R's own
// operational taxonomy, informed by that paper's findings. They
// are NOT the paper's exact six families, the percentages above
// are the paper's corpus numbers (not a claim about any target
// this tool runs against), and nothing here re-derives or
// re-validates the paper's classification. Where our families
// and the paper's overlap (action-level, direct-object,
// vertical) the names are deliberately kept close so a reader
// can map between them; nested-object, batch-element,
// graphql-global-id and unauthenticated-object are our splits,
// made because each points at a different line of code to fix.
//
// Classification is a labelling step over a finding the
// deterministic oracle has already confirmed; it never creates
// a finding. A descriptor marked SharedByDesign is therefore
// not forced into a family: shared access is intended access,
// so it comes back unclassified and downgraded, with the
// reason stated, instead of inflating a family count.
//
// Precedence is deterministic and total. When several families
// could claim one descriptor, the first matching rule wins:
//
//  1. Invalid descriptor (missing/unknown field) ->
//     unclassified, with every problem listed. Bad data is
//     never masked by a later rule.
//  2. SharedByDesign -> unclassified, downgraded. Intended
//     sharing outranks every family.
//  3. PrivilegeDirection unauthenticated ->
//     unauthenticated-object. No identity at all is the
//     widest boundary crossed, whatever the location/action.
//  4. PrivilegeDirection vertical -> vertical-function. A
//     lower-privilege identity reaching a higher-privilege
//     function is a function-level check failure even when an
//     object ID is also present.
//  5. IdentifierLocation graphql-global-id ->
//     graphql-global-id. The fix belongs in the node/global-ID
//     resolver, even for a state-changing mutation.
//  6. IdentifierLocation batch -> batch-element. The fix is
//     per-element authorisation inside the batch loop, even
//     for a batch delete.
//  7. IdentifierLocation nested -> nested-object. The parent
//     was checked and the child was not; that split is the
//     fix site, even for a nested write.
//  8. ActionKind write/delete/custom-action ->
//     action-level. A state-changing action on another
//     identity's directly named object.
//  9. Anything else valid (a read of a directly named object
//     via path/query/body/header/graphql-arg) ->
//     direct-object.
//
// This package is pure and offline: no network, no traffic,
// inputs never mutated, deterministic output ordering, and
// every exported struct is JSON-marshalable for report packs.
package bolataxonomy

import (
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Operational families. FamilyUnclassified is not a family: it
// is the honest result for an invalid descriptor or for
// shared-by-design access, always with reasons attached.
const (
	FamilyDirectObject          = "direct-object"
	FamilyActionLevel           = "action-level"
	FamilyGraphQLGlobalID       = "graphql-global-id"
	FamilyNestedObject          = "nested-object"
	FamilyBatchElement          = "batch-element"
	FamilyVerticalFunction      = "vertical-function"
	FamilyUnauthenticatedObject = "unauthenticated-object"
	FamilyUnclassified          = "unclassified"
)

// Identifier locations: where the object identifier the
// attacker controlled was carried.
const (
	LocationPath            = "path"
	LocationQuery           = "query"
	LocationBody            = "body"
	LocationHeader          = "header"
	LocationGraphQLArg      = "graphql-arg"
	LocationGraphQLGlobalID = "graphql-global-id"
	LocationNested          = "nested"
	LocationBatch           = "batch"
)

// Action kinds: what the confirmed access did to the object.
const (
	ActionRead         = "read"
	ActionWrite        = "write"
	ActionDelete       = "delete"
	ActionCustomAction = "custom-action"
)

// Privilege directions: which boundary the access crossed.
const (
	DirectionHorizontal      = "horizontal"
	DirectionVertical        = "vertical"
	DirectionUnauthenticated = "unauthenticated"
)

// Severity hints. A hint only: real severity depends on the
// data and the deployment, which this package cannot see.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
	SeverityUnknown  = "unknown"
)

// Reason codes attached to a Classification, stable strings a
// report can switch on without parsing the human reasons.
const (
	ReasonInvalidDescriptor = "invalid-descriptor"
	ReasonSharedByDesign    = "shared-by-design"
	// ReasonSharedNotDowngraded marks a shared-by-design flag
	// on an invalid descriptor: precedence rule 1 wins, so the
	// finding is unclassified at unknown severity, explicitly
	// not info-downgraded on bad data.
	ReasonSharedNotDowngraded = "shared-by-design-not-downgraded"
	// ReasonNonConfirmingRule marks a descriptor whose
	// supplied oracle rule decides against a finding
	// (binding downgrade, shared baseline, refusal), or
	// whose supplied verdict is not confirmed: not a
	// confirmed finding, so no family (lane AY
	// 2026-12-24).
	ReasonNonConfirmingRule = "non-confirming-rule"
	ReasonActionDerived     = "action-derived-from-method"
	ReasonMethodActionClash = "method-action-mismatch"
	ReasonPrecedence        = "precedence"
)

// familyOrder is the fixed reporting order for summaries:
// widest boundary first, unclassified always last. It is also
// the deterministic tie-break order for percentage rounding.
var familyOrder = []string{
	FamilyUnauthenticatedObject,
	FamilyVerticalFunction,
	FamilyGraphQLGlobalID,
	FamilyBatchElement,
	FamilyNestedObject,
	FamilyActionLevel,
	FamilyDirectObject,
	FamilyUnclassified,
}

// Families returns every family name (including unclassified)
// in fixed reporting order. The slice is a fresh copy.
func Families() []string {
	out := make([]string, len(familyOrder))
	copy(out, familyOrder)
	return out
}

// Descriptor is one confirmed finding, reduced to the fields
// classification needs. Path carries the route template for
// REST ("/api/documents/{id}") or the operation name/field for
// GraphQL ("node", "Mutation.deleteDocument").
//
// ActionKind may be left empty when Method is set: it is then
// derived from the verb (GET/HEAD/OPTIONS read, DELETE delete,
// POST/PUT/PATCH write) — except that a GraphQL operation
// type named in Path ("Query.document", "Mutation.x") outranks
// the transport verb, since GraphQL queries and mutations
// both ride POST. An explicit ActionKind always wins
// over the derivation; a clash is noted, never silently resolved the
// other way. IdentifierLocation may be empty only for a
// vertical finding, where the failure is the function itself
// and no object need be named.
type Descriptor struct {
	Method             string `json:"method"`
	Path               string `json:"path"`
	IdentifierLocation string `json:"identifier_location"`
	ActionKind         string `json:"action_kind"`
	PrivilegeDirection string `json:"privilege_direction"`
	SharedByDesign     bool   `json:"shared_by_design"`
	// Verdict and Rule are the oracle verdict/rule that
	// confirmed the finding, when the caller records
	// them (optional; absent keeps the historical
	// descriptor-only behaviour). When supplied, a
	// non-confirmed verdict or a known non-confirming
	// rule (binding downgrade, shared baseline, ...)
	// makes the descriptor unclassified and downgraded:
	// classification must not mint a family for access
	// the oracle refused to confirm (lane AY
	// 2026-12-24). Unknown free-text rules bind nothing.
	Verdict string `json:"verdict,omitempty"`
	Rule    string `json:"rule,omitempty"`
}

// Classification is the result for one Descriptor. The
// normalised fields show exactly what was classified (after
// case/underscore folding and any action derivation), so a
// report never has to guess how a spelling variant landed.
type Classification struct {
	Descriptor         Descriptor `json:"descriptor"`
	Family             string     `json:"family"`
	SeverityHint       string     `json:"severity_hint"`
	FixRecommendation  string     `json:"fix_recommendation"`
	IdentifierLocation string     `json:"identifier_location"`
	ActionKind         string     `json:"action_kind"`
	PrivilegeDirection string     `json:"privilege_direction"`
	// Downgraded is true for shared-by-design access and
	// for a supplied non-confirming verdict/rule: real or
	// unproven access that belongs in no BOLA family. The
	// reason codes say which.
	Downgraded  bool     `json:"downgraded"`
	ReasonCodes []string `json:"reason_codes"`
	Reasons     []string `json:"reasons"`
}

// fixByFamily is the per-family fix guidance. Each text names
// the check that was missing and where it belongs, because
// that is the point of splitting families at all.
var fixByFamily = map[string]string{
	FamilyDirectObject: "Authorise the named object against the caller's identity on every read: " +
		"scope the lookup by owner/tenant (or check ownership after loading) and return the same " +
		"response for another identity's object as for a missing one, so existence is not leaked.",
	FamilyActionLevel: "Re-check ownership inside the state-changing handler, not only on the read " +
		"path: a route can be safe on GET and broken on PUT/PATCH/DELETE or a sub-action. Scope the " +
		"mutation by owner/tenant and verify the change from the owner's account in tests.",
	FamilyGraphQLGlobalID: "Authorise inside the node/global-ID resolver: decode the type and local " +
		"ID, then apply the same per-object ownership check as the equivalent REST route for every " +
		"type the resolver can return, including nodes(ids:) batches.",
	FamilyNestedObject: "Check the child object as well as the parent: authorising the parent in the " +
		"path does not authorise a nested child named under it. Scope the child lookup by its parent " +
		"and by the caller's identity, and reject a child that belongs to a different parent.",
	FamilyBatchElement: "Authorise every element of the batch individually: a batch endpoint must " +
		"apply the single-object ownership check per element and refuse (or omit) elements the caller " +
		"does not own, never authorising the batch as a whole from its first element or its caller.",
	FamilyVerticalFunction: "Enforce the function's required privilege server-side on the endpoint " +
		"itself, independent of any object ID: a lower-privilege identity must be refused before the " +
		"handler runs, and hiding the function in the UI is not a check.",
	FamilyUnauthenticatedObject: "Require authentication before the object is loaded, then apply the " +
		"same ownership check as for an authenticated caller: an object reachable with no identity " +
		"must be deliberately public, documented as such, and free of private data.",
	FamilyUnclassified: "No family fix applies until the finding is classified: supply the missing " +
		"descriptor fields, or, for shared-by-design access, confirm the sharing scope is intended " +
		"and documented and that no private data rides along with the shared object.",
}

// FixFor returns the fix recommendation for a family name
// (case/underscore variants accepted). The second result is
// false for a name this taxonomy does not know.
func FixFor(family string) (string, bool) {
	fix, ok := fixByFamily[normalise(family)]
	return fix, ok
}

// normalise folds a spelling variant to canonical form:
// trimmed, lower-cased, underscores and spaces become hyphens,
// repeated hyphens collapse. It never invents a value: an
// unknown word stays unknown and is reported as such.
// Built once: normalise runs per descriptor field
// per classification (wave 4C benchmarks).
var normaliseReplacer = strings.NewReplacer("_", "-", " ", "-", "\t", "-")

func normalise(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = normaliseReplacer.Replace(s)
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	return strings.Trim(s, "-")
}

// foldRuleDisguise canonicalises separator spellings of
// an oracle rule name (or a reason code) before a guard
// check: every rune that is not a letter or digit becomes
// a plain separator, so punctuation, Unicode
// spaces/dashes and zero-width / bidi format characters
// between the words cannot disguise a known name.
// Letters and digits pass through untouched — fullwidth
// and Cyrillic/Greek lookalikes included — so
// proofcontract.NormalizeRuleName's own folding still
// applies, and free-text prose keeps its extra words and
// binds nothing. Without it a downgraded finding whose
// rule was spelled "shared/baseline" or
// "shared—baseline" minted a family at medium severity,
// and a disguised shared reason code inflated a summary
// (wave4 lane U 2026-12-25; negtest has carried the same
// fold since wave3 lane P).
func foldRuleDisguise(s string) string {
	return strings.Map(func(r rune) rune {
		// Combining marks only modify the letter they
		// ride on, and enclosed letters display as the
		// letter proofcontract folds them to: both must
		// reach NormalizeRuleName intact (review
		// 2026-12-26: separator-folding them first split
		// "access_refuse\u0301d" and erased the enclosed
		// letter of "ⓐccess_refused", so a downgraded
		// finding minted a family).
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
	}, s)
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
// specials. Such a rune inside a word is not a separator a
// reader sees; it is nothing at all.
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
// an unknown name, so a downgraded finding minted a family
// (review 2026-12-28). Visible punctuation still folds to
// a separator in both readings, so free-text prose keeps
// its extra words and binds nothing.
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

// normalisedRule is the canonical form guard checks
// compare against: disguise-folded, then normalised by
// proofcontract (case, fullwidth, lookalikes, separator
// runs to single underscores). Both readings of an
// invisible rune are tried (separator and dropped); a
// name that reads as a known rule or reason code under
// either binds, with a non-confirming reading winning
// over a confirming one. An unknown name returns the
// separator reading, as before.
func normalisedRule(s string) string {
	sep := proofcontract.NormalizeRuleName(foldRuleDisguise(s))
	dropped := proofcontract.NormalizeRuleName(
		foldRuleDisguiseDroppingInvisible(s))
	if dropped == sep {
		return sep
	}
	known := func(name string) bool {
		if proofcontract.IsConfirmingRule(name) ||
			proofcontract.IsNonConfirmingRule(name) {
			return true
		}
		switch name {
		case "shared_by_design", "shared_by_design_not_downgraded",
			"invalid_descriptor", "non_confirming_rule",
			"action_derived_from_method", "method_action_mismatch",
			"precedence":
			return true
		}
		return false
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

var knownLocations = map[string]bool{
	LocationPath: true, LocationQuery: true, LocationBody: true,
	LocationHeader: true, LocationGraphQLArg: true,
	LocationGraphQLGlobalID: true, LocationNested: true,
	LocationBatch: true,
}

var knownActions = map[string]bool{
	ActionRead: true, ActionWrite: true,
	ActionDelete: true, ActionCustomAction: true,
}

var knownDirections = map[string]bool{
	DirectionHorizontal: true, DirectionVertical: true,
	DirectionUnauthenticated: true,
}

// Aliases are spellings other B0LA-HUNT3R modules and reports
// already use for the same concept. Deliberately short: a
// vague word ("graphql", "object") is not aliased, because
// guessing which family it meant would manufacture a label.
var locationAliases = map[string]string{
	"global-id":      LocationGraphQLGlobalID,
	"graphql-global": LocationGraphQLGlobalID,
	// No "graphql" alias: it is ambiguous between an ordinary
	// argument and a global ID, so it stays unknown.
	"nested-object":    LocationNested,
	"batch-element":    LocationBatch,
	"graphql-args":     LocationGraphQLArg,
	"graphql-argument": LocationGraphQLArg,
}

var actionAliases = map[string]string{
	"custom": ActionCustomAction,
	"update": ActionWrite,
	"create": ActionWrite,
}

var directionAliases = map[string]string{
	"anonymous": DirectionUnauthenticated,
	"none":      DirectionUnauthenticated,
	"no-auth":   DirectionUnauthenticated,
}

// deriveAction maps an HTTP verb to an action kind. The
// second result is false for a verb this package will not
// guess at (a custom verb needs an explicit ActionKind).
func deriveAction(method string) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS":
		return ActionRead, true
	case "POST", "PUT", "PATCH":
		return ActionWrite, true
	case "DELETE":
		return ActionDelete, true
	}
	return "", false
}

// deriveGraphQLAction reads the operation type from the
// documented Path convention ("Query.document",
// "Mutation.deleteDocument"). A query/subscription is a
// read and a mutation is state-changing by definition,
// whatever transport verb carried it and wherever the
// identifier was carried: GraphQL runs over POST for
// both, so deriving from the verb alone labelled every
// POST-transported query a write — a read BOLA inflated
// into action-level at high severity (wave4 lane U
// 2026-12-25). The operation-type prefix is the GraphQL
// signal itself, so it decides for nested/batch
// locations too, and it is read through
// proofcontract.FoldIdentityLabel so an invisible or
// fullwidth spelling ("Query\u200b.document") cannot
// disguise it back into a verb derivation (review
// 2026-12-26). The second result is false when the path
// names no operation type ("node", "/api/documents/{id}"),
// leaving the verb to decide as before.
func deriveGraphQLAction(path string, graphqlLocation bool) (string, bool) {
	trimmed := strings.TrimSpace(path)
	// The documented separator is "."; a descriptor
	// whose location already proves GraphQL may spell
	// it "Query:document", "Query/document" or
	// "Query document" (review 2026-12-29). Without a
	// GraphQL location those spellings stay REST paths.
	separators := "."
	if graphqlLocation {
		separators = ".:/ \t"
	}
	i := strings.IndexAny(trimmed, separators)
	if i < 0 {
		return "", false
	}
	op := trimmed[:i]
	switch strings.Trim(proofcontract.FoldIdentityLabel(op), "_") {
	case "query", "subscription":
		return ActionRead, true
	case "mutation":
		return ActionWrite, true
	}
	return "", false
}

// deriveEffectiveAction is the action a descriptor with
// no explicit ActionKind derives: the GraphQL operation
// type when the path names one, else the HTTP verb. The
// source names which signal decided, for the reason
// string, so a report never claims a verb derivation
// that did not happen.
func deriveEffectiveAction(d Descriptor) (action, source string, ok bool) {
	location := normalise(d.IdentifierLocation)
	if alias, isAlias := locationAliases[location]; isAlias {
		location = alias
	}
	graphqlLocation := location == LocationGraphQLArg ||
		location == LocationGraphQLGlobalID
	if action, ok := deriveGraphQLAction(d.Path, graphqlLocation); ok {
		return action, "GraphQL operation type in path " +
			quote(d.Path), true
	}
	// A GraphQL location with no operation type named:
	// POST (or any write verb) is transport, not an
	// action — queries and mutations both ride it, so
	// deriving a write inflated a possible read into
	// action-level at high severity, and noting a clash
	// against an explicit read was false (review
	// 2026-12-29). Only a read transport verb derives.
	if graphqlLocation {
		switch strings.ToUpper(strings.TrimSpace(d.Method)) {
		case "GET", "HEAD", "OPTIONS":
		default:
			return "", "", false
		}
	}
	if action, ok := deriveAction(d.Method); ok {
		return action, "method " +
			strings.ToUpper(strings.TrimSpace(d.Method)), true
	}
	return "", "", false
}

func isStateChanging(action string) bool {
	return action == ActionWrite || action == ActionDelete ||
		action == ActionCustomAction
}

// severityHint grades by boundary crossed first, then by
// whether the access changed state. Reads of another
// identity's object are medium as a hint (the data decides
// the real grade); state-changing access is high; crossing
// with no identity, or up a privilege level, while changing
// state is critical.
func severityHint(family, action string) string {
	switch family {
	case FamilyUnauthenticatedObject, FamilyVerticalFunction:
		if isStateChanging(action) {
			return SeverityCritical
		}
		return SeverityHigh
	case FamilyGraphQLGlobalID, FamilyBatchElement,
		FamilyNestedObject, FamilyActionLevel:
		if isStateChanging(action) {
			return SeverityHigh
		}
		return SeverityMedium
	case FamilyDirectObject:
		return SeverityMedium
	}
	return SeverityUnknown
}

// Classify labels one confirmed finding descriptor. It never
// mutates its input (Descriptor is taken by value and echoed
// back exactly as supplied) and its result is deterministic
// for a given descriptor.
func Classify(d Descriptor) Classification {
	out := Classification{
		Descriptor:  d,
		Family:      FamilyUnclassified,
		ReasonCodes: []string{},
		Reasons:     []string{},
	}

	location := normalise(d.IdentifierLocation)
	if alias, ok := locationAliases[location]; ok {
		location = alias
	}
	action := normalise(d.ActionKind)
	if alias, ok := actionAliases[action]; ok {
		action = alias
	}
	direction := normalise(d.PrivilegeDirection)
	if alias, ok := directionAliases[direction]; ok {
		direction = alias
	}
	out.IdentifierLocation = location
	out.PrivilegeDirection = direction

	// Rule 1: validate everything, collecting every problem
	// in fixed field order, so one pass fixes the descriptor.
	var problems []string
	if strings.TrimSpace(d.Path) == "" {
		problems = append(problems, "path/operation is empty")
	}
	if direction == "" {
		problems = append(problems, "privilege direction is empty")
	} else if !knownDirections[direction] {
		problems = append(problems,
			"unknown privilege direction "+quote(d.PrivilegeDirection))
	}
	if location == "" {
		// A vertical failure is the function itself; no
		// object need be named. Every other direction is
		// about an object, so its location is required.
		if direction != DirectionVertical {
			problems = append(problems, "identifier location is empty")
		}
	} else if !knownLocations[location] {
		problems = append(problems,
			"unknown identifier location "+quote(d.IdentifierLocation))
	}
	derived := false
	derivedSource := ""
	if action == "" {
		if derivedAction, source, ok := deriveEffectiveAction(d); ok {
			action = derivedAction
			derived = true
			derivedSource = source
		} else if strings.TrimSpace(d.Method) == "" {
			problems = append(problems,
				"action kind is empty and no method was given to derive it from")
		} else if location == LocationGraphQLArg ||
			location == LocationGraphQLGlobalID {
			problems = append(problems,
				"action kind is empty and method "+quote(d.Method)+
					" is GraphQL transport, not an action: name the "+
					"operation type in path (Query./Mutation.) or set action_kind")
		} else {
			problems = append(problems,
				"action kind is empty and method "+quote(d.Method)+
					" does not derive one")
		}
	} else if !knownActions[action] {
		problems = append(problems,
			"unknown action kind "+quote(d.ActionKind))
	}
	out.ActionKind = action

	if len(problems) > 0 {
		out.SeverityHint = SeverityUnknown
		out.FixRecommendation = fixByFamily[FamilyUnclassified]
		out.ReasonCodes = append(out.ReasonCodes, ReasonInvalidDescriptor)
		for _, p := range problems {
			out.Reasons = append(out.Reasons, "unclassified: "+p)
		}
		if d.SharedByDesign {
			// The flag must not vanish silently, and must not
			// downgrade either: bad data is never info-graded.
			out.ReasonCodes = append(out.ReasonCodes, ReasonSharedNotDowngraded)
			out.Reasons = append(out.Reasons,
				"unclassified: shared by design flag present but the "+
					"descriptor is invalid, so not downgraded; fix the "+
					"descriptor fields above to classify it")
		}
		return out
	}

	if derived {
		out.ReasonCodes = append(out.ReasonCodes, ReasonActionDerived)
		out.Reasons = append(out.Reasons,
			"action kind "+action+" derived from "+derivedSource)
	} else if derivedAction, source, ok := deriveEffectiveAction(d); ok &&
		derivedAction != action {
		// Explicit action wins; the clash is on the record.
		out.ReasonCodes = append(out.ReasonCodes, ReasonMethodActionClash)
		out.Reasons = append(out.Reasons,
			"explicit action kind "+action+" disagrees with "+source+
				" ("+derivedAction+"); explicit action kind used")
	}

	// Rule 1b: a supplied verdict/rule that does not
	// confirm is not a confirmed finding, whatever the
	// descriptor shape says.
	if verdict := strings.ToLower(strings.TrimSpace(d.Verdict)); verdict != "" &&
		verdict != proofcontract.VerdictConfirmed {
		out.Downgraded = true
		out.SeverityHint = SeverityInfo
		out.FixRecommendation = fixByFamily[FamilyUnclassified]
		out.ReasonCodes = append(out.ReasonCodes, ReasonNonConfirmingRule)
		out.Reasons = append(out.Reasons,
			"unclassified: supplied verdict is not confirmed, so this is "+
				"not a confirmed finding and belongs in no family")
		return out
	}
	if rule := normalisedRule(d.Rule); rule != "" &&
		proofcontract.IsNonConfirmingRule(rule) {
		out.Downgraded = true
		out.SeverityHint = SeverityInfo
		out.FixRecommendation = fixByFamily[FamilyUnclassified]
		out.ReasonCodes = append(out.ReasonCodes, ReasonNonConfirmingRule)
		out.Reasons = append(out.Reasons,
			"unclassified: oracle rule "+rule+" does not confirm a "+
				"finding, so this belongs in no family")
		return out
	}

	// Rule 2: intended sharing is not a BOLA family.
	if d.SharedByDesign {
		out.Downgraded = true
		out.SeverityHint = SeverityInfo
		out.FixRecommendation = fixByFamily[FamilyUnclassified]
		out.ReasonCodes = append(out.ReasonCodes, ReasonSharedByDesign)
		out.Reasons = append(out.Reasons,
			"unclassified: shared by design, so the access is intended "+
				"sharing rather than a broken check; downgraded, not counted "+
				"in any family")
		return out
	}

	// Rules 3-9, in precedence order. Each reason names the
	// rule that fired and, where a later rule also matched,
	// what it outranked, so a precedence conflict is visible
	// in the report instead of silently decided.
	switch {
	case direction == DirectionUnauthenticated:
		out.Family = FamilyUnauthenticatedObject
		out.Reasons = append(out.Reasons,
			"unauthenticated-object: access crossed with no identity, "+
				"which outranks location "+location+" and action "+action)
	case direction == DirectionVertical:
		out.Family = FamilyVerticalFunction
		out.Reasons = append(out.Reasons,
			"vertical-function: a lower-privilege identity reached a "+
				"higher-privilege function, which outranks location "+
				locationOrNone(location)+" and action "+action)
	case location == LocationGraphQLGlobalID:
		out.Family = FamilyGraphQLGlobalID
		out.Reasons = append(out.Reasons,
			"graphql-global-id: the object was named by a GraphQL global "+
				"ID, so the resolver is the fix site, outranking action "+action)
	case location == LocationBatch:
		out.Family = FamilyBatchElement
		out.Reasons = append(out.Reasons,
			"batch-element: the object was one element of a batch, so "+
				"per-element authorisation is the fix site, outranking action "+action)
	case location == LocationNested:
		out.Family = FamilyNestedObject
		out.Reasons = append(out.Reasons,
			"nested-object: the object was nested under a parent, so the "+
				"unchecked child is the fix site, outranking action "+action)
	case isStateChanging(action):
		out.Family = FamilyActionLevel
		out.Reasons = append(out.Reasons,
			"action-level: a state-changing "+action+" on another "+
				"identity's directly named object ("+location+")")
	default:
		out.Family = FamilyDirectObject
		out.Reasons = append(out.Reasons,
			"direct-object: a read of another identity's directly named "+
				"object ("+location+")")
	}
	out.ReasonCodes = append(out.ReasonCodes, ReasonPrecedence)
	out.SeverityHint = severityHint(out.Family, action)
	out.FixRecommendation = fixByFamily[out.Family]
	return out
}

func locationOrNone(location string) string {
	if location == "" {
		return "(none named)"
	}
	return location
}

// quote renders a supplied field value for a reason string,
// bounded so an adversarial megabyte value cannot bloat a
// report. The descriptor echo keeps the original untouched.
//
// Truncation is by rune and the result goes through
// strconv.Quote (review 2026-12-22): byte truncation could
// split a multi-byte rune into invalid UTF-8, and raw
// interpolation let a crafted value containing a quote,
// newline or terminal escape break out of the quoted span
// into report/log lines.
func quote(s string) string {
	const max = 64
	t := strings.TrimSpace(s)
	if r := []rune(t); len(r) > max {
		t = string(r[:max]) + "..."
	}
	return strconv.Quote(t)
}

// ClassifyAll classifies each descriptor in input order. The
// input slice is not mutated or reordered.
func ClassifyAll(descriptors []Descriptor) []Classification {
	out := make([]Classification, 0, len(descriptors))
	for _, d := range descriptors {
		out = append(out, Classify(d))
	}
	return out
}

// FamilyCount is one family's slice of a Summary. Percent is
// the share of the summary total (unclassified included in
// the denominator), rounded to one decimal by largest
// remainder so the percentages of a non-empty summary sum to
// exactly 100.0.
type FamilyCount struct {
	Family  string  `json:"family"`
	Count   int     `json:"count"`
	Percent float64 `json:"percent"`
}

// Summary aggregates classifications for a report: how many
// confirmed findings fell in each operational family. Every
// family is present in Families, in fixed reporting order,
// including zero counts, so two summaries diff cleanly.
type Summary struct {
	Total          int           `json:"total"`
	Classified     int           `json:"classified"`
	Unclassified   int           `json:"unclassified"`
	SharedByDesign int           `json:"shared_by_design"`
	Families       []FamilyCount `json:"families"`
}

// Summarize classifies and aggregates descriptors in one call.
func Summarize(descriptors []Descriptor) Summary {
	return SummarizeClassifications(ClassifyAll(descriptors))
}

// SummarizeClassifications aggregates already-computed
// classifications. A classification whose Family this
// taxonomy does not know (hand-built, or from a newer version)
// is counted as unclassified rather than dropped, so the
// total always accounts for every input. A Downgraded
// classification is likewise always counted unclassified,
// whatever Family it carries: Classify only downgrades into
// unclassified, so a downgraded row naming a real family is
// inconsistent input and must not inflate that family's
// count. The same holds for any other guard signal paired
// with a real family — the descriptor's SharedByDesign
// flag, a shared/invalid/non-confirming reason code (any
// spelling variant), a non-confirmed descriptor verdict, or
// a known non-confirming descriptor rule — without the
// Downgraded flag (wave 13B; non-confirming signals added
// wave4 lane U 2026-12-25, when a row carrying
// ReasonNonConfirmingRule beside a family still counted in
// it): Classify never emits that pairing, so the row
// is inconsistent and lands in unclassified rather than
// inflating the family. Summary.SharedByDesign counts
// downgraded rows that are actually shared: a downgrade
// carrying only the non-confirming signal (lane AY) is a
// refused/unproven finding, not intended sharing, and
// must not inflate the shared count (review 2026-12-26);
// a bare legacy downgrade with no signal still counts,
// as before. An invalid shared descriptor is
// unclassified and explicitly not downgraded, and callers
// report those rows separately from the descriptor flag. The
// input slice is not mutated.
func SummarizeClassifications(classifications []Classification) Summary {
	counts := make(map[string]int, len(familyOrder))
	shared := 0
	for _, c := range classifications {
		family := normalise(c.Family)
		if _, ok := fixByFamily[family]; !ok {
			family = FamilyUnclassified
		}
		if c.Downgraded {
			family = FamilyUnclassified
			if countsAsShared(c) {
				shared++
			}
		} else if family != FamilyUnclassified && hasGuardSignal(c) {
			family = FamilyUnclassified
		}
		counts[family]++
	}
	total := len(classifications)
	percents := largestRemainderPercents(counts, total)

	summary := Summary{
		Total:          total,
		Unclassified:   counts[FamilyUnclassified],
		SharedByDesign: shared,
		Families:       make([]FamilyCount, 0, len(familyOrder)),
	}
	summary.Classified = total - summary.Unclassified
	for _, family := range familyOrder {
		summary.Families = append(summary.Families, FamilyCount{
			Family:  family,
			Count:   counts[family],
			Percent: percents[family],
		})
	}
	return summary
}

// countsAsShared reports whether a downgraded row is
// shared-by-design for Summary.SharedByDesign: it
// carries a shared signal, or (legacy hand-built rows) no
// signal at all. A downgrade whose only signal is the
// non-confirming verdict/rule/code is not sharing.
func countsAsShared(c Classification) bool {
	if c.Descriptor.SharedByDesign {
		return true
	}
	for _, code := range c.ReasonCodes {
		if normalisedRule(code) == "shared_by_design" {
			return true
		}
	}
	// Legacy bare downgrade only (review 2026-12-27):
	// any reason code at all means the row was refused
	// for a named reason, not shared by design.
	return len(c.ReasonCodes) == 0 && !hasNonConfirmingSignal(c)
}

// hasNonConfirmingSignal reports whether a classification
// carries the lane-AY non-confirming signal in any of its
// forms: reason code, descriptor verdict, descriptor rule.
func hasNonConfirmingSignal(c Classification) bool {
	if verdict := strings.ToLower(strings.TrimSpace(c.Descriptor.Verdict)); verdict != "" &&
		verdict != proofcontract.VerdictConfirmed {
		return true
	}
	if rule := normalisedRule(c.Descriptor.Rule); rule != "" &&
		proofcontract.IsNonConfirmingRule(rule) {
		return true
	}
	for _, code := range c.ReasonCodes {
		if normalisedRule(code) == "non_confirming_rule" {
			return true
		}
	}
	return false
}

// hasGuardSignal reports whether a classification carries
// a signal that only ever belongs on an unclassified row:
// the descriptor's SharedByDesign flag, a guard reason
// code, a non-confirmed descriptor verdict, or a known
// non-confirming descriptor rule. Classify attaches
// ReasonSharedByDesign and ReasonNonConfirmingRule only to
// downgraded rows and ReasonSharedNotDowngraded /
// ReasonInvalidDescriptor only to invalid ones, all
// unclassified, so any of them beside a real family marks
// inconsistent input (wave 13B; invalid code added review
// 2026-12-23; non-confirming code/verdict/rule added wave4
// lane U 2026-12-25). Codes and rules are compared after
// disguise folding: a case, separator, punctuation or
// zero-width variant of the same signal is the same
// signal, not a way past the guard. The family name above
// is deliberately not folded as strongly — a disguised
// family stays unknown and lands in unclassified, which
// is the fail-safe direction.
func hasGuardSignal(c Classification) bool {
	if c.Descriptor.SharedByDesign {
		return true
	}
	if verdict := strings.ToLower(strings.TrimSpace(c.Descriptor.Verdict)); verdict != "" &&
		verdict != proofcontract.VerdictConfirmed {
		return true
	}
	if rule := normalisedRule(c.Descriptor.Rule); rule != "" &&
		proofcontract.IsNonConfirmingRule(rule) {
		return true
	}
	for _, code := range c.ReasonCodes {
		switch normalisedRule(code) {
		case "shared_by_design", "shared_by_design_not_downgraded",
			"invalid_descriptor", "non_confirming_rule":
			return true
		}
	}
	return false
}

// largestRemainderPercents returns one-decimal percentages
// that sum to exactly 100.0 for a non-empty total: floor each
// share to a tenth, then hand the remaining tenths to the
// largest fractional remainders, ties broken by reporting
// order. Naive per-family rounding can sum to 99.9 or 100.1,
// which reads as an arithmetic error in a client report.
func largestRemainderPercents(counts map[string]int, total int) map[string]float64 {
	percents := make(map[string]float64, len(familyOrder))
	if total <= 0 {
		for _, family := range familyOrder {
			percents[family] = 0
		}
		return percents
	}
	type remainder struct {
		family string
		frac   float64
		order  int
	}
	tenths := make(map[string]int, len(familyOrder))
	remainders := make([]remainder, 0, len(familyOrder))
	assigned := 0
	for i, family := range familyOrder {
		exactTenths := float64(counts[family]) * 1000 / float64(total)
		floor := int(exactTenths)
		tenths[family] = floor
		assigned += floor
		remainders = append(remainders, remainder{
			family: family, frac: exactTenths - float64(floor), order: i,
		})
	}
	sort.SliceStable(remainders, func(i, j int) bool {
		if remainders[i].frac != remainders[j].frac {
			return remainders[i].frac > remainders[j].frac
		}
		return remainders[i].order < remainders[j].order
	})
	for i := 0; assigned < 1000 && i < len(remainders); i++ {
		tenths[remainders[i].family]++
		assigned++
	}
	for _, family := range familyOrder {
		percents[family] = float64(tenths[family]) / 10
	}
	return percents
}
