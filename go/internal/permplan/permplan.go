// Package permplan is a spec-driven role-pair permutation
// planner: given the operations a specification declares
// (coverage.SpecOperations), the provisioned identity labels
// with their privilege levels, and the known object-ID
// locations per operation, it emits the deterministic,
// sorted set of (owner, accessed-as) pairs a cross-identity
// run should attempt — before any traffic exists.
//
// Why: Autorize-style tools only test endpoints a human
// clicked, so coverage is bounded by the crawl. Spec-driven
// generators (the Praetorian Hadrian axis) instead derive
// attacker/victim permutations from the spec plus roles, so
// every declared operation is accounted for: either it
// carries an object reference and gets every ordered
// identity pair, or it is listed explicitly as
// untestable-by-swap with the reason. Nothing is silently
// dropped — unknown-privilege identities, skipped pairs
// (self-baselines, declared sharing, an anonymous "owner"),
// duplicate routes, invalid operations and orphan
// object-ref declarations all appear in the accounting.
//
// A plan row is NEVER a finding. This package is pure
// planning: it sends no traffic, holds no credentials
// (identity inputs are labels and privilege levels only —
// there is no field a token could be stored in, and the
// JSON parser rejects credential-shaped fields), and its
// expectation column is a hypothesis about policy, not a
// verdict. Only the deterministic oracle, on observed
// responses with canary proof, confirms anything.
//
// Determinism: output is sorted canonically (path, method,
// owner, accessed-as) and identical for any input order.
// Sizes are bounded with clear errors instead of partial
// plans: a truncated permutation set would silently weaken
// coverage, which is exactly the failure this package
// exists to prevent.
package permplan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// foldLabel is the duplicate/matching form of an identity
// label: the same fold every downstream surface applies
// (permcoverage/permdiff/permtrend/oracle/bfla), so a pair
// planned here as cross-identity is never one identity
// respelled — accents, combining marks and fullwidth
// spellings included (review 2026-12-29 lane BI). The
// JSON-key fold in parse.go stays separate: struct-field
// matching is a different domain.
func foldLabel(s string) string {
	return proofcontract.FoldIdentityLabel(s)
}

// Notice is stamped on every plan. Planning only.
const Notice = "planning only: no traffic sent; a plan row is not a finding and proves nothing about the target"

// Access classes, by method (with destructive-action
// segments reclassed for safety — see classify).
const (
	ClassRead   = "read"   // QUERY, GET, HEAD
	ClassWrite  = "write"  // POST, PUT, PATCH
	ClassDelete = "delete" // DELETE, or a delete-action segment
)

// Pair relations between owner and accessed-as privilege.
const (
	RelationEqual   = "equal_privilege"         // horizontal BOLA surface
	RelationLower   = "lower_privilege_access"  // accessed-as below owner: vertical + horizontal
	RelationHigher  = "higher_privilege_access" // accessed-as above owner: often legitimate (admin)
	RelationUnknown = "unknown_privilege"       // at least one level undeclared
)

// Expectation is the planning hypothesis for a pair. It is
// never a verdict: policy, sharing and object sensitivity
// decide, and only observed behaviour confirms.
const (
	ExpectDenied  = "expected_denied"
	ExpectAllowed = "expected_allowed_or_policy_dependent"
	ExpectUnknown = "unknown"
)

// Object-ref locations.
const (
	LocationPath            = "path"
	LocationQuery           = "query"
	LocationHeader          = "header"
	LocationBody            = "body"
	LocationGraphQLVariable = "graphql_variable"
	LocationCookie          = "cookie" // cookie NAME only, never a value
)

// Skip / untestable reasons. Stable strings: reports and
// tests key on them.
const (
	ReasonNoObjectRef       = "no_object_reference"
	ReasonOptions           = "options_no_object_access"
	ReasonUnsupportedMethod = "unsupported_method"
	ReasonInvalidOperation  = "invalid_operation"
	ReasonDuplicateRoute    = "duplicate_route"
	ReasonSelfPair          = "self_pair_baseline"
	ReasonSharedBaseline    = "shared_baseline"
	ReasonAnonymousOwner    = "anonymous_cannot_own_canary"
	ReasonOrphanRef         = "object_ref_for_unknown_operation"
	ReasonSharedNoMatch     = "shared_declaration_matches_no_operation"
)

// Bounds. A plan that would exceed them is an error, never
// a silently truncated plan.
const (
	MaxOperations = 10000
	MaxIdentities = 64
	MaxObjectRefs = 50000
	// DefaultMaxRows bounds emitted cross-identity rows.
	// 200k rows is far beyond a hand-reviewed matrix; a
	// bigger permutation set needs a deliberate raise via
	// Options.MaxRows, with the cost stated up front.
	DefaultMaxRows = 200000
	// MaxRowsCap bounds even a deliberate MaxRows raise:
	// a JSON request naming a huge bound must not be able
	// to force an unbounded row allocation.
	MaxRowsCap = 1000000

	maxLabelRunes  = 128
	maxSharedRules = 4096
	maxExclude     = 4096
	maxRefsPerOp   = 64
	maxPathBytes   = 8192
	maxNameRunes   = 128
	maxPrivilege   = 10000
	// maxInferredNameRunes bounds a path-template
	// parameter name copied into every row as a ref.
	maxInferredNameRunes = 1024
	privAnonymous        = 0
	privUser             = 10
	privAdmin            = 100
)

// Level returns a known privilege level for Identity.
// Higher is more privileged. The conventional anchors are
// anonymous 0, user 10, admin 100 (see IdentityFromRole);
// any consistent scale works because only ordering is used.
func Level(n int) *int { return &n }

// Identity is one provisioned test account as the planner
// may know it: a label and a privilege level. There is
// deliberately no credential field — auth material never
// enters planning, so it can never leak into a plan.
type Identity struct {
	Label string `json:"label"`
	// Privilege is nil when the level is undeclared. An
	// unknown-privilege identity still gets rows (hiding
	// it would hide coverage) but they are flagged
	// RelationUnknown and the label is listed in
	// Plan.UnknownPrivilege.
	Privilege *int `json:"privilege,omitempty"`
	// Role optionally declares models.RoleAdmin /
	// RoleUser / RoleAnonymous. It supplies the privilege
	// anchor when Privilege is nil and marks anonymity.
	Role string `json:"role,omitempty"`
	// Anonymous marks the unauthenticated identity. It is
	// a valid accessed-as (unauthenticated-access check)
	// but cannot own a canary object.
	Anonymous bool `json:"anonymous,omitempty"`
}

// IdentityFromModel converts a models.Identity, discarding
// its auth material. Privilege derives only from an
// explicitly declared role; undeclared stays unknown
// (models.EffectiveRole's user default is a display
// default, and inventing a level here would fabricate
// equal/lower/higher relations).
func IdentityFromModel(m models.Identity) Identity {
	id := Identity{Label: m.Label}
	if models.ValidRole(m.Role) {
		id.Role = m.Role
	}
	return id
}

// ObjectRef is one known object-ID location on an
// operation: where the identifier rides (path template
// parameter, query parameter, header name, JSON body field
// path, GraphQL variable, cookie name) and its name. Names
// only — never an actual object ID value, so a plan can be
// shared without carrying target data.
type ObjectRef struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	Location string `json:"location"`
	Name     string `json:"name"`
}

// Sharing declares that objects reached through an
// operation are legitimately shared by Owner with the
// SharedWith identities (mirrors planlint's shared_with):
// those pairs are skipped as shared_baseline, because a
// sharee's legitimate access is indistinguishable from
// BOLA by response alone. Method/Path empty means every
// READ-class operation for that owner: a sharee who may
// read may not write or delete, so an unscoped declaration
// never skips a mutating pair — scope the declaration to
// the operation to skip those. A scoped declaration that
// matches no testable operation is stated in Skipped,
// not silent. Duplicate declarations collapse to one.
type Sharing struct {
	Method     string   `json:"method,omitempty"`
	Path       string   `json:"path,omitempty"`
	Owner      string   `json:"owner"`
	SharedWith []string `json:"shared_with"`
}

// Options tune Build. The zero value is the default plan:
// path-template parameters are inferred as object refs
// (minus a small non-object stoplist), DefaultMaxRows.
type Options struct {
	// NoPathInference disables inferring object refs from
	// path-template parameters; only explicit ObjectRefs
	// then make an operation testable.
	NoPathInference bool `json:"no_path_inference,omitempty"`
	// ExcludeParamNames names path parameters that are
	// not object references for this target (in addition
	// to the built-in stoplist), case-insensitive.
	ExcludeParamNames []string `json:"exclude_param_names,omitempty"`
	// MaxRows bounds emitted rows; 0 means DefaultMaxRows.
	// Exceeding it is an error stating the would-be count.
	MaxRows int `json:"max_rows,omitempty"`
	// Shared declares legitimate sharing (see Sharing).
	Shared []Sharing `json:"shared,omitempty"`
}

// Request is the whole planner input, as parsed from JSON
// by ParseRequest or built directly.
type Request struct {
	Operations []models.Operation `json:"operations"`
	Identities []Identity         `json:"identities"`
	ObjectRefs []ObjectRef        `json:"object_refs,omitempty"`
	Options    Options            `json:"options,omitempty"`
}

// Ref is an object-ID location resolved onto a plan row.
type Ref struct {
	Location string `json:"location"`
	Name     string `json:"name"`
	// Inferred is true when the ref came from path-template
	// inference rather than an explicit declaration, so a
	// reviewer can tell declared ground truth from a
	// heuristic.
	Inferred bool `json:"inferred,omitempty"`
}

// Row is one planned cross-identity attempt: Owner's
// object, accessed as AccessedAs, through one operation.
// It is a work item, never a finding.
type Row struct {
	// ID is a stable content hash of the row's canonical
	// tuple, so the same pair keeps its ID when unrelated
	// operations or identities are added.
	ID            string `json:"id"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	OperationID   string `json:"operation_id,omitempty"`
	Owner         string `json:"owner"`
	AccessedAs    string `json:"accessed_as"`
	OwnerLevel    *int   `json:"owner_privilege,omitempty"`
	AccessedLevel *int   `json:"accessed_as_privilege,omitempty"`
	Relation      string `json:"relation"`
	Expectation   string `json:"expectation"`
	Class         string `json:"class"` // ClassRead / ClassWrite / ClassDelete
	// ClassReason states any reclassing (e.g. a GET on a
	// delete-action segment planned as delete). Empty
	// when the method alone decided the class.
	ClassReason string `json:"class_reason,omitempty"`
	ObjectRefs  []Ref  `json:"object_refs"`
	// AuthzMatrixKind maps the row onto the authz-matrix
	// plan format (planlint): read rows are "read"
	// checks; write and delete rows are "write" checks
	// (delete is a write check whose write_method is
	// DELETE, or a markerless-delete check).
	AuthzMatrixKind string `json:"authz_matrix_kind"`
	// RequiresRestore: write/delete rows mutate the
	// owner's object if they succeed, so the run needs a
	// restore/re-plant leg or the row is candidate-only.
	RequiresRestore bool `json:"requires_restore,omitempty"`
	// Priority orders execution (higher first): delete
	// before write before read, lower-privilege and
	// anonymous access before equal, unknown before
	// higher-privilege. Tier buckets it P1..P4. Rows
	// themselves stay in canonical sorted order for
	// diffing; use ByPriority for execution order.
	Priority int      `json:"priority"`
	Tier     string   `json:"tier"`
	Notes    []string `json:"notes,omitempty"`
}

// Untestable is an operation no identity swap can test,
// stated rather than hidden.
type Untestable struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	OperationID string `json:"operation_id,omitempty"`
	Reason      string `json:"reason"`
	Detail      string `json:"detail"`
}

// Skipped is one ordered pair (or duplicate operation)
// deliberately not planned as a row, with the reason.
type Skipped struct {
	Method     string `json:"method,omitempty"`
	Path       string `json:"path,omitempty"`
	Owner      string `json:"owner,omitempty"`
	AccessedAs string `json:"accessed_as,omitempty"`
	Reason     string `json:"reason"`
	Detail     string `json:"detail"`
}

// Summary is the plan's accounting. Invariant (checked by
// Verify): for testable operations, Rows + pair-skips
// (shared/anonymous-owner) + Baselines ==
// TestableOperations * identities^2, because every ordered
// pair including self is accounted exactly once.
type Summary struct {
	Operations         int            `json:"operations"`
	TestableOperations int            `json:"testable_operations"`
	Untestable         int            `json:"untestable_operations"`
	DuplicateRoutes    int            `json:"duplicate_routes"`
	InvalidOperations  int            `json:"invalid_operations"`
	Identities         int            `json:"identities"`
	UnknownPrivilege   int            `json:"unknown_privilege_identities"`
	Rows               int            `json:"rows"`
	Baselines          int            `json:"baseline_self_pairs"`
	SkippedPairs       int            `json:"skipped_pairs"`
	OrphanObjectRefs   int            `json:"orphan_object_refs"`
	ByClass            map[string]int `json:"by_class"`
	ByRelation         map[string]int `json:"by_relation"`
	ByTier             map[string]int `json:"by_tier"`
}

// Plan is the planner output.
type Plan struct {
	Notice           string       `json:"notice"`
	Rows             []Row        `json:"rows"`
	Untestable       []Untestable `json:"untestable"`
	UnknownPrivilege []string     `json:"unknown_privilege"`
	Skipped          []Skipped    `json:"skipped"`
	OrphanObjectRefs []ObjectRef  `json:"orphan_object_refs,omitempty"`
	Summary          Summary      `json:"summary"`
}

// Build plans with default options.
func Build(operations []models.Operation, identities []Identity, refs []ObjectRef) (Plan, error) {
	return BuildRequest(Request{Operations: operations, Identities: identities, ObjectRefs: refs})
}

// resolvedIdentity is an identity after validation and
// privilege resolution.
type resolvedIdentity struct {
	label     string
	level     *int
	anonymous bool
}

type resolvedOp struct {
	method      string // normalised upper-case
	path        string // normalised template
	signature   string // routeSignature(path), cached
	operationID string
	class       string
	classReason string
	refs        []Ref
	nonObject   []string // inferred params judged non-object
}

// BuildRequest validates the request and emits the plan.
// Any bound or validation failure is an error with no
// partial plan. Error messages never echo label, path or
// name values that failed validation (they may be pasted
// credential material); indexes and counts only.
func BuildRequest(req Request) (Plan, error) {
	if len(req.Operations) > MaxOperations {
		return Plan{}, fmt.Errorf("permplan: %d operations exceeds the %d bound", len(req.Operations), MaxOperations)
	}
	if len(req.Identities) > MaxIdentities {
		return Plan{}, fmt.Errorf("permplan: %d identities exceeds the %d bound", len(req.Identities), MaxIdentities)
	}
	if len(req.ObjectRefs) > MaxObjectRefs {
		return Plan{}, fmt.Errorf("permplan: %d object refs exceeds the %d bound", len(req.ObjectRefs), MaxObjectRefs)
	}
	maxRows := req.Options.MaxRows
	if maxRows < 0 {
		return Plan{}, fmt.Errorf("permplan: max_rows must not be negative")
	}
	if maxRows > MaxRowsCap {
		return Plan{}, fmt.Errorf("permplan: max_rows %d exceeds the %d cap", maxRows, MaxRowsCap)
	}
	if maxRows == 0 {
		maxRows = DefaultMaxRows
	}
	if len(req.Options.Shared) > maxSharedRules {
		return Plan{}, fmt.Errorf("permplan: %d sharing declarations exceeds the %d bound", len(req.Options.Shared), maxSharedRules)
	}
	if len(req.Options.ExcludeParamNames) > maxExclude {
		return Plan{}, fmt.Errorf("permplan: %d exclude_param_names exceeds the %d bound", len(req.Options.ExcludeParamNames), maxExclude)
	}

	identities, unknown, err := resolveIdentities(req.Identities)
	if err != nil {
		return Plan{}, err
	}
	exclude := map[string]bool{}
	for _, name := range req.Options.ExcludeParamNames {
		exclude[normalizeParamName(name)] = true
	}
	shared, err := resolveSharing(req.Options.Shared, identities)
	if err != nil {
		return Plan{}, err
	}
	// Index sharing by (owner, accessed-as) so the pair
	// loop never scans every rule per pair.
	sharedIndex := map[string][]sharingRule{}
	for _, rule := range shared {
		for who := range rule.sharedWith {
			key := rule.owner + "\x00" + who
			sharedIndex[key] = append(sharedIndex[key], rule)
		}
	}

	// Explicit refs, keyed by normalised operation route.
	// A ref whose operation never appears is an orphan:
	// spec drift, stated in the accounting.
	type explicitRef struct {
		ref        Ref
		sourcePath string
	}
	explicit := map[string][]explicitRef{}
	var explicitOrder []ObjectRef // normalised, for orphans
	seenRef := map[string]bool{}
	var normalised []ObjectRef
	for i, ref := range req.ObjectRefs {
		norm, err := normalizeObjectRef(ref)
		if err != nil {
			return Plan{}, fmt.Errorf("permplan: object_refs[%d]: %w", i, err)
		}
		normalised = append(normalised, norm)
	}
	// Canonical order BEFORE dedupe: duplicates differing
	// only in name case or renamed-parameter spelling keep
	// the same spelling for any input order (determinism).
	sort.Slice(normalised, func(i, j int) bool {
		a, b := normalised[i], normalised[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.Location != b.Location {
			return a.Location < b.Location
		}
		if !strings.EqualFold(a.Name, b.Name) {
			return strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}
		return a.Name < b.Name
	})
	for _, norm := range normalised {
		key := routeKey(norm.Method, norm.Path) + "\x00" + norm.Location + "\x00" + strings.ToLower(norm.Name)
		if seenRef[key] {
			continue
		}
		seenRef[key] = true
		explicitOrder = append(explicitOrder, norm)
		rk := routeKey(norm.Method, norm.Path)
		explicit[rk] = append(explicit[rk], explicitRef{ref: Ref{Location: norm.Location, Name: norm.Name}, sourcePath: norm.Path})
	}

	plan := Plan{
		Notice:           Notice,
		Rows:             []Row{},
		Untestable:       []Untestable{},
		UnknownPrivilege: unknown,
		Skipped:          []Skipped{},
	}
	summary := Summary{
		Operations:       len(req.Operations),
		Identities:       len(identities),
		UnknownPrivilege: len(unknown),
		ByClass:          map[string]int{},
		ByRelation:       map[string]int{},
		ByTier:           map[string]int{},
	}

	// Canonicalise operations: validate, dedupe renamed-
	// parameter duplicate routes keeping the deterministic
	// canonical spelling (shortest, then lexicographic —
	// the coverage inventory rule), sort.
	type opCandidate struct {
		op        models.Operation
		method    string
		path      string
		signature string
	}
	var candidates []opCandidate
	for _, raw := range req.Operations {
		method := normalizeMethod(raw.Method)
		path, ok := normalizePath(raw.Path)
		if method == "" || !ok {
			summary.InvalidOperations++
			plan.Untestable = append(plan.Untestable, Untestable{
				Method: method, Path: "<redacted>",
				Reason: ReasonInvalidOperation,
				Detail: "operation has an empty method or a path that is empty, oversized, or carries control/format characters, a query, or a fragment; it is not copied into the plan",
			})
			continue
		}
		candidates = append(candidates, opCandidate{
			op:     models.Operation{Method: method, Path: path, OperationID: sanitizeID(raw.OperationID)},
			method: method, path: path, signature: routeSignature(path),
		})
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.path != b.path {
			return a.path < b.path
		}
		if a.method != b.method {
			return a.method < b.method
		}
		return a.op.OperationID < b.op.OperationID
	})
	byRoute := map[string]int{} // routeKey(method, signature) -> index in ops
	var ops []resolvedOp
	type duplicate struct {
		skippedIndex int
		keptIndex    int
		operationID  string
	}
	var duplicates []duplicate
	for _, cand := range candidates {
		rk := cand.method + "\x00" + cand.signature
		if idx, dup := byRoute[rk]; dup {
			summary.DuplicateRoutes++
			duplicates = append(duplicates, duplicate{
				skippedIndex: len(plan.Skipped), keptIndex: idx,
				operationID: cand.op.OperationID,
			})
			plan.Skipped = append(plan.Skipped, Skipped{
				Method: cand.method, Path: cand.path,
				Reason: ReasonDuplicateRoute,
			})
			// Prefer the canonical spelling in the kept row.
			if preferred(cand.path, cand.op.OperationID, ops[idx].path, ops[idx].operationID) {
				ops[idx].path = cand.path
				ops[idx].operationID = cand.op.OperationID
			}
			continue
		}
		byRoute[rk] = len(ops)
		ops = append(ops, resolvedOp{method: cand.method, path: cand.path, signature: cand.signature, operationID: cand.op.OperationID})
	}
	// Duplicate details are written only now, so they name
	// the FINAL canonical spelling (a later duplicate may
	// have replaced the kept spelling) and any distinct
	// operation_id the collapse would otherwise lose.
	for _, dup := range duplicates {
		kept := ops[dup.keptIndex]
		detail := fmt.Sprintf("same route as %s %s with renamed parameters or spelling variants; planned once under the canonical spelling", kept.method, kept.path)
		if dup.operationID != "" && dup.operationID != kept.operationID {
			detail += fmt.Sprintf("; duplicate operation_id %q is not planned separately", dup.operationID)
		}
		plan.Skipped[dup.skippedIndex].Detail = detail
	}

	// Resolve refs + class per operation; split testable
	// from untestable with reasons.
	var testable []resolvedOp
	for _, op := range ops {
		rk := routeKey(op.method, op.path)
		var refs []Ref
		for _, er := range explicit[rk] {
			ref := er.ref
			if ref.Location == LocationPath {
				// A path ref attaching to a supported
				// operation must name a parameter its own
				// template carries; anything else plans a
				// swap with nowhere to swap. (An orphan
				// ref is stated as accounting instead.)
				if _, _, supported := classify(op.method, op.path); supported {
					found := false
					for _, param := range pathParams(er.sourcePath) {
						if strings.EqualFold(param, ref.Name) {
							found = true
						}
					}
					if !found {
						return Plan{}, fmt.Errorf("permplan: an object_ref path-location name is not a parameter of its path template")
					}
				}
				// The row's template may use a renamed
				// parameter spelling; the ref must name
				// the parameter as the row's path does.
				ref.Name = canonicalParamName(er.sourcePath, ref.Name, op.path)
			}
			if !hasRef(refs, ref.Location, ref.Name) {
				refs = append(refs, ref)
			}
		}
		if !req.Options.NoPathInference {
			for _, param := range pathParams(op.path) {
				// A credential-carrier parameter (e.g.
				// {access_token}) is never an object ref:
				// planning to swap it would plan handling
				// credential material as an object ID.
				if nonObjectParam(param, exclude) || isCredentialName(param) {
					op.nonObject = append(op.nonObject, param)
					continue
				}
				if !hasRef(refs, LocationPath, param) {
					refs = append(refs, Ref{Location: LocationPath, Name: param, Inferred: true})
				}
			}
		}
		if len(refs) > maxRefsPerOp {
			return Plan{}, fmt.Errorf("permplan: an operation carries %d object refs, over the %d bound (refs are copied into every row)", len(refs), maxRefsPerOp)
		}
		sortRefs(refs)
		op.refs = refs
		class, reason, supported := classify(op.method, op.path)
		op.class, op.classReason = class, reason
		switch {
		case op.method == "OPTIONS":
			plan.Untestable = append(plan.Untestable, Untestable{
				Method: op.method, Path: op.path, OperationID: op.operationID,
				Reason: ReasonOptions,
				Detail: "OPTIONS describes the route, it does not access an object; no identity swap can test it",
			})
		case !supported:
			plan.Untestable = append(plan.Untestable, Untestable{
				Method: op.method, Path: op.path, OperationID: op.operationID,
				Reason: ReasonUnsupportedMethod,
				Detail: "method is not QUERY/GET/HEAD/POST/PUT/PATCH/DELETE; its object-access semantics are unknown, so no pair is planned",
			})
		case len(refs) == 0:
			detail := "operation carries no known object reference (no explicit object_ref and no object-like path parameter); an identity swap has nothing to swap — collection/function-level checks are a different plan"
			if len(op.nonObject) > 0 {
				detail = fmt.Sprintf("only non-object path parameter(s) %s and no explicit object_ref; an identity swap has nothing to swap", strings.Join(op.nonObject, ", "))
			}
			if req.Options.NoPathInference {
				detail = "no explicit object_ref declared and path inference is disabled; an identity swap has nothing to swap"
			}
			plan.Untestable = append(plan.Untestable, Untestable{
				Method: op.method, Path: op.path, OperationID: op.operationID,
				Reason: ReasonNoObjectRef, Detail: detail,
			})
		default:
			testable = append(testable, op)
		}
	}
	// Orphan explicit refs: declared for an operation the
	// spec inventory does not contain, or only for an
	// OPTIONS/unsupported-method operation no swap can
	// test — either way the ref attaches to no row and is
	// stated, never silently dropped. (routeKey uses the
	// signature, so renamed-parameter spellings still
	// match their operation.)
	usableRoutes := map[string]bool{}
	for _, op := range ops {
		if _, _, supported := classify(op.method, op.path); supported {
			usableRoutes[routeKey(op.method, op.path)] = true
		}
	}
	for _, ref := range explicitOrder {
		rk := routeKey(ref.Method, ref.Path)
		if !usableRoutes[rk] {
			plan.OrphanObjectRefs = append(plan.OrphanObjectRefs, ref)
		}
	}
	// Scoped sharing declarations matching no operation
	// (a typo'd path would otherwise silently skip
	// nothing): stated in the accounting.
	testableRoutes := map[string]bool{}
	for _, op := range testable {
		testableRoutes[op.method+"\x00"+op.signature] = true
	}
	for _, rule := range shared {
		if rule.path == "" {
			continue
		}
		if !testableRoutes[rule.method+"\x00"+rule.signature] {
			plan.Skipped = append(plan.Skipped, Skipped{
				Method: rule.method, Path: rule.path, Owner: rule.owner,
				Reason: ReasonSharedNoMatch,
				Detail: "sharing declaration matches no testable operation; it skips no pair — check the method/path spelling, or the operation may be untestable by swap",
			})
		}
	}
	sort.Slice(plan.OrphanObjectRefs, func(i, j int) bool {
		return orphanLess(plan.OrphanObjectRefs[i], plan.OrphanObjectRefs[j])
	})
	summary.OrphanObjectRefs = len(plan.OrphanObjectRefs)
	summary.TestableOperations = len(testable)
	summary.Untestable = len(plan.Untestable)

	// Row-count bound, checked before generating anything:
	// the exact would-be count (anonymous-owner and shared
	// skips already deducted) is stated, never truncated.
	n := len(identities)
	if n >= 2 && len(testable) > 0 {
		nonAnonymousOwners := 0
		anonymousByLabel := map[string]bool{}
		for _, id := range identities {
			anonymousByLabel[id.label] = id.anonymous
			if !id.anonymous {
				nonAnonymousOwners++
			}
		}
		wouldBe := len(testable) * nonAnonymousOwners * (n - 1)
		if len(shared) > 0 {
			// Deduct shared skips without scanning every
			// pair: scoped rules resolve through the route
			// index, unscoped rules cover read-class ops.
			routeIndex := map[string]int{}
			var readOps []int
			for i, op := range testable {
				routeIndex[op.method+"\x00"+op.signature] = i
				if op.class == ClassRead {
					readOps = append(readOps, i)
				}
			}
			sharedSkips := map[string]bool{}
			for _, rule := range shared {
				if anonymousByLabel[rule.owner] {
					continue // already excluded from wouldBe
				}
				var matching []int
				if rule.path == "" {
					matching = readOps
				} else if idx, ok := routeIndex[rule.method+"\x00"+rule.signature]; ok {
					matching = []int{idx}
				}
				for _, idx := range matching {
					for who := range rule.sharedWith {
						sharedSkips[fmt.Sprintf("%d\x00%s\x00%s", idx, rule.owner, who)] = true
					}
				}
			}
			wouldBe -= len(sharedSkips)
		}
		if wouldBe > maxRows {
			return Plan{}, fmt.Errorf("permplan: %d testable operations x %d identities would plan %d cross-identity rows, over the %d bound; raise options.max_rows deliberately or narrow the spec/identity set", len(testable), n, wouldBe, maxRows)
		}
	}

	// Emit every ordered pair per testable operation.
	// Identities are already label-sorted; operations are
	// path/method-sorted; rows therefore come out in
	// canonical order regardless of input order.
	for _, op := range testable {
		for _, owner := range identities {
			for _, as := range identities {
				if owner.label == as.label {
					summary.Baselines++
					continue
				}
				if owner.anonymous {
					plan.Skipped = append(plan.Skipped, Skipped{
						Method: op.method, Path: op.path, Owner: owner.label, AccessedAs: as.label,
						Reason: ReasonAnonymousOwner,
						Detail: "the anonymous identity cannot own a canary object; it is planned as accessed-as against real owners instead",
					})
					summary.SkippedPairs++
					continue
				}
				if isShared(sharedIndex, op, owner.label, as.label) {
					plan.Skipped = append(plan.Skipped, Skipped{
						Method: op.method, Path: op.path, Owner: owner.label, AccessedAs: as.label,
						Reason: ReasonSharedBaseline,
						Detail: "declared legitimately shared with the accessed-as identity; a sharee's access is indistinguishable from BOLA by response alone, so the pair is not planned as a test",
					})
					summary.SkippedPairs++
					continue
				}
				plan.Rows = append(plan.Rows, makeRow(op, owner, as))
			}
		}
	}
	// Self-pairs are counted, not listed per operation
	// (they would bury the real skips); one accounting
	// line states the rule. Verify() checks the equation.
	if summary.Baselines > 0 {
		plan.Skipped = append(plan.Skipped, Skipped{
			Reason: ReasonSelfPair,
			Detail: fmt.Sprintf("%d owner==accessed-as pair(s) are the baseline legs every cross-identity row is compared against; counted in summary.baseline_self_pairs, not listed per operation", summary.Baselines),
		})
	}

	sort.Slice(plan.Rows, func(i, j int) bool { return rowLess(plan.Rows[i], plan.Rows[j]) })
	sort.Slice(plan.Untestable, func(i, j int) bool { return untestableLess(plan.Untestable[i], plan.Untestable[j]) })
	sort.Slice(plan.Skipped, func(i, j int) bool { return skippedLess(plan.Skipped[i], plan.Skipped[j]) })

	summary.Rows = len(plan.Rows)
	for _, row := range plan.Rows {
		summary.ByClass[row.Class]++
		summary.ByRelation[row.Relation]++
		summary.ByTier[row.Tier]++
	}
	plan.Summary = summary
	if err := plan.Verify(); err != nil {
		return Plan{}, err
	}
	return plan, nil
}

func makeRow(op resolvedOp, owner, as resolvedIdentity) Row {
	relation, expectation := relate(owner, as)
	priority, tier := priorityOf(op.class, relation, as.anonymous, len(op.refs))
	row := Row{
		Method: op.method, Path: op.path, OperationID: op.operationID,
		Owner: owner.label, AccessedAs: as.label,
		OwnerLevel: copyLevel(owner.level), AccessedLevel: copyLevel(as.level),
		Relation: relation, Expectation: expectation,
		Class: op.class, ClassReason: op.classReason,
		ObjectRefs:      append([]Ref{}, op.refs...),
		AuthzMatrixKind: "write",
		RequiresRestore: op.class != ClassRead,
		Priority:        priority, Tier: tier,
	}
	if op.class == ClassRead {
		row.AuthzMatrixKind = "read"
	}
	if as.anonymous {
		row.Notes = append(row.Notes, "unauthenticated access attempt: success with the owner's canary content is the strongest form of this row")
	}
	if relation == RelationHigher {
		row.Notes = append(row.Notes, "accessed-as outranks owner: access may be legitimate policy; planned so the policy is observed, not assumed")
	}
	if relation == RelationUnknown {
		row.Notes = append(row.Notes, "privilege level undeclared for owner and/or accessed-as: declare levels to separate horizontal from vertical surface")
	}
	if len(op.refs) > 1 {
		row.Notes = append(row.Notes, "multiple object references: swap one at a time (nested parent/child swaps prove different things)")
	}
	if op.class == ClassDelete {
		row.Notes = append(row.Notes, "destructive: needs restore/re-plant or a second fresh object, else a confirmed row stays candidate-only")
	}
	row.ID = rowID(row)
	return row
}

func relate(owner, as resolvedIdentity) (relation, expectation string) {
	if owner.level == nil || as.level == nil {
		// Unauthenticated access to an authenticated
		// owner's canary is expected-denied whatever the
		// owner's undeclared level turns out to be.
		if as.anonymous && !owner.anonymous {
			return RelationUnknown, ExpectDenied
		}
		return RelationUnknown, ExpectUnknown
	}
	switch {
	case *as.level < *owner.level:
		return RelationLower, ExpectDenied
	case *as.level > *owner.level:
		return RelationHigher, ExpectAllowed
	default:
		return RelationEqual, ExpectDenied
	}
}

// priorityOf: destructive and low-privilege first. Scores
// are ordinal planning aids, not risk ratings.
func priorityOf(class, relation string, anonymousAs bool, refCount int) (int, string) {
	score := 0
	switch class {
	case ClassDelete:
		score += 40
	case ClassWrite:
		score += 30
	case ClassRead:
		score += 20
	}
	switch relation {
	case RelationLower:
		score += 30
	case RelationEqual:
		score += 25
	case RelationUnknown:
		// Anonymous accessed-as with an unknown-privilege
		// owner is expected-denied like any unauthenticated
		// attempt; score it as lower-privilege, not unknown.
		if anonymousAs {
			score += 30
		} else {
			score += 15
		}
	case RelationHigher:
		score += 5
	}
	if anonymousAs {
		score += 10
	}
	if refCount > 1 {
		score += 2
	}
	return score, tierOf(score)
}

func tierOf(score int) string {
	switch {
	case score >= 65:
		return "P1"
	case score >= 50:
		return "P2"
	case score >= 35:
		return "P3"
	default:
		return "P4"
	}
}

// ByPriority returns a copy of rows in execution order:
// priority descending, canonical order as tie-break. The
// plan's own Rows stay canonically sorted for diffing.
func ByPriority(rows []Row) []Row {
	out := append([]Row{}, rows...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return rowLess(out[i], out[j])
	})
	return out
}

func untestableLess(a, b Untestable) bool {
	if a.Path != b.Path {
		return a.Path < b.Path
	}
	if a.Method != b.Method {
		return a.Method < b.Method
	}
	return a.Reason < b.Reason
}

func skippedLess(a, b Skipped) bool {
	if a.Path != b.Path {
		return a.Path < b.Path
	}
	if a.Method != b.Method {
		return a.Method < b.Method
	}
	if a.Owner != b.Owner {
		return a.Owner < b.Owner
	}
	if a.AccessedAs != b.AccessedAs {
		return a.AccessedAs < b.AccessedAs
	}
	return a.Reason < b.Reason
}

func orphanLess(a, b ObjectRef) bool {
	if a.Path != b.Path {
		return a.Path < b.Path
	}
	if a.Method != b.Method {
		return a.Method < b.Method
	}
	if a.Location != b.Location {
		return a.Location < b.Location
	}
	return a.Name < b.Name
}

func rowLess(a, b Row) bool {
	if a.Path != b.Path {
		return a.Path < b.Path
	}
	if a.Method != b.Method {
		return a.Method < b.Method
	}
	if a.Owner != b.Owner {
		return a.Owner < b.Owner
	}
	return a.AccessedAs < b.AccessedAs
}

func rowID(row Row) string {
	var refs []string
	for _, r := range row.ObjectRefs {
		refs = append(refs, r.Location+":"+r.Name)
	}
	canonical := strings.Join([]string{row.Method, row.Path, row.Owner, row.AccessedAs, strings.Join(refs, ",")}, "\x00")
	sum := sha256.Sum256([]byte(canonical))
	return "perm-" + hex.EncodeToString(sum[:6])
}

// Verify checks the plan's accounting invariant, row
// ordering, and that every row's derived fields (ID,
// class, relation, expectation, kind, restore flag, tier)
// agree with its own method, path and privilege levels.
// Build runs it before returning; callers who filter or
// merge plans can re-check.
func (p Plan) Verify() error {
	s := p.Summary
	if p.Notice != Notice {
		return fmt.Errorf("permplan: plan notice is not the canonical planning-only notice")
	}
	for _, count := range []int{
		s.Operations, s.TestableOperations, s.Untestable, s.DuplicateRoutes,
		s.InvalidOperations, s.Identities, s.UnknownPrivilege, s.Rows,
		s.Baselines, s.SkippedPairs, s.OrphanObjectRefs,
	} {
		if count < 0 {
			return fmt.Errorf("permplan: summary carries a negative count")
		}
	}
	for _, counts := range []map[string]int{s.ByClass, s.ByRelation, s.ByTier} {
		for _, count := range counts {
			if count < 0 {
				return fmt.Errorf("permplan: summary carries a negative count")
			}
		}
	}
	// The Build bounds are plan invariants (review
	// 2026-12-30): without them the pair equation below
	// can be satisfied by overflowed arithmetic
	// (2^62 testable x 2 identities wraps to 0) or by an
	// inflated summary over an empty plan body.
	if s.Operations > MaxOperations || s.TestableOperations > MaxOperations ||
		s.Identities > MaxIdentities || s.Rows > MaxRowsCap ||
		s.UnknownPrivilege > s.Identities {
		return fmt.Errorf("permplan: summary counts exceed the plan bounds")
	}
	if s.Rows != len(p.Rows) {
		return fmt.Errorf("permplan: summary rows %d != %d rows present", s.Rows, len(p.Rows))
	}
	if s.Untestable != len(p.Untestable) {
		return fmt.Errorf("permplan: summary untestable %d != %d present", s.Untestable, len(p.Untestable))
	}
	if s.UnknownPrivilege != len(p.UnknownPrivilege) {
		return fmt.Errorf("permplan: summary unknown-privilege %d != %d present", s.UnknownPrivilege, len(p.UnknownPrivilege))
	}
	if s.OrphanObjectRefs != len(p.OrphanObjectRefs) {
		return fmt.Errorf("permplan: summary orphan object refs %d != %d present", s.OrphanObjectRefs, len(p.OrphanObjectRefs))
	}
	// Sub-counts recount from the lists they summarise.
	// Reasons come from the closed sets BuildRequest emits
	// (review 2026-12-28): an invented reason is a
	// hand-edited accounting line, not a stated outcome.
	invalid, duplicates := 0, 0
	seenUntestable := map[string]bool{}
	for _, u := range p.Untestable {
		// Untestable entries are normalised operations
		// with derived detail (lane G, 2026-12-31): a
		// secret query, lowercase method or invented
		// detail is hand-edited material Build never
		// emits, and the renderer echoes these fields.
		if normalizeMethod(u.Method) != u.Method || sanitizeID(u.OperationID) != u.OperationID ||
			!untestableDetailOK(u) {
			return fmt.Errorf("permplan: untestable entry is not in normalised derived form")
		}
		if u.Reason == ReasonInvalidOperation {
			if u.Path != "<redacted>" || u.OperationID != "" {
				return fmt.Errorf("permplan: invalid-operation entry is not in redacted form")
			}
		} else if path, ok := normalizePath(u.Path); !ok || path != u.Path {
			return fmt.Errorf("permplan: untestable entry path is not a normalised template")
		}
		switch u.Reason {
		case ReasonOptions:
			if u.Method != "OPTIONS" {
				return fmt.Errorf("permplan: options untestable entry method is not OPTIONS")
			}
		case ReasonUnsupportedMethod:
			if _, _, supported := classify(u.Method, u.Path); supported || u.Method == "OPTIONS" {
				return fmt.Errorf("permplan: unsupported-method entry method is supported")
			}
		case ReasonNoObjectRef:
			if _, _, supported := classify(u.Method, u.Path); !supported || u.Method == "OPTIONS" {
				return fmt.Errorf("permplan: no-object-ref entry method is not a supported non-OPTIONS method")
			}
		}
		switch u.Reason {
		case ReasonNoObjectRef, ReasonOptions, ReasonUnsupportedMethod:
			// One entry per deduplicated operation: a
			// repeated entry has replaced a distinct
			// operation in the accounting. (Invalid
			// entries are redacted and may legitimately
			// repeat; their count is the accounting.)
			key := u.Method + "\x00" + u.Path + "\x00" + u.Reason
			if seenUntestable[key] {
				return fmt.Errorf("permplan: duplicate untestable entry")
			}
			seenUntestable[key] = true
		case ReasonInvalidOperation:
			invalid++
		default:
			return fmt.Errorf("permplan: untestable entry carries an unknown reason")
		}
	}
	skippedPairs, selfPairLines := 0, 0
	seenPairSkip := map[string]bool{}
	// Pairs recount per operation and distinct identity
	// label, not only in aggregate (review 2026-12-30b):
	// aggregate totals alone let a dropped testable
	// operation be compensated by invented identities
	// on a remaining operation.
	pairsPerOp := map[string]int{}
	identityLabels := map[string]bool{}
	for _, sk := range p.Skipped {
		switch sk.Reason {
		case ReasonSelfPair:
			selfPairLines++
		case ReasonSharedBaseline, ReasonAnonymousOwner:
			skippedPairs++
			wantDetail := "declared legitimately shared with the accessed-as identity; a sharee's access is indistinguishable from BOLA by response alone, so the pair is not planned as a test"
			if sk.Reason == ReasonAnonymousOwner {
				wantDetail = "the anonymous identity cannot own a canary object; it is planned as accessed-as against real owners instead"
			}
			if sk.Detail != wantDetail {
				return fmt.Errorf("permplan: skipped pair detail is not the derived detail")
			}
			if !validLabel(sk.Owner) || !validLabel(sk.AccessedAs) {
				return fmt.Errorf("permplan: skipped pair carries an invalid identity label")
			}
			if normalizeMethod(sk.Method) != sk.Method {
				return fmt.Errorf("permplan: skipped pair method is not normalised")
			}
			if path, ok := normalizePath(sk.Path); !ok || path != sk.Path {
				return fmt.Errorf("permplan: skipped pair path is not a normalised template")
			}
			if _, _, supported := classify(sk.Method, sk.Path); !supported {
				return fmt.Errorf("permplan: skipped pair operation is not a testable method")
			}
			if foldLabel(sk.Owner) == foldLabel(sk.AccessedAs) {
				return fmt.Errorf("permplan: skipped pair is a self-pair")
			}
			key := sk.Method + "\x00" + sk.Path + "\x00" +
				foldLabel(sk.Owner) + "\x00" + foldLabel(sk.AccessedAs)
			if seenPairSkip[key] {
				return fmt.Errorf("permplan: duplicate skipped pair")
			}
			seenPairSkip[key] = true
			pairsPerOp[sk.Method+"\x00"+sk.Path]++
			identityLabels[foldLabel(sk.Owner)] = true
			identityLabels[foldLabel(sk.AccessedAs)] = true
		case ReasonSharedNoMatch:
			// Derived detail and normalised fields only
			// (lane G, 2026-12-31).
			if sk.Detail != "sharing declaration matches no testable operation; it skips no pair — check the method/path spelling, or the operation may be untestable by swap" ||
				normalizeMethod(sk.Method) != sk.Method || sk.Method == "" ||
				!validLabel(sk.Owner) || sk.AccessedAs != "" {
				return fmt.Errorf("permplan: shared-no-match skip is not in derived form")
			}
			if path, ok := normalizePath(sk.Path); !ok || path != sk.Path {
				return fmt.Errorf("permplan: shared-no-match skip path is not a normalised template")
			}
			identityLabels[foldLabel(sk.Owner)] = true
		case ReasonDuplicateRoute:
			duplicates++
			if sk.Owner != "" || sk.AccessedAs != "" ||
				normalizeMethod(sk.Method) != sk.Method || sk.Method == "" ||
				!duplicateDetailOK(sk) {
				return fmt.Errorf("permplan: duplicate-route skip is not in derived form")
			}
			if path, ok := normalizePath(sk.Path); !ok || path != sk.Path {
				return fmt.Errorf("permplan: duplicate-route skip path is not a normalised template")
			}
		default:
			return fmt.Errorf("permplan: skipped entry carries an unknown reason")
		}
	}
	// The summary recounts from the lists (review
	// 2026-12-30): baselines are exactly one self-pair
	// per testable operation per identity, and
	// skipped_pairs is exactly the shared/anonymous
	// entries present — neither may be traded against
	// the other to relabel an accounting line.
	if s.Baselines != s.TestableOperations*s.Identities {
		return fmt.Errorf("permplan: summary baselines %d != testable operations x identities %d", s.Baselines, s.TestableOperations*s.Identities)
	}
	if s.SkippedPairs != skippedPairs {
		return fmt.Errorf("permplan: summary skipped pairs %d != %d present", s.SkippedPairs, skippedPairs)
	}
	wantSelfLines := 0
	if s.Baselines > 0 {
		wantSelfLines = 1
	}
	for _, sk := range p.Skipped {
		if sk.Reason == ReasonSelfPair &&
			sk.Detail != fmt.Sprintf("%d owner==accessed-as pair(s) are the baseline legs every cross-identity row is compared against; counted in summary.baseline_self_pairs, not listed per operation", s.Baselines) {
			return fmt.Errorf("permplan: self-pair accounting detail disagrees with the baseline count")
		}
		if sk.Reason == ReasonSelfPair &&
			(sk.Method != "" || sk.Path != "" || sk.Owner != "" || sk.AccessedAs != "") {
			return fmt.Errorf("permplan: self-pair accounting line carries operation or identity fields")
		}
	}
	if selfPairLines != wantSelfLines {
		return fmt.Errorf("permplan: skipped list carries %d self-pair accounting lines, want %d", selfPairLines, wantSelfLines)
	}
	seenUnknown := map[string]bool{}
	for _, label := range p.UnknownPrivilege {
		if !validLabel(label) {
			return fmt.Errorf("permplan: unknown-privilege list carries an invalid identity label")
		}
		// Folded spellings are one account (lane G,
		// 2026-12-31): "Alice" and "alice" in the list
		// claim two unknown-privilege identities where
		// Build resolved one.
		if seenUnknown[foldLabel(label)] {
			return fmt.Errorf("permplan: unknown-privilege list duplicates a folded identity label")
		}
		seenUnknown[foldLabel(label)] = true
		identityLabels[foldLabel(label)] = true
	}
	if s.InvalidOperations != invalid {
		return fmt.Errorf("permplan: summary invalid operations %d != %d present", s.InvalidOperations, invalid)
	}
	if s.DuplicateRoutes != duplicates {
		return fmt.Errorf("permplan: summary duplicate routes %d != %d present", s.DuplicateRoutes, duplicates)
	}
	// Accounting lists are canonically sorted, with no
	// duplicate unknown-privilege labels or orphan refs.
	for i := 1; i < len(p.UnknownPrivilege); i++ {
		if p.UnknownPrivilege[i-1] >= p.UnknownPrivilege[i] {
			return fmt.Errorf("permplan: unknown-privilege list is unsorted or duplicated at index %d", i)
		}
	}
	for i := 1; i < len(p.Untestable); i++ {
		if untestableLess(p.Untestable[i], p.Untestable[i-1]) {
			return fmt.Errorf("permplan: untestable list out of canonical order at index %d", i)
		}
	}
	for i := 1; i < len(p.Skipped); i++ {
		if skippedLess(p.Skipped[i], p.Skipped[i-1]) {
			return fmt.Errorf("permplan: skipped list out of canonical order at index %d", i)
		}
	}
	for i := 1; i < len(p.OrphanObjectRefs); i++ {
		if orphanLess(p.OrphanObjectRefs[i], p.OrphanObjectRefs[i-1]) {
			return fmt.Errorf("permplan: orphan object refs out of canonical order at index %d", i)
		}
	}
	seenOrphan := map[string]bool{}
	for _, ref := range p.OrphanObjectRefs {
		// Orphans are stored normalised; a credential-shaped
		// or unknown-location orphan is hand-edited material
		// BuildRequest would have refused at declaration.
		if norm, err := normalizeObjectRef(ref); err != nil || norm != ref {
			return fmt.Errorf("permplan: orphan object ref is not a normalised declaration")
		}
		key := ref.Method + "\x00" + routeSignature(ref.Path) + "\x00" + ref.Location + "\x00" + strings.ToLower(ref.Name)
		if seenOrphan[key] {
			return fmt.Errorf("permplan: duplicate orphan object ref")
		}
		seenOrphan[key] = true
	}
	// Every input operation is accounted exactly once:
	// testable, untestable (invalid included), or a
	// duplicate route planned under its canonical twin.
	if want := s.TestableOperations + s.Untestable + s.DuplicateRoutes; s.Operations != want {
		return fmt.Errorf("permplan: accounting broken: operations %d != testable %d + untestable %d + duplicate routes %d", s.Operations, s.TestableOperations, s.Untestable, s.DuplicateRoutes)
	}
	// The pair equation holds unconditionally — zeroing
	// testable/identities must not let rows pass unchecked.
	want := s.TestableOperations * s.Identities * s.Identities
	got := s.Rows + s.SkippedPairs + s.Baselines
	if got != want {
		return fmt.Errorf("permplan: accounting broken: rows %d + skipped pairs %d + baselines %d = %d, want %d (testable operations x identities^2)", s.Rows, s.SkippedPairs, s.Baselines, got, want)
	}
	// Skipped list: one entry per skipped pair and per
	// duplicate route, plus the single self-pair accounting
	// line when baselines exist, plus one per unmatched
	// sharing declaration.
	sharedNoMatch := 0
	for _, sk := range p.Skipped {
		if sk.Reason == ReasonSharedNoMatch {
			sharedNoMatch++
		}
	}
	wantSkipped := s.SkippedPairs + s.DuplicateRoutes + sharedNoMatch
	if s.Baselines > 0 {
		wantSkipped++
	}
	if len(p.Skipped) != wantSkipped {
		return fmt.Errorf("permplan: skipped list has %d entries, accounting wants %d (skipped pairs %d + duplicate routes %d + unmatched sharing %d + self-pair line)", len(p.Skipped), wantSkipped, s.SkippedPairs, s.DuplicateRoutes, sharedNoMatch)
	}
	byClass, byRelation, byTier := map[string]int{}, map[string]int{}, map[string]int{}
	for i := 1; i < len(p.Rows); i++ {
		if rowLess(p.Rows[i], p.Rows[i-1]) {
			return fmt.Errorf("permplan: rows out of canonical order at index %d", i)
		}
	}
	seen := map[string]bool{}
	seenTuple := map[string]bool{}
	// Cross-row coherence (lane G, 2026-12-31): one
	// identity carries one level and one label spelling,
	// one operation carries one operation_id and ref set.
	identityLevel := map[string]*int{}
	identityLevelSeen := map[string]bool{}
	identitySpelling := map[string]string{}
	operationShape := map[string]string{}
	for _, row := range p.Rows {
		for _, side := range []struct {
			label string
			level *int
		}{{row.Owner, row.OwnerLevel}, {row.AccessedAs, row.AccessedLevel}} {
			folded := foldLabel(side.label)
			if prev, ok := identitySpelling[folded]; ok && prev != side.label {
				return fmt.Errorf("permplan: identity label spelled two ways across rows")
			}
			identitySpelling[folded] = side.label
			if identityLevelSeen[folded] {
				prev := identityLevel[folded]
				if (prev == nil) != (side.level == nil) ||
					prev != nil && side.level != nil && *prev != *side.level {
					return fmt.Errorf("permplan: identity carries two privilege levels across rows")
				}
			} else {
				identityLevelSeen[folded] = true
				identityLevel[folded] = side.level
			}
		}
		var refParts []string
		for _, ref := range row.ObjectRefs {
			refParts = append(refParts, fmt.Sprintf("%s:%s:%v", ref.Location, ref.Name, ref.Inferred))
		}
		opKey := row.Method + "\x00" + row.Path
		opShape := row.OperationID + "\x00" + strings.Join(refParts, ",")
		if prev, ok := operationShape[opKey]; ok && prev != opShape {
			return fmt.Errorf("permplan: operation carries two operation_ids or ref sets across its pairs")
		}
		operationShape[opKey] = opShape
		if foldLabel(row.Owner) == foldLabel(row.AccessedAs) {
			return fmt.Errorf("permplan: row %s is a self-pair", row.ID)
		}
		if !validLabel(row.Owner) || !validLabel(row.AccessedAs) {
			return fmt.Errorf("permplan: row %s carries an invalid identity label", row.ID)
		}
		// The anonymous identity can never own a canary, and
		// an anonymous-labelled accessed-as is level 0
		// (review 2026-12-28).
		if isAnonymousLabel(row.Owner) {
			return fmt.Errorf("permplan: row %s is owned by the anonymous identity", row.ID)
		}
		if isAnonymousLabel(row.AccessedAs) &&
			(row.AccessedLevel == nil || *row.AccessedLevel != privAnonymous) {
			return fmt.Errorf("permplan: row %s anonymous accessed-as is not level 0", row.ID)
		}
		if sanitizeID(row.OperationID) != row.OperationID {
			return fmt.Errorf("permplan: row %s operation_id is not sanitised", row.ID)
		}
		if row.ID != rowID(row) {
			return fmt.Errorf("permplan: row id %s does not recompute from its canonical tuple", row.ID)
		}
		if seen[row.ID] {
			return fmt.Errorf("permplan: duplicate row id %s", row.ID)
		}
		seen[row.ID] = true
		tuple := row.Method + "\x00" + row.Path + "\x00" + foldLabel(row.Owner) + "\x00" + foldLabel(row.AccessedAs)
		if seenTuple[tuple] {
			return fmt.Errorf("permplan: duplicate row for %s %s owner/accessed-as pair", row.Method, row.Path)
		}
		if seenPairSkip[tuple] {
			return fmt.Errorf("permplan: row %s is also listed as a skipped pair", row.ID)
		}
		seenTuple[tuple] = true
		if len(row.ObjectRefs) == 0 {
			return fmt.Errorf("permplan: row %s carries no object reference", row.ID)
		}
		seenRef := map[string]bool{}
		for i, ref := range row.ObjectRefs {
			switch ref.Location {
			case LocationPath, LocationQuery, LocationHeader, LocationBody, LocationGraphQLVariable, LocationCookie:
			default:
				return fmt.Errorf("permplan: row %s carries a ref with unknown location", row.ID)
			}
			if !validRefNameMax(ref.Name, maxInferredNameRunes) || isCredentialName(ref.Name) {
				return fmt.Errorf("permplan: row %s carries an invalid or credential-shaped ref name", row.ID)
			}
			// Only path refs are inferred, a path ref must
			// name a parameter its own template carries,
			// and refs are stored in canonical sorted order
			// (review 2026-12-28).
			if ref.Inferred && ref.Location != LocationPath {
				return fmt.Errorf("permplan: row %s carries an inferred non-path ref", row.ID)
			}
			if ref.Location == LocationPath {
				found := false
				for _, param := range pathParams(row.Path) {
					if param == ref.Name {
						found = true
					}
				}
				if !found {
					return fmt.Errorf("permplan: row %s path ref names no parameter of its template", row.ID)
				}
			}
			if i > 0 {
				prev := row.ObjectRefs[i-1]
				if prev.Location > ref.Location ||
					prev.Location == ref.Location &&
						strings.ToLower(prev.Name) > strings.ToLower(ref.Name) {
					return fmt.Errorf("permplan: row %s object refs out of canonical order", row.ID)
				}
			}
			key := ref.Location + "\x00" + strings.ToLower(ref.Name)
			if seenRef[key] {
				return fmt.Errorf("permplan: row %s carries a duplicate object reference", row.ID)
			}
			seenRef[key] = true
		}
		// Derived fields must agree with the row itself: a
		// merged or hand-edited plan must not be able to
		// relabel a delete as a read, or a horizontal pair
		// as higher-privilege, and still verify.
		if normalizeMethod(row.Method) != row.Method {
			return fmt.Errorf("permplan: row %s method is not normalised", row.ID)
		}
		if path, ok := normalizePath(row.Path); !ok || path != row.Path {
			return fmt.Errorf("permplan: row %s path is not a normalised template", row.ID)
		}
		class, classReason, supported := classify(row.Method, row.Path)
		if !supported || row.Class != class || row.ClassReason != classReason {
			return fmt.Errorf("permplan: row %s class does not recompute from its method and path", row.ID)
		}
		wantKind := "write"
		if row.Class == ClassRead {
			wantKind = "read"
		}
		if row.AuthzMatrixKind != wantKind || row.RequiresRestore != (row.Class != ClassRead) {
			return fmt.Errorf("permplan: row %s kind/restore flag inconsistent with its class", row.ID)
		}
		for _, level := range []*int{row.OwnerLevel, row.AccessedLevel} {
			if level != nil && (*level < 0 || *level > maxPrivilege) {
				return fmt.Errorf("permplan: row %s privilege level out of range", row.ID)
			}
		}
		wantRelation, wantExpectation := RelationUnknown, ""
		if row.OwnerLevel != nil && row.AccessedLevel != nil {
			switch {
			case *row.AccessedLevel < *row.OwnerLevel:
				wantRelation, wantExpectation = RelationLower, ExpectDenied
			case *row.AccessedLevel > *row.OwnerLevel:
				wantRelation, wantExpectation = RelationHigher, ExpectAllowed
			default:
				wantRelation, wantExpectation = RelationEqual, ExpectDenied
			}
		}
		if row.Relation != wantRelation {
			return fmt.Errorf("permplan: row %s relation does not recompute from its privilege levels", row.ID)
		}
		if wantExpectation != "" && row.Expectation != wantExpectation {
			return fmt.Errorf("permplan: row %s expectation inconsistent with its relation", row.ID)
		}
		if wantExpectation == "" && row.Expectation != ExpectDenied && row.Expectation != ExpectUnknown {
			return fmt.Errorf("permplan: row %s expectation inconsistent with its relation", row.ID)
		}
		if row.Tier != tierOf(row.Priority) {
			return fmt.Errorf("permplan: row %s tier inconsistent with its priority", row.ID)
		}
		// Priority is derived, not free text (review
		// 2026-12-28). An anonymous accessed-as under a
		// custom label is indistinguishable from a level-0
		// account in the row alone, so at level 0 either
		// derived score verifies; anywhere else the score
		// is exact.
		plain, _ := priorityOf(row.Class, row.Relation, false, len(row.ObjectRefs))
		anon, _ := priorityOf(row.Class, row.Relation, true, len(row.ObjectRefs))
		switch {
		case isAnonymousLabel(row.AccessedAs):
			if row.Priority != anon {
				return fmt.Errorf("permplan: row %s priority does not recompute from its class and relation", row.ID)
			}
		case row.AccessedLevel != nil && *row.AccessedLevel == privAnonymous:
			if row.Priority != plain && row.Priority != anon {
				return fmt.Errorf("permplan: row %s priority does not recompute from its class and relation", row.ID)
			}
		default:
			if row.Priority != plain {
				return fmt.Errorf("permplan: row %s priority does not recompute from its class and relation", row.ID)
			}
		}
		if !rowNotesOK(row) {
			return fmt.Errorf("permplan: row %s notes are not the derived note set", row.ID)
		}
		byClass[row.Class]++
		byRelation[row.Relation]++
		byTier[row.Tier]++
		pairsPerOp[row.Method+"\x00"+row.Path]++
		identityLabels[foldLabel(row.Owner)] = true
		identityLabels[foldLabel(row.AccessedAs)] = true
	}
	if !countsEqual(byClass, s.ByClass) || !countsEqual(byRelation, s.ByRelation) || !countsEqual(byTier, s.ByTier) {
		return fmt.Errorf("permplan: summary by-class/by-relation/by-tier counts do not recount from the rows present")
	}
	// The distinct labels named across rows, pair-skips
	// and the unknown-privilege list are identities the
	// plan accounts for; they cannot outnumber the
	// summary's identity count.
	if len(identityLabels) > s.Identities {
		return fmt.Errorf("permplan: plan names %d distinct identity labels, summary identities %d", len(identityLabels), s.Identities)
	}
	// An orphan ref names no usable operation (lane G,
	// 2026-12-31): one naming a planned or
	// no-object-ref operation would have attached to
	// that operation, so it is hand-edited accounting.
	{
		usable := map[string]bool{}
		for _, row := range p.Rows {
			usable[routeKey(row.Method, row.Path)] = true
		}
		for _, u := range p.Untestable {
			if u.Reason == ReasonNoObjectRef {
				usable[routeKey(u.Method, u.Path)] = true
			}
		}
		for _, sk := range p.Skipped {
			if sk.Reason == ReasonSharedBaseline || sk.Reason == ReasonAnonymousOwner {
				usable[routeKey(sk.Method, sk.Path)] = true
			}
		}
		for _, ref := range p.OrphanObjectRefs {
			if usable[routeKey(ref.Method, ref.Path)] {
				return fmt.Errorf("permplan: orphan object ref names a planned operation")
			}
		}
	}
	for _, label := range p.UnknownPrivilege {
		if lvl, ok := identityLevel[foldLabel(label)]; ok && lvl != nil {
			return fmt.Errorf("permplan: unknown-privilege identity carries a declared level in its rows")
		}
		if prev, ok := identitySpelling[foldLabel(label)]; ok && prev != label {
			return fmt.Errorf("permplan: unknown-privilege label spelling disagrees with its rows")
		}
	}
	// With two or more identities every testable
	// operation carries exactly identities x
	// (identities-1) ordered non-self pairs across rows
	// and pair-skips, so the operations present recount
	// to the testable count. (One identity plans
	// baselines only; zero testable operations plan no
	// pairs — both already forced by the pair equation.)
	if s.Identities >= 2 {
		if len(pairsPerOp) != s.TestableOperations {
			return fmt.Errorf("permplan: rows and skipped pairs cover %d operations, summary testable operations %d", len(pairsPerOp), s.TestableOperations)
		}
		for _, pairs := range pairsPerOp {
			if pairs != s.Identities*(s.Identities-1) {
				return fmt.Errorf("permplan: an operation carries %d rows and skipped pairs, want %d (identities x identities-1)", pairs, s.Identities*(s.Identities-1))
			}
		}
	}
	return nil
}

// untestableDetailOK reports whether u.Detail is the
// derived detail BuildRequest emits for u.Reason
// (lane G, 2026-12-31).
func untestableDetailOK(u Untestable) bool {
	switch u.Reason {
	case ReasonInvalidOperation:
		return u.Detail == "operation has an empty method or a path that is empty, oversized, or carries control/format characters, a query, or a fragment; it is not copied into the plan"
	case ReasonOptions:
		return u.Detail == "OPTIONS describes the route, it does not access an object; no identity swap can test it"
	case ReasonUnsupportedMethod:
		return u.Detail == "method is not QUERY/GET/HEAD/POST/PUT/PATCH/DELETE; its object-access semantics are unknown, so no pair is planned"
	case ReasonNoObjectRef:
		if u.Detail == "operation carries no known object reference (no explicit object_ref and no object-like path parameter); an identity swap has nothing to swap — collection/function-level checks are a different plan" ||
			u.Detail == "no explicit object_ref declared and path inference is disabled; an identity swap has nothing to swap" {
			return true
		}
		const pre = "only non-object path parameter(s) "
		const suf = " and no explicit object_ref; an identity swap has nothing to swap"
		if strings.HasPrefix(u.Detail, pre) && strings.HasSuffix(u.Detail, suf) {
			names := u.Detail[len(pre) : len(u.Detail)-len(suf)]
			return names != "" && !credentialShape(names) &&
				!strings.ContainsFunc(names, func(r rune) bool {
					return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
				})
		}
	}
	return false
}

// rowNotesOK reports whether row.Notes is exactly the
// derived note set makeRow appends, in order (lane G,
// 2026-12-31). A custom-labelled anonymous accessed-as
// is indistinguishable from a level-0 account in the
// row alone, so at level 0 the anonymous note is
// optional, mirroring the priority rule above.
func rowNotesOK(row Row) bool {
	var want []string
	anonNote := "unauthenticated access attempt: success with the owner's canary content is the strongest form of this row"
	anonOptional := false
	switch {
	case isAnonymousLabel(row.AccessedAs):
		want = append(want, anonNote)
	case row.AccessedLevel != nil && *row.AccessedLevel == privAnonymous:
		anonOptional = true
	}
	if row.Relation == RelationHigher {
		want = append(want, "accessed-as outranks owner: access may be legitimate policy; planned so the policy is observed, not assumed")
	}
	if row.Relation == RelationUnknown {
		want = append(want, "privilege level undeclared for owner and/or accessed-as: declare levels to separate horizontal from vertical surface")
	}
	if len(row.ObjectRefs) > 1 {
		want = append(want, "multiple object references: swap one at a time (nested parent/child swaps prove different things)")
	}
	if row.Class == ClassDelete {
		want = append(want, "destructive: needs restore/re-plant or a second fresh object, else a confirmed row stays candidate-only")
	}
	if len(row.Notes) == len(want) {
		for i := range want {
			if row.Notes[i] != want[i] {
				return false
			}
		}
		return true
	}
	if anonOptional && len(row.Notes) == len(want)+1 && row.Notes[0] == anonNote {
		for i := range want {
			if row.Notes[i+1] != want[i] {
				return false
			}
		}
		return true
	}
	return false
}

// duplicateDetailOK reports whether a duplicate-route
// skip detail is the derived form naming the kept
// canonical spelling, with an optional distinct
// operation_id note (lane G, 2026-12-31).
func duplicateDetailOK(sk Skipped) bool {
	const pre = "same route as "
	const mid = " with renamed parameters or spelling variants; planned once under the canonical spelling"
	if !strings.HasPrefix(sk.Detail, pre) {
		return false
	}
	rest := sk.Detail[len(pre):]
	if !strings.HasPrefix(rest, sk.Method+" ") {
		return false
	}
	rest = rest[len(sk.Method)+1:]
	i := strings.Index(rest, mid)
	if i <= 0 {
		return false
	}
	keptPath := rest[:i]
	if path, ok := normalizePath(keptPath); !ok || path != keptPath {
		return false
	}
	tail := rest[i+len(mid):]
	if tail == "" {
		return true
	}
	const opPre = "; duplicate operation_id "
	const opSuf = " is not planned separately"
	if !strings.HasPrefix(tail, opPre) || !strings.HasSuffix(tail, opSuf) {
		return false
	}
	quoted := tail[len(opPre) : len(tail)-len(opSuf)]
	if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
		return false
	}
	return sanitizeID(quoted[1:len(quoted)-1]) == quoted[1:len(quoted)-1]
}

func countsEqual(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// --- validation / normalisation helpers ---

func resolveIdentities(in []Identity) ([]resolvedIdentity, []string, error) {
	if len(in) == 0 {
		return nil, nil, fmt.Errorf("permplan: at least one identity is required (two or more for cross-identity pairs)")
	}
	seen := map[string]int{}
	anonymousCount := 0
	var out []resolvedIdentity
	var unknown []string
	for i, id := range in {
		label := strings.TrimSpace(id.Label)
		if !validLabel(label) || label != id.Label {
			return nil, nil, fmt.Errorf("permplan: identities[%d] label is empty, padded, oversized, or carries whitespace/control/format characters (labels only — never credential material)", i)
		}
		if first, dup := seen[foldLabel(label)]; dup {
			// Fold-variant labels (case, accents,
			// fullwidth) are the same account spelled
			// twice; planning them as two
			// identities would plan a self-pair as a
			// cross-identity row. No label echo: a
			// duplicated bare token pasted as a label must
			// not be repeated into logs.
			return nil, nil, fmt.Errorf("permplan: identities[%d] duplicates identities[%d] label; pairs would be ambiguous", i, first)
		}
		seen[foldLabel(label)] = i
		role := strings.ToLower(strings.TrimSpace(id.Role))
		if role != "" && !models.ValidRole(role) {
			return nil, nil, fmt.Errorf("permplan: identities[%d] role is not admin, user or anonymous", i)
		}
		if id.Anonymous && role != "" && role != models.RoleAnonymous {
			return nil, nil, fmt.Errorf("permplan: identities[%d] declares both anonymous and an authenticated role; declare one", i)
		}
		anonymous := id.Anonymous || role == models.RoleAnonymous
		// An identity merely labelled anonymous/anon/guest
		// is the unauthenticated identity however it was
		// declared; it must never be planned as a canary
		// owner, and an authenticated role contradicts it.
		if isAnonymousLabel(label) {
			if role != "" && role != models.RoleAnonymous {
				return nil, nil, fmt.Errorf("permplan: identities[%d] is labelled as the anonymous identity but declares an authenticated role; declare one", i)
			}
			anonymous = true
		}
		if anonymous {
			anonymousCount++
			if anonymousCount > 1 {
				// Two unauthenticated identities are the
				// same principal; every unauthenticated
				// row would be duplicated under two labels.
				return nil, nil, fmt.Errorf("permplan: identities[%d] is a second anonymous identity; declare the unauthenticated identity once", i)
			}
		}
		level := copyLevel(id.Privilege)
		if level != nil && (*level < 0 || *level > maxPrivilege) {
			return nil, nil, fmt.Errorf("permplan: identities[%d] privilege %d out of range 0-%d", i, *level, maxPrivilege)
		}
		if anonymous && level != nil && *level != privAnonymous {
			return nil, nil, fmt.Errorf("permplan: identities[%d] is anonymous but declares privilege %d; anonymous is level 0", i, *level)
		}
		if level == nil {
			switch role {
			case models.RoleAdmin:
				level = Level(privAdmin)
			case models.RoleUser:
				level = Level(privUser)
			case models.RoleAnonymous:
				level = Level(privAnonymous)
			}
		}
		if anonymous && level == nil {
			level = Level(privAnonymous)
		}
		if level == nil {
			unknown = append(unknown, label)
		}
		out = append(out, resolvedIdentity{label: label, level: level, anonymous: anonymous})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].label < out[j].label })
	sort.Strings(unknown)
	if unknown == nil {
		unknown = []string{}
	}
	return out, unknown, nil
}

// isAnonymousLabel reports whether a label names the
// unauthenticated identity however it was declared.
func isAnonymousLabel(label string) bool {
	switch foldLabel(label) {
	case "anonymous", "unauthenticated", "anon", "guest":
		return true
	}
	return false
}

// validLabel: single token, no whitespace/control/format.
// A pasted "Bearer <token>" or cookie string fails here
// instead of being stored in a plan.
func validLabel(label string) bool {
	if label == "" || len([]rune(label)) > maxLabelRunes || !utf8.ValidString(label) {
		return false
	}
	if foldLabel(label) == "" {
		// Combining-marks-only: no visible identity, and
		// it folds to the empty label downstream.
		return false
	}
	if credentialShape(label) {
		return false
	}
	for _, r := range label {
		if unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	// Exact credential words only: a label like
	// "secretary" or "passwordless-user" is a label, not
	// credential material. (A pasted bare token is
	// indistinguishable from a label by shape; the real
	// guard is that no credential field exists to fill.)
	switch foldLabel(label) {
	case "bearer", "authorization", "password", "secret", "cookie",
		"token", "apikey", "api-key", "jwt", "credential", "credentials",
		"private-key", "session":
		return false
	}
	// "=" is an assignment shape and ":" a user:password
	// shape; neither is a label.
	return !strings.ContainsAny(label, "=:")
}

// credentialShape reports whether a single token carries a
// known credential shape: a provider token prefix or a
// JWT's three base64url parts. A bare opaque token is
// indistinguishable from a label, but these shapes are
// not labels, operation IDs or path segments, and must
// never be copied into a plan.
func credentialShape(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	for _, prefix := range []string{
		"bearer-", "bearer_", "basic-", "basic_",
		"sk-", "sk_live", "sk_test",
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-",
		"-----begin",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	// Distinctive provider prefixes anywhere in the token
	// (review 2026-12-28): a pasted token glued to a path
	// segment or label ("x<token>") is still credential
	// material. Short prefixes like "sk-" stay prefix-only
	// so ordinary words ("task-force") are not rejected.
	for _, marker := range []string{
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-",
		"sk_live", "sk_test", "-----begin",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	if len(s) == 20 && strings.HasPrefix(s, "AKIA") {
		awsKey := true
		for _, r := range s {
			if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
				awsKey = false
			}
		}
		if awsKey {
			return true
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) == 3 && strings.HasPrefix(parts[0], "eyJ") {
		jwt := true
		for _, part := range parts {
			if len(part) < 4 {
				jwt = false
			}
			for _, r := range part {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
					r >= '0' && r <= '9' || r == '-' || r == '_') {
					jwt = false
				}
			}
		}
		if jwt {
			return true
		}
	}
	return false
}

type sharingRule struct {
	method, path, owner string // method/path empty = all operations
	signature           string // routeSignature(path), cached
	sharedWith          map[string]bool
}

func resolveSharing(in []Sharing, identities []resolvedIdentity) ([]sharingRule, error) {
	known := map[string]bool{}
	for _, id := range identities {
		known[id.label] = true
	}
	var out []sharingRule
	for i, sh := range in {
		owner := strings.TrimSpace(sh.Owner)
		if !known[owner] {
			return nil, fmt.Errorf("permplan: shared[%d] owner is not a declared identity", i)
		}
		rule := sharingRule{owner: owner, sharedWith: map[string]bool{}}
		if strings.TrimSpace(sh.Path) != "" || strings.TrimSpace(sh.Method) != "" {
			path, ok := normalizePath(sh.Path)
			if !ok || normalizeMethod(sh.Method) == "" {
				return nil, fmt.Errorf("permplan: shared[%d] needs both a valid method and path, or neither (all operations)", i)
			}
			rule.method, rule.path = normalizeMethod(sh.Method), path
			rule.signature = routeSignature(path)
		}
		if len(sh.SharedWith) == 0 {
			return nil, fmt.Errorf("permplan: shared[%d] lists nobody in shared_with", i)
		}
		if len(sh.SharedWith) > MaxIdentities {
			return nil, fmt.Errorf("permplan: shared[%d] shared_with exceeds the %d bound", i, MaxIdentities)
		}
		for _, who := range sh.SharedWith {
			who = strings.TrimSpace(who)
			if !known[who] {
				return nil, fmt.Errorf("permplan: shared[%d] shared_with names an undeclared identity", i)
			}
			if who == owner {
				return nil, fmt.Errorf("permplan: shared[%d] shares with the owner themself", i)
			}
			rule.sharedWith[who] = true
		}
		out = append(out, rule)
	}
	// Canonical order, then dedupe: the same declaration
	// twice (or under renamed-parameter spellings) is one
	// declaration, not two skipped entries, and the kept
	// spelling is input-order independent.
	sharedWithKey := func(rule sharingRule) string {
		who := make([]string, 0, len(rule.sharedWith))
		for label := range rule.sharedWith {
			who = append(who, label)
		}
		sort.Strings(who)
		return strings.Join(who, "\x00")
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.method != b.method {
			return a.method < b.method
		}
		if a.path != b.path {
			return a.path < b.path
		}
		if a.owner != b.owner {
			return a.owner < b.owner
		}
		return sharedWithKey(a) < sharedWithKey(b)
	})
	deduped := out[:0]
	seenRule := map[string]bool{}
	for _, rule := range out {
		key := rule.method + "\x00" + rule.signature + "\x00" + rule.owner + "\x00" + sharedWithKey(rule)
		if seenRule[key] {
			continue
		}
		seenRule[key] = true
		deduped = append(deduped, rule)
	}
	return deduped, nil
}

func isShared(index map[string][]sharingRule, op resolvedOp, owner, as string) bool {
	for _, rule := range index[owner+"\x00"+as] {
		if rule.path == "" {
			// Unscoped sharing covers read class only: a
			// sharee who may read may not write or delete.
			if op.class == ClassRead {
				return true
			}
			continue
		}
		if rule.method == op.method && rule.signature == op.signature {
			return true
		}
	}
	return false
}

// credentialNames may never be declared an object ref:
// their values are credentials, not object IDs. Compared
// after normalizeParamName (case/separator-insensitive),
// so access_token, access-token, accessToken and
// x-api-key-v2 all match; a credential suffix matches too
// (user_password, dbSecret). Names that merely contain a
// credential word as a prefix of an object name
// (tokenId, passwordless) do not match.
var credentialNames = map[string]bool{
	"authorization": true, "proxyauthorization": true,
	"cookie": true, "cookies": true, "setcookie": true,
	"xapikey": true, "apikey": true, "apikeyv2": true, "xapikeyv2": true,
	"xauthtoken": true, "authtoken": true, "accesstoken": true,
	"refreshtoken": true, "bearertoken": true, "token": true,
	"jwt": true, "jwttoken": true, "csrftoken": true,
	"xcsrftoken": true, "xsrftoken": true,
	"password": true, "passwd": true, "secret": true,
	"clientsecret": true, "privatekey": true,
	"session": true, "sessionid": true, "sessiontoken": true,
	"securitytoken": true, "xamzsecuritytoken": true,
	"credential": true, "credentials": true, "auth": true,
	"bearer": true, "otp": true, "totp": true,
	"authcode": true, "sessionkey": true, "passcode": true,
}

var credentialSuffixes = []string{
	"password", "passwd", "secret", "apikey", "accesstoken",
	"refreshtoken", "authtoken", "sessiontoken", "privatekey",
	"authorization", "token", "secretkey", "sessionkey",
	"authcode", "passcode",
}

func isCredentialName(name string) bool {
	normalised := normalizeParamName(name)
	if credentialNames[normalised] {
		return true
	}
	for _, suffix := range credentialSuffixes {
		if len(normalised) > len(suffix) && strings.HasSuffix(normalised, suffix) {
			return true
		}
	}
	return false
}

// normalizeParamName folds a parameter/field name for
// stoplist and credential comparison: lower-case, with
// separators removed, so api-version, api_version and
// apiVersion are the same name.
func normalizeParamName(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		if r == '-' || r == '_' || r == '.' || r == ' ' {
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

func normalizeObjectRef(ref ObjectRef) (ObjectRef, error) {
	method := normalizeMethod(ref.Method)
	path, ok := normalizePath(ref.Path)
	if method == "" || !ok {
		return ObjectRef{}, fmt.Errorf("method/path does not name a valid operation")
	}
	location := strings.ToLower(strings.TrimSpace(ref.Location))
	switch location {
	case LocationPath, LocationQuery, LocationHeader, LocationBody, LocationGraphQLVariable, LocationCookie:
	default:
		return ObjectRef{}, fmt.Errorf("location is not path, query, header, body, graphql_variable or cookie")
	}
	name := strings.TrimSpace(ref.Name)
	if !validRefName(name) {
		return ObjectRef{}, fmt.Errorf("name is empty, oversized, or carries characters a parameter/field name cannot (names only — never an ID value)")
	}
	if isCredentialName(name) {
		return ObjectRef{}, fmt.Errorf("name is a credential carrier, not an object reference; credential material is never planned or stored")
	}
	return ObjectRef{Method: method, Path: path, Location: location, Name: name}, nil
}

func validRefName(name string) bool {
	return validRefNameMax(name, maxNameRunes)
}

// validRefNameMax: a parameter/field name — letters,
// digits, "_", "-", dot-separated field paths and
// [index]/[] suffixes. Malformed shapes (leading/trailing
// or doubled dots, unbalanced or non-numeric brackets)
// are not names a runner could resolve.
func validRefNameMax(name string, maxRunes int) bool {
	runes := []rune(name)
	if len(runes) == 0 || len(runes) > maxRunes || !utf8.ValidString(name) {
		return false
	}
	inBracket := false
	for i, r := range runes {
		if inBracket {
			if r == ']' {
				inBracket = false
				continue
			}
			if r >= '0' && r <= '9' {
				continue
			}
			return false
		}
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-':
		case r == '.':
			if i == 0 || i == len(runes)-1 || runes[i-1] == '.' || runes[i-1] == '[' {
				return false
			}
		case r == '[':
			if i == 0 || runes[i-1] == '.' {
				return false
			}
			inBracket = true
		default:
			return false
		}
	}
	return !inBracket
}

func normalizeMethod(method string) string {
	trimmed := strings.TrimFunc(method, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)
	})
	// Interior whitespace/control/format characters or an
	// implausible length mean this is not a method token;
	// report it invalid instead of echoing it into a plan.
	if len(trimmed) > 32 || credentialShape(trimmed) ||
		strings.ContainsFunc(trimmed, func(r rune) bool {
			return unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)
		}) {
		return ""
	}
	return strings.ToUpper(trimmed)
}

// normalizePath canonicalises a spec path template or
// reports it unusable. A query/fragment is refused rather
// than stripped: it may carry a credential, and silently
// planning a different route than declared would be worse
// than stating the operation invalid.
func normalizePath(raw string) (string, bool) {
	path := strings.TrimSpace(raw)
	// "=" / ";" are assignment / matrix-parameter shapes
	// (;jsessionid=<value>): a spec template does not carry
	// them, a pasted concrete URL with credential material
	// does. Format characters (bidi, zero-width, tags) are
	// spoofing shapes, rejected wholesale. Interior
	// whitespace (including unicode line separators) is
	// not a template; a "?" is only an optional-parameter
	// marker, never a query.
	if path == "" || len(path) > maxPathBytes || !utf8.ValidString(path) ||
		strings.ContainsAny(path, "#\\=;") ||
		strings.ContainsFunc(path, unicode.IsControl) ||
		strings.ContainsFunc(path, unicode.IsSpace) ||
		strings.ContainsFunc(path, func(r rune) bool { return unicode.Is(unicode.Cf, r) }) ||
		!validQuestionMarks(path) || !validTemplateBraces(path) {
		return "", false
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	// Collapse doubled slashes (spelling variant of the
	// same route); keep a lone root slash.
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	if len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	for _, segment := range strings.Split(path, "/") {
		decoded, err := url.PathUnescape(segment)
		if err == nil && (decoded == "." || decoded == "..") {
			return "", false
		}
		// A credential-shaped static segment (a pasted
		// token or JWT in a concrete URL) is not a route.
		if err == nil && (credentialShape(decoded) ||
			strings.Contains(strings.ToLower(decoded), "bearer ") ||
			strings.Contains(strings.ToLower(decoded), "basic ")) {
			return "", false
		}
	}
	return path, true
}

// validQuestionMarks: "?" only as an optional-parameter
// marker — before a closing brace ({id?}, {id:int?}) or
// ending a colon parameter (:id?).
func validQuestionMarks(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		for i := 0; i < len(segment); i++ {
			if segment[i] != '?' {
				continue
			}
			if i+1 < len(segment) && segment[i+1] == '}' {
				continue
			}
			allowed := false
			for _, param := range segmentParams(segment) {
				if param.end == i+1 && segment[param.end-1] == '?' {
					allowed = true
				}
			}
			if !allowed {
				return false
			}
		}
	}
	return true
}

// validTemplateBraces: braces balance, and every segment
// carrying braces carries at least one real parameter —
// {id, id}, {}, {{id}} and {.id} are malformed templates,
// stated invalid rather than planned around.
func validTemplateBraces(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		if !strings.ContainsAny(segment, "{}") {
			continue
		}
		depth := 0
		for i := 0; i < len(segment); i++ {
			switch segment[i] {
			case '{':
				depth++
			case '}':
				depth--
				if depth < 0 {
					return false
				}
			}
		}
		if depth != 0 || len(segmentParams(segment)) == 0 {
			return false
		}
	}
	return true
}

// sanitizeID cleans an operation_id for the plan. An ID
// carrying credential shapes — an assignment, or a
// whitespace-separated credential word ("Bearer <value>",
// "password: <value>") — is dropped entirely rather than
// copied: operation IDs are identifiers, never values.
func sanitizeID(s string) string {
	if strings.Contains(s, "=") || credentialShape(s) {
		return ""
	}
	for _, word := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == ':' || r == ';' || r == ','
	}) {
		if credentialShape(word) {
			return ""
		}
		switch strings.ToLower(word) {
		case "bearer", "basic", "authorization", "password", "passwd",
			"secret", "cookie", "token", "api-key", "apikey":
			return ""
		}
	}
	out := make([]rune, 0, maxLabelRunes)
	pending := false
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) && !unicode.IsControl(r) {
			continue
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if len(out) > 0 {
				pending = true
			}
			continue
		}
		if pending {
			out = append(out, ' ')
			pending = false
		}
		out = append(out, r)
		if len(out) >= maxLabelRunes {
			break
		}
	}
	return strings.TrimSpace(string(out))
}

// segmentParam is one template parameter inside a path
// segment, with its placeholder span and any constraint
// ({id:int}, {id:[0-9]+}, :id(\d+), {id...}).
type segmentParam struct {
	name       string
	constraint string
	start, end int // placeholder span within the segment
}

// segmentParams finds template parameters anywhere in a
// segment — whole-segment ({id}, :id) and embedded
// ({id}.json, :id.json, {id}:delete, prefix-{id}) alike.
// A colon only starts a parameter at the segment start,
// so a custom-method suffix (notes:delete) is not one.
func segmentParams(segment string) []segmentParam {
	var out []segmentParam
	for i := 0; i < len(segment); {
		switch {
		case segment[i] == '{':
			j := strings.IndexByte(segment[i:], '}')
			if j < 0 {
				return out
			}
			j += i
			inner := segment[i+1 : j]
			name, constraint := inner, ""
			if k := strings.IndexByte(inner, ':'); k >= 0 {
				name, constraint = inner[:k], inner[k+1:]
			}
			// Catch-all and optional spellings: {*id},
			// {id*}, {id+}, {id?}, {id...}. The marker is
			// kept as the constraint so optional and
			// required spellings stay distinct routes.
			if strings.HasPrefix(name, "*") {
				name = strings.TrimPrefix(name, "*")
				if constraint == "" {
					constraint = "*"
				}
			}
			if strings.HasSuffix(name, "...") {
				name, constraint = strings.TrimSuffix(name, "..."), "..."
			}
			for _, marker := range []string{"?", "*", "+"} {
				if strings.HasSuffix(name, marker) {
					name = strings.TrimSuffix(name, marker)
					if constraint == "" {
						constraint = marker
					}
				}
			}
			name = strings.TrimSpace(name)
			if validParamName(name) {
				out = append(out, segmentParam{name: name, constraint: constraint, start: i, end: j + 1})
			}
			i = j + 1
		case segment[i] == ':' && i == 0:
			j := i + 1
			for j < len(segment) {
				r, size := utf8.DecodeRuneInString(segment[j:])
				if !isParamNameRune(r) {
					break
				}
				j += size
			}
			name := segment[i+1 : j]
			constraint := ""
			end := j
			if j < len(segment) && segment[j] == '(' {
				if k := strings.IndexByte(segment[j:], ')'); k >= 0 {
					constraint = segment[j+1 : j+k]
					end = j + k + 1
				}
			}
			if end < len(segment) && segment[end] == '?' {
				end++
				if constraint == "" {
					constraint = "?"
				} else {
					constraint += "?"
				}
			}
			if validParamName(name) {
				out = append(out, segmentParam{name: name, constraint: constraint, start: i, end: end})
			}
			i = end
			if i == 0 {
				i = 1
			}
		case segment[i] == '*' && i == 0:
			// Catch-all wildcard segment: *id, *filepath.
			j := i + 1
			for j < len(segment) {
				r, size := utf8.DecodeRuneInString(segment[j:])
				if !isParamNameRune(r) {
					break
				}
				j += size
			}
			name := segment[i+1 : j]
			if validParamName(name) {
				out = append(out, segmentParam{name: name, constraint: "*", start: i, end: j})
			}
			i = j
			if i == 0 {
				i = 1
			}
		default:
			i++
		}
	}
	return out
}

func isParamNameRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

func validParamName(name string) bool {
	if name == "" || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if !isParamNameRune(r) && r != '-' {
			return false
		}
	}
	return true
}

func segmentHasParam(segment string) bool {
	return len(segmentParams(segment)) > 0
}

// stripParams removes placeholder spans, leaving the
// static text of a segment (":delete" from "{id}:delete").
func stripParams(segment string) string {
	params := segmentParams(segment)
	if len(params) == 0 {
		return segment
	}
	var b strings.Builder
	prev := 0
	for _, param := range params {
		b.WriteString(segment[prev:param.start])
		prev = param.end
	}
	b.WriteString(segment[prev:])
	return b.String()
}

// pathParams extracts template parameter names in order,
// embedded parameters included. Duplicates collapse.
func pathParams(path string) []string {
	var out []string
	seen := map[string]bool{}
	for _, segment := range strings.Split(path, "/") {
		for _, param := range segmentParams(segment) {
			if seen[strings.ToLower(param.name)] || len([]rune(param.name)) > maxInferredNameRunes {
				continue
			}
			seen[strings.ToLower(param.name)] = true
			out = append(out, param.name)
		}
	}
	return out
}

// nonObjectStoplist: path parameters that name a
// representation or pagination choice, not an object,
// compared separator/case-insensitively (api-version,
// api_version and apiVersion are one name). Inference is
// deliberately generous otherwise — a false plan row
// costs a reviewer a glance, a missing row costs
// coverage. Explicit object_refs override the stoplist,
// and Options.ExcludeParamNames extends it per target.
var nonObjectStoplist = map[string]bool{
	"version": true, "apiversion": true, "ver": true,
	"lang": true, "language": true, "languagecode": true,
	"locale": true, "country": true, "countrycode": true,
	"currency": true, "timezone": true,
	"format": true, "extension": true, "ext": true, "fileextension": true,
	"page": true, "pagenumber": true, "pagesize": true, "perpage": true,
	"limit": true, "offset": true, "cursor": true,
	"sort": true, "sortby": true, "order": true, "orderby": true,
	"direction": true, "filter": true, "search": true,
	"searchterm": true, "query": true, "q": true,
	"year": true, "month": true, "day": true,
}

func nonObjectParam(name string, exclude map[string]bool) bool {
	normalised := normalizeParamName(name)
	return nonObjectStoplist[normalised] || exclude[normalised]
}

// routeSignature identifies a route with parameter NAMES
// erased but constraints and static affixes kept, so
// renamed-parameter spellings share a route while
// {id:int} vs {id:str} and {id}.json vs {id}.xml —
// routes matching different object sets — stay distinct.
func routeSignature(path string) string {
	var b strings.Builder
	for _, segment := range strings.Split(path, "/") {
		if segment == "" {
			continue
		}
		params := segmentParams(segment)
		var sig strings.Builder
		prev := 0
		for _, param := range params {
			sig.WriteString(decodeSegment(segment[prev:param.start]))
			if param.constraint != "" {
				sig.WriteString("{:")
				sig.WriteString(param.constraint)
				sig.WriteString("}")
			} else {
				sig.WriteString("{}")
			}
			prev = param.end
		}
		sig.WriteString(decodeSegment(segment[prev:]))
		s := sig.String()
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		if len(params) > 0 {
			b.WriteByte('P')
		} else {
			b.WriteByte('S')
		}
		b.WriteString(s)
		b.WriteByte(';')
	}
	return b.String()
}

func decodeSegment(s string) string {
	// Loop like planlint (review 2026-12-29): a
	// double-encoded action (%2564elete) is still a
	// delete to a double-decoding server.
	for i := 0; i < 3; i++ {
		un, err := url.PathUnescape(s)
		if err != nil || un == s {
			return s
		}
		s = un
	}
	return s
}

func routeKey(method, path string) string {
	return method + "\x00" + routeSignature(path)
}

func preferred(candidatePath, candidateID, currentPath, currentID string) bool {
	if len(candidatePath) != len(currentPath) {
		return len(candidatePath) < len(currentPath)
	}
	if candidatePath != currentPath {
		return candidatePath < currentPath
	}
	return candidateID < currentID
}

func hasRef(refs []Ref, location, name string) bool {
	for _, r := range refs {
		if r.Location == location && strings.EqualFold(r.Name, name) {
			return true
		}
	}
	return false
}

// canonicalParamName maps a declared path-parameter name
// onto the canonical route spelling at the same parameter
// position, so a ref declared against /notes/{noteId}
// names the parameter of the planned /notes/{n} row.
func canonicalParamName(sourcePath, name, canonicalPath string) string {
	source := pathParams(sourcePath)
	canonical := pathParams(canonicalPath)
	for i, param := range source {
		if strings.EqualFold(param, name) && i < len(canonical) {
			return canonical[i]
		}
	}
	return name
}

func sortRefs(refs []Ref) {
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Location != refs[j].Location {
			return refs[i].Location < refs[j].Location
		}
		return strings.ToLower(refs[i].Name) < strings.ToLower(refs[j].Name)
	})
}

func copyLevel(level *int) *int {
	if level == nil {
		return nil
	}
	return Level(*level)
}

// classify maps method to access class. Destructive
// action segments reclass for safety: a GET (or POST) on
// /notes/{id}/delete is planned as delete, and a read
// method on a mutating action (/approve, /transfer, ...)
// as write — planning it as a harmless read would send a
// runner in without restore legs. Whole-word segment
// match only: /deleted-items and /shareholder-report are
// ordinary collections.
func classify(method, path string) (class, reason string, supported bool) {
	switch method {
	case "QUERY", "GET", "HEAD":
		class = ClassRead
	case "POST", "PUT", "PATCH":
		class = ClassWrite
	case "DELETE":
		return ClassDelete, "", true
	default:
		return "", "", false
	}
	action := destructiveSegment(path)
	switch {
	case action == "":
		return class, "", true
	case deleteWords[action] && class != ClassDelete:
		return ClassDelete, fmt.Sprintf("%s on a %q action segment: planned as delete (destructive semantics, restore/re-plant required)", method, action), true
	case class == ClassRead:
		return ClassWrite, fmt.Sprintf("%s on a %q action segment: planned as write (mutating semantics, restore required)", method, action), true
	default:
		return class, "", true
	}
}

// Classify is classify for downstream gates
// (permcoverage): a row's class must recompute from its
// method and path, so a delete-action GET relabelled
// "read" is refused there exactly as Verify refuses it
// here (review 2026-12-30).
func Classify(method, path string) (class, reason string, supported bool) {
	return classify(method, path)
}

var deleteWords = map[string]bool{
	"delete": true, "remove": true, "destroy": true,
	"wipe": true, "purge": true, "erase": true,
	"expunge": true, "terminate": true, "drop": true,
	"truncate": true,
}

var mutatingWords = map[string]bool{
	"transfer": true, "grant": true, "revoke": true,
	"reset": true, "share": true, "archive": true,
	"publish": true, "approve": true, "reject": true,
	"restore": true, "undelete": true, "duplicate": true,
	"clone": true, "enable": true, "disable": true,
	"activate": true, "deactivate": true, "verify": true,
	"confirm": true, "accept": true, "invite": true,
	"join": true, "leave": true, "follow": true,
	"unfollow": true, "vote": true, "pay": true,
	"checkout": true, "submit": true, "send": true,
	"promote": true, "demote": true, "lock": true,
	"unlock": true, "suspend": true, "ban": true,
	"unban": true, "rotate": true, "regenerate": true,
	"cancel": true, "void": true, "clear": true,
	"impersonate": true, "elevate": true, "execute": true,
	"trigger": true, "retry": true, "pause": true,
	"resume": true, "complete": true,
	// Review 2026-12-27: mutating GET actions that
	// planned as harmless reads.
	"update": true, "edit": true, "toggle": true,
	"mark": true, "set": true, "change": true,
	"modify": true, "assign": true, "move": true,
	"increment": true, "decrement": true, "star": true,
	"pin": true, "like": true, "subscribe": true,
	"unsubscribe": true, "add": true,
	"refund": true, "charge": true, "claim": true,
	"withdraw": true, "close": true, "kill": true,
	"finalize": true, "redeem": true, "capture": true,
	"ship": true, "expire": true, "invalidate": true,
	"unlink": true, "detach": true, "process": true,
	"block": true, "book": true,
	// Review 2026-12-28: common mutating GET actions that
	// planned as harmless reads.
	"create": true, "import": true, "upload": true,
	"merge": true, "favorite": true, "favourite": true,
	"upvote": true, "downvote": true, "bookmark": true,
	// Review 2026-12-29: planlint named unpublish/
	// deprovision; neither named logout/run/deploy.
	"unpublish": true, "deprovision": true,
	"logout": true, "run": true, "deploy": true,
	// Review 2026-12-30: common mutating GET actions
	// that planned as harmless reads.
	"trash": true, "mute": true, "unmute": true,
	"hide": true, "unhide": true, "flag": true,
	"recharge": true, "topup": true, "refill": true,
	"buy": true, "purchase": true, "renew": true,
	// Wave3 lane C: camelCase probe — makeAdmin,
	// unarchive, reopen and unpin planned as reads
	// while their counterparts (setAdmin, archive,
	// close, pin) and sibling un- reversals
	// (undelete, unpublish, unmute) were writes.
	"make": true, "unarchive": true, "reopen": true,
	"unpin": true, "unblock": true, "unflag": true,
	"unstar": true, "unshare": true, "unassign": true,
	// Second probe: lifecycle/ops verbs with the same
	// shape (reactivate beside activate/deactivate,
	// provision beside deprovision, restart beside
	// run/deploy) also planned as reads.
	"reactivate": true, "reinstate": true,
	"provision": true, "resend": true, "restart": true,
	"shutdown": true, "reboot": true, "rename": true,
	"enroll": true, "unenroll": true, "dispatch": true,
	"disconnect": true, "attach": true,
	"rollback": true, "authorize": true,
}

// destructiveSegment returns the most destructive action
// word in the action zone (a delete word anywhere beats a
// mutating word: /{id}/approve/delete is a delete):
//   - segments from the first parameter segment onward,
//     placeholders stripped (so {id}:delete counts), but
//     a multi-word segment immediately followed by another
//     parameter is a subcollection name, not an action
//     (/{id}/delete-requests/{rid} reads a delete-request);
//   - a segment that is exactly one action word, or a
//     custom-method suffix (notes:delete), anywhere
//     BEFORE the first parameter (/admin/delete/notes/{id},
//     /archive/{id}): the legacy destructive-GET shape. A
//     multi-word collection there (/delete-requests/{id})
//     is not an action.
//   - with no parameter, exact action segments anywhere
//     plus the last segment's action words.
func destructiveSegment(path string) string {
	var segments []string
	for _, s := range strings.Split(path, "/") {
		if s == "" {
			continue
		}
		// An encoded slash hides an action segment
		// before the parameter (review 2026-12-29):
		// /notes%2fdelete/{id} routes as
		// /notes/delete/{id} on a decoding server.
		if !strings.ContainsAny(s, "{}") {
			for _, part := range strings.Split(decodeSegment(s), "/") {
				if part != "" {
					segments = append(segments, part)
				}
			}
			continue
		}
		segments = append(segments, s)
	}
	if len(segments) == 0 {
		return ""
	}
	firstParam := -1
	for i, s := range segments {
		if segmentHasParam(s) {
			firstParam = i
			break
		}
	}
	// Collect every action candidate, then let the most
	// destructive win: /{id}/approve/delete and
	// /archive/{id}/delete are deletes, not writes.
	var candidates []string
	collect := func(word string) {
		if word != "" {
			candidates = append(candidates, word)
		}
	}
	if firstParam < 0 {
		for i, segment := range segments {
			if i == len(segments)-1 {
				collect(actionWordIn(segment))
			} else {
				collect(exactActionWord(segment))
				collect(colonActionWord(segment))
				collect(verbNounActionWord(segment))
			}
		}
	} else {
		// Exact action segments anywhere before the first
		// parameter are the legacy destructive-GET shape
		// (/admin/delete/notes/{id}); a multi-word
		// collection there (/delete-requests/{id}) is not.
		// A custom-method suffix counts too
		// (/notes:delete/{id}).
		for i := 0; i < firstParam; i++ {
			collect(exactActionWord(segments[i]))
			collect(colonActionWord(segments[i]))
			collect(verbNounActionWord(segments[i]))
		}
		for i := firstParam; i < len(segments); i++ {
			words := actionWords(decodeSegment(stripParams(segments[i])))
			if len(words) > 1 && i+1 < len(segments) && segmentHasParam(segments[i+1]) {
				continue // subcollection name, not an action
			}
			for _, word := range words {
				if deleteWords[word] || mutatingWords[word] {
					candidates = append(candidates, word)
				}
			}
		}
	}
	for _, word := range candidates {
		if deleteWords[word] {
			return word
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return ""
}

// colonActionWord returns the action word of a
// custom-method suffix (notes:delete), if any.
func colonActionWord(segment string) string {
	i := strings.LastIndex(segment, ":")
	if i <= 0 || i == len(segment)-1 {
		return ""
	}
	suffix := strings.ToLower(decodeSegment(segment[i+1:]))
	if deleteWords[suffix] || mutatingWords[suffix] {
		return suffix
	}
	return ""
}

func actionWordIn(segment string) string {
	for _, word := range actionWords(decodeSegment(stripParams(segment))) {
		if deleteWords[word] || mutatingWords[word] {
			return word
		}
	}
	return ""
}

// verbNounActionWord returns the action word of a
// legacy verb-noun segment before the parameter
// (/delete-user/{id}, /approve-order/{id},
// /admin/deleteUser/{id}, /notes/delete.json/{id} —
// review 2026-12-30). A plural final word is a noun
// compound naming a collection (/delete-requests/{id},
// /merge-requests/{id}), not an action. A trailing
// action word counts too (/user-delete/{id}).
func verbNounActionWord(segment string) string {
	words := actionWords(decodeSegment(segment))
	if len(words) < 2 {
		return ""
	}
	first, last := words[0], words[len(words)-1]
	if (deleteWords[first] || mutatingWords[first]) &&
		!strings.HasSuffix(last, "s") {
		return first
	}
	if deleteWords[last] || mutatingWords[last] {
		return last
	}
	return ""
}

// exactActionWord returns the word when the segment is
// exactly one action word and nothing else.
func exactActionWord(segment string) string {
	words := actionWords(decodeSegment(segment))
	if len(words) == 1 && (deleteWords[words[0]] || mutatingWords[words[0]]) {
		return words[0]
	}
	return ""
}

// actionWords splits on non-alphanumerics and camel humps:
// "deleteNote", "delete-note", "notes:delete" all yield
// "delete"; "deleted" stays one word.
func actionWords(s string) []string {
	var words []string
	var cur []rune
	prevLower := false
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			flush()
			prevLower = false
			continue
		}
		if prevLower && r >= 'A' && r <= 'Z' {
			flush()
		}
		cur = append(cur, r)
		prevLower = r >= 'a' && r <= 'z'
	}
	flush()
	return words
}
