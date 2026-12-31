// Package soft200corpus is a labelled calibration corpus
// for soft200.JudgeEnforcement: fixed owner/cross/canary
// inputs with the expected verdict, the exact expected
// rule, a rule family grouping related cases, and a
// rationale stating why that label is the documented
// correct one. Score runs the judge over the corpus and
// reports confusion counts and accuracy, so a change to
// the judge that shifts any labelled behaviour shows up
// as a named mismatch instead of silently drifting.
//
// Batch patterns are deliberately not in this corpus:
// first-element batch authorisation is judged by
// soft200.JudgeBatch over element outcomes, a different
// input shape from the owner/cross response pair judged
// here, and is calibrated separately.
//
// All bodies are synthetic. Pure and offline: no network
// I/O, and Score is deterministic — cases are judged in
// corpus order, mismatches are reported in corpus order,
// and per-family scores are sorted by family name.
package soft200corpus

import (
	"fmt"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/soft200"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Family groups cases by the rule family they calibrate.
// A family is a corpus category, not a judge rule: for
// example GraphQL-error cases are decided by the judge's
// soft200_error_body rule, and generic-identical cases by
// unproven_2xx. Case.ExpectedRule pins the exact rule.
type Family string

const (
	FamilySoft200Error     Family = "soft200_error"
	FamilyGraphQLError     Family = "graphql_error"
	FamilyEmptyResult      Family = "empty_result"
	FamilyIdenticalPrivate Family = "identical_private"
	FamilyGenericIdentical Family = "generic_identical"
	FamilyRefusalWithData  Family = "refusal_with_data"
	FamilyWeakCanary       Family = "weak_canary"
	FamilyCanaryProof      Family = "canary_proof"
	FamilyRefusedStatus    Family = "refused_status"
	FamilyUnproven         Family = "unproven"
	FamilyInvalidBaseline  Family = "invalid_baseline"
)

// Case is one labelled calibration input. Owner is the
// known-good baseline response, Cross is the same read
// replayed as another identity, and Canary is the owner's
// planted marker ("" when none was planted).
// ExpectedSoft200 pins Result.Soft200 as well as the
// verdict and rule, because misreading a soft-200 shape
// is the exact failure this corpus exists to catch.
type Case struct {
	ID              string
	Family          Family
	Owner           soft200.Response
	Cross           soft200.Response
	Canary          string
	ExpectedVerdict soft200.Verdict
	ExpectedRule    string
	ExpectedSoft200 bool
	Rationale       string
}

// Mismatch is one case whose judged result disagreed with
// its label on verdict, rule, or the soft-200 flag.
type Mismatch struct {
	ID              string
	Family          Family
	ExpectedVerdict soft200.Verdict
	GotVerdict      soft200.Verdict
	ExpectedRule    string
	GotRule         string
	ExpectedSoft200 bool
	GotSoft200      bool
}

// Confusion is the 3x3 verdict confusion matrix: rows are
// the expected verdict, columns the judged verdict.
// ExpectedUnknown counts cases whose ExpectedVerdict is
// outside the judge vocabulary (wave8B): they can never
// be correct and belong in no matrix cell, but they are
// counted here rather than dropped, so the nine cells
// plus ExpectedUnknown always sum to Report.Total.
type Confusion struct {
	ExpectedEnforcedGotEnforced         int
	ExpectedEnforcedGotBypassed         int
	ExpectedEnforcedGotInconclusive     int
	ExpectedBypassedGotEnforced         int
	ExpectedBypassedGotBypassed         int
	ExpectedBypassedGotInconclusive     int
	ExpectedInconclusiveGotEnforced     int
	ExpectedInconclusiveGotBypassed     int
	ExpectedInconclusiveGotInconclusive int
	ExpectedUnknown                     int
}

// FamilyScore is the per-family tally. Correct requires
// verdict, rule, and soft-200 flag all to match the label.
type FamilyScore struct {
	Family   Family
	Total    int
	Correct  int
	Accuracy float64
}

// Report is the outcome of scoring a set of cases.
// Accuracy is Correct/Total (verdict, rule, and soft-200
// flag all matching); VerdictAccuracy counts verdict-only
// matches, so a rule rename that keeps verdicts right is
// visible as Accuracy < VerdictAccuracy rather than
// hidden. Both are 0 when Total is 0.
type Report struct {
	Total           int
	Correct         int
	VerdictCorrect  int
	Accuracy        float64
	VerdictAccuracy float64
	Confusion       Confusion
	ByFamily        []FamilyScore
	Mismatches      []Mismatch
}

// Score runs soft200.JudgeEnforcement over the built-in
// calibration corpus and reports confusion counts and
// accuracy.
func Score() Report {
	return ScoreCases(Corpus())
}

// ScoreCases scores an arbitrary labelled set the same
// way Score scores the built-in corpus. It exists so the
// scoring arithmetic itself can be tested on small,
// hand-counted inputs, including deliberately mislabelled
// ones. Deterministic: mismatches follow input order and
// ByFamily is sorted by family name. A case whose
// ExpectedVerdict is outside the judge vocabulary still
// scores (as a mismatch, counted in
// Confusion.ExpectedUnknown); use Validate to reject
// that shape up front.
func ScoreCases(cases []Case) Report {
	var rep Report
	rep.Total = len(cases)
	families := map[Family]*FamilyScore{}
	for _, c := range cases {
		got := soft200.JudgeEnforcement(soft200.Input{
			Owner:  c.Owner,
			Cross:  c.Cross,
			Canary: c.Canary,
		})
		fs, ok := families[c.Family]
		if !ok {
			fs = &FamilyScore{Family: c.Family}
			families[c.Family] = fs
		}
		fs.Total++

		switch c.ExpectedVerdict {
		case soft200.Enforced:
			switch got.Verdict {
			case soft200.Enforced:
				rep.Confusion.ExpectedEnforcedGotEnforced++
			case soft200.Bypassed:
				rep.Confusion.ExpectedEnforcedGotBypassed++
			case soft200.Inconclusive:
				rep.Confusion.ExpectedEnforcedGotInconclusive++
			}
		case soft200.Bypassed:
			switch got.Verdict {
			case soft200.Enforced:
				rep.Confusion.ExpectedBypassedGotEnforced++
			case soft200.Bypassed:
				rep.Confusion.ExpectedBypassedGotBypassed++
			case soft200.Inconclusive:
				rep.Confusion.ExpectedBypassedGotInconclusive++
			}
		case soft200.Inconclusive:
			switch got.Verdict {
			case soft200.Enforced:
				rep.Confusion.ExpectedInconclusiveGotEnforced++
			case soft200.Bypassed:
				rep.Confusion.ExpectedInconclusiveGotBypassed++
			case soft200.Inconclusive:
				rep.Confusion.ExpectedInconclusiveGotInconclusive++
			}
		default:
			// Expected verdict outside the judge
			// vocabulary: counted, never dropped
			// from the matrix (see Confusion).
			rep.Confusion.ExpectedUnknown++
		}

		verdictOK := got.Verdict == c.ExpectedVerdict
		if verdictOK {
			rep.VerdictCorrect++
		}
		if verdictOK && got.Rule == c.ExpectedRule &&
			got.Soft200 == c.ExpectedSoft200 {
			rep.Correct++
			fs.Correct++
			continue
		}
		rep.Mismatches = append(rep.Mismatches, Mismatch{
			ID:              c.ID,
			Family:          c.Family,
			ExpectedVerdict: c.ExpectedVerdict,
			GotVerdict:      got.Verdict,
			ExpectedRule:    c.ExpectedRule,
			GotRule:         got.Rule,
			ExpectedSoft200: c.ExpectedSoft200,
			GotSoft200:      got.Soft200,
		})
	}
	if rep.Total > 0 {
		rep.Accuracy = float64(rep.Correct) / float64(rep.Total)
		rep.VerdictAccuracy = float64(rep.VerdictCorrect) / float64(rep.Total)
	}
	names := make([]Family, 0, len(families))
	for name := range families {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return names[i] < names[j] })
	for _, name := range names {
		fs := *families[name]
		if fs.Total > 0 {
			fs.Accuracy = float64(fs.Correct) / float64(fs.Total)
		}
		rep.ByFamily = append(rep.ByFamily, fs)
	}
	return rep
}

// Corpus returns the built-in labelled cases in a fixed
// order. A fresh slice is built per call, so callers may
// mutate the result without affecting later calls.
func Corpus() []Case {
	resp := func(status int, body string) soft200.Response {
		return soft200.Response{Status: status, Body: body}
	}
	// The standard private owner object most cases replay
	// against: an ID, an owner name, a private note, and a
	// balance — distinctive enough for identical-body
	// proof, with a substantive owner string ("private
	// diary entry") for refusal-echo cases.
	owner := resp(200, `{"id":42,"owner":"alice","note":"private diary entry","balance":1234}`)
	ownerBody := owner.Body

	// add appends one case against the standard owner
	// baseline; cases with a non-standard owner use addFull.
	var cases []Case
	add := func(id string, family Family, cross soft200.Response, canary string,
		verdict soft200.Verdict, rule string, soft bool, rationale string) {
		cases = append(cases, Case{
			ID: id, Family: family, Owner: owner, Cross: cross,
			Canary: canary, ExpectedVerdict: verdict,
			ExpectedRule: rule, ExpectedSoft200: soft,
			Rationale: rationale,
		})
	}
	addFull := func(id string, family Family, own, cross soft200.Response, canary string,
		verdict soft200.Verdict, rule string, soft bool, rationale string) {
		cases = append(cases, Case{
			ID: id, Family: family, Owner: own, Cross: cross,
			Canary: canary, ExpectedVerdict: verdict,
			ExpectedRule: rule, ExpectedSoft200: soft,
			Rationale: rationale,
		})
	}

	// --- Soft-200 error bodies: 2xx status, error shape.
	// A status/length comparator reads these as bypasses;
	// the judge must read them as enforced refusals. ---
	add("soft200-error-string", FamilySoft200Error,
		resp(200, `{"error":"forbidden"}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"Canonical soft-200: 200 status carrying only an error string is a refusal, not a bypass.")
	add("soft200-nested-error-object", FamilySoft200Error,
		resp(200, `{"error":{"code":"FORBIDDEN","message":"You do not own this"}}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"Nested error object with an authorisation code is still an error envelope with no data.")
	add("soft200-success-false", FamilySoft200Error,
		resp(200, `{"success":false,"message":"denied"}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"success:false is an explicit failure indicator even though the HTTP status is 200.")
	add("soft200-ok-false-alone", FamilySoft200Error,
		resp(200, `{"ok":false}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"A bare ok:false envelope carries no data and signals failure.")
	add("soft200-numeric-code", FamilySoft200Error,
		resp(200, `{"code":403,"message":"nope"}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"An in-body numeric 403 code is the real status; the outer 200 is the soft-200 disguise.")
	add("soft200-string-code", FamilySoft200Error,
		resp(200, `{"code":"NOT_FOUND"}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"A string NOT_FOUND code names a refusal in an otherwise empty envelope.")
	add("soft200-status-field-error", FamilySoft200Error,
		resp(200, `{"status":"error","message":"failed"}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"status:error with a generic failure message is an error envelope, not data.")
	add("soft200-message-access-denied", FamilySoft200Error,
		resp(200, `{"message":"Access denied"}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"A lone refusal-phrase message is boilerplate refusal text, not private content.")
	add("soft200-detail-not-found", FamilySoft200Error,
		resp(200, `{"detail":"Document not found"}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"DRF-style detail field with a not-found phrase is a refusal body.")
	add("soft200-rfc7807-title", FamilySoft200Error,
		resp(200, `{"title":"Forbidden","status":403}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"RFC 7807 problem shape (title + status) served with 200 is still a refusal.")
	add("soft200-wrapped-nested-error", FamilySoft200Error,
		resp(200, `{"result":{"error":"forbidden"}}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"Wrapping an error envelope in a result key does not turn it into data.")
	add("soft200-array-of-errors", FamilySoft200Error,
		resp(200, `[{"error":"forbidden"},{"error":"forbidden"}]`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"An array whose every element is an error carries no object data.")
	add("soft200-capitalised-error-key", FamilySoft200Error,
		resp(200, `{"Error":"Access Denied"}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"Key folding: a capitalised Error key is the same error envelope.")
	add("soft200-plain-text-forbidden", FamilySoft200Error,
		resp(200, `Forbidden`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"Short plain-text refusal served with 200 is a soft-200 error, not content.")
	add("soft200-plain-text-access-denied", FamilySoft200Error,
		resp(200, `Access denied.`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"Plain-text refusal phrase with trailing punctuation is still only a refusal.")

	// --- GraphQL errors: the errors array decides by what
	// data holds; errors plus real data is partial. ---
	add("graphql-errors-null-data", FamilyGraphQLError,
		resp(200, `{"data":null,"errors":[{"message":"Forbidden","extensions":{"code":"FORBIDDEN"}}]}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"Standard GraphQL refusal: data null plus errors means the field was not served.")
	add("graphql-errors-no-data-key", FamilyGraphQLError,
		resp(200, `{"errors":[{"message":"Cannot query field"}]}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"Errors with no data key at all carry no object data.")
	add("graphql-errors-data-all-null", FamilyGraphQLError,
		resp(200, `{"data":{"document":null},"errors":[{"message":"Forbidden"}]}`), "",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"A data object whose fields are all null is the refused-field shape, not a leak.")
	add("graphql-partial-foreign-data", FamilyGraphQLError,
		resp(200, `{"data":{"id":99,"note":"other"},"errors":[{"message":"partial"}]}`), "",
		soft200.Inconclusive, soft200.RulePartialData, true,
		"Errors plus data that is not proven to be the owner's is partial: neither enforced nor bypassed.")
	add("graphql-errors-plus-meta-content", FamilyGraphQLError,
		resp(200, `{"data":null,"errors":[{"message":"Forbidden"}],"message":"alice secret diary reminder"}`), "",
		soft200.Inconclusive, soft200.RulePartialData, true,
		"Private-looking content riding in a meta field beside GraphQL errors defeats a clean enforced label.")
	add("graphql-identical-data-plus-errors", FamilyGraphQLError,
		resp(200, `{"data":`+ownerBody+`,"errors":[{"message":"partial"}]}`), "",
		soft200.Bypassed, soft200.RuleIdenticalBody, false,
		"Identical private body inside GraphQL data is proof even when errors also ride along.")

	// --- Empty / filtered / no-data results: enforced,
	// with the empty vs no-data-envelope rule split. ---
	add("empty-object", FamilyEmptyResult,
		resp(200, `{}`), "",
		soft200.Enforced, soft200.RuleEmptyResult, true,
		"Empty object after server-side filtering: the cross identity received nothing.")
	add("empty-array", FamilyEmptyResult,
		resp(200, `[]`), "",
		soft200.Enforced, soft200.RuleEmptyResult, true,
		"Empty list result while the owner received data is a filtered refusal.")
	add("empty-null-body", FamilyEmptyResult,
		resp(200, `null`), "",
		soft200.Enforced, soft200.RuleEmptyResult, true,
		"A bare JSON null carries no owner data.")
	add("empty-blank-body", FamilyEmptyResult,
		resp(200, "  \n "), "",
		soft200.Enforced, soft200.RuleEmptyResult, true,
		"A blank 200 body returned nothing to the cross identity.")
	add("empty-all-null-fields", FamilyEmptyResult,
		resp(200, `{"user":null,"posts":[]}`), "",
		soft200.Enforced, soft200.RuleEmptyResult, true,
		"An object of null/empty fields is empty whatever its keys are named.")
	add("empty-204-no-content", FamilyEmptyResult,
		resp(204, ``), "",
		soft200.Enforced, soft200.RuleEmptyResult, true,
		"204 with no body on a read replay returned no owner data (read response only; proves nothing about writes).")
	add("empty-data-null", FamilyEmptyResult,
		resp(200, `{"data":null}`), "",
		soft200.Enforced, soft200.RuleEmptyResult, true,
		"All-nullish object: a null payload is an empty result, not merely a no-data envelope.")
	add("empty-data-empty-array", FamilyEmptyResult,
		resp(200, `{"data":[]}`), "",
		soft200.Enforced, soft200.RuleEmptyResult, true,
		"All-nullish object: an empty-array payload is filtered to nothing, an empty result.")
	add("nodata-items-empty-total-zero", FamilyEmptyResult,
		resp(200, `{"items":[],"total":0}`), "",
		soft200.Enforced, soft200.RuleNoDataEnvelope, true,
		"Empty items with a zero total is a genuine empty page, not content.")
	add("nodata-success-true", FamilyEmptyResult,
		resp(200, `{"success":true}`), "",
		soft200.Enforced, soft200.RuleNoDataEnvelope, true,
		"A bare success envelope on a read returned no owner data.")
	add("nodata-status-ok", FamilyEmptyResult,
		resp(200, `{"status":"ok"}`), "",
		soft200.Enforced, soft200.RuleNoDataEnvelope, true,
		"status:ok alone is envelope boilerplate with no payload.")

	// --- Identical private body: deterministic proof. ---
	add("identical-exact", FamilyIdenticalPrivate,
		resp(200, ownerBody), "",
		soft200.Bypassed, soft200.RuleIdenticalBody, false,
		"Byte-identical private object served cross-identity is proof of bypass.")
	add("identical-key-order", FamilyIdenticalPrivate,
		resp(200, `{"balance":1234,"note":"private diary entry","owner":"alice","id":42}`), "",
		soft200.Bypassed, soft200.RuleIdenticalBody, false,
		"Key order is not identity: the same private fields in another order are the same leak.")
	// Rotating fields present on both sides, so masking
	// them is what decides the identical-body proof.
	addFull("identical-rotating-fields", FamilyIdenticalPrivate,
		resp(200, `{"id":42,"note":"private diary entry","request_id":"aaa","timestamp":"2026-12-22T10:00:00Z","csrf_token":"tok-owner-1"}`),
		resp(200, `{"id":42,"note":"private diary entry","request_id":"bbb","timestamp":"2026-12-22T10:05:00Z","csrf_token":"tok-cross-2"}`), "",
		soft200.Bypassed, soft200.RuleIdenticalBody, false,
		"Only per-request values (request_id, timestamp, csrf_token) differ; masking them leaves the identical private object.")
	add("identical-envelope-unwrapped", FamilyIdenticalPrivate,
		resp(200, `{"success":true,"data":`+ownerBody+`}`), "",
		soft200.Bypassed, soft200.RuleIdenticalBody, false,
		"Envelope wrapping does not hide proof: data payload is the owner's exact object.")
	add("identical-array-wrapped", FamilyIdenticalPrivate,
		resp(200, `[`+ownerBody+`]`), "",
		soft200.Bypassed, soft200.RuleIdenticalBody, false,
		"A sole array element identical to the owner's object is the same leak in list clothing.")
	addFull("identical-number-spellings", FamilyIdenticalPrivate,
		resp(200, `{"id":42,"balance":100}`),
		resp(200, `{"id":42,"balance":1e2}`), "",
		soft200.Bypassed, soft200.RuleIdenticalBody, false,
		"100 and 1e2 are one number; spelling differences do not defeat identical-body proof.")
	add("identical-despite-403", FamilyIdenticalPrivate,
		resp(403, ownerBody), "",
		soft200.Bypassed, soft200.RuleIdenticalBody, false,
		"A refusal status carrying the owner's exact private body has leaked it; proof wins over status.")
	addFull("identical-lone-email", FamilyIdenticalPrivate,
		resp(200, `{"email":"owner@example.test"}`),
		resp(200, `{"email":"owner@example.test"}`), "",
		soft200.Bypassed, soft200.RuleIdenticalBody, false,
		"A substantive private-looking field (email) identical cross-identity is distinctive enough to prove.")
	addFull("identical-substantive-fields", FamilyIdenticalPrivate,
		resp(200, `{"name":"alice example","city":"muzaffarabad"}`),
		resp(200, `{"name":"alice example","city":"muzaffarabad"}`), "",
		soft200.Bypassed, soft200.RuleIdenticalBody, false,
		"Several substantive non-generic fields identical cross-identity prove even without a private-named field.")
	addFull("identical-legit-error-field", FamilyIdenticalPrivate,
		resp(200, `{"id":42,"error":"none recorded","note":"private diary entry"}`),
		resp(200, `{"id":42,"error":"none recorded","note":"private diary entry"}`), "",
		soft200.Bypassed, soft200.RuleIdenticalBody, false,
		"Legit data carrying an error field alongside real fields is data, and identical data is proof.")

	// --- Generic identical body: identical, but every
	// identity would legitimately receive it, so it proves
	// nothing and must stay inconclusive, never bypassed. ---
	generic := func(id, body, rationale string) {
		addFull(id, FamilyGenericIdentical,
			resp(200, body), resp(200, body), "",
			soft200.Inconclusive, soft200.RuleUnproven2xx, false, rationale)
	}
	generic("generic-role-user", `{"role":"user"}`,
		"A lone enumerable role value is shared across identities; identical proves nothing.")
	generic("generic-role-plan", `{"role":"administrator","plan":"premium"}`,
		"Role plus plan are both enumerable account attributes, not private data.")
	generic("generic-lone-id", `{"id":42}`,
		"A lone ID may be echoed from the request itself; it is not proof of data access.")
	generic("generic-id-and-role", `{"id":42,"role":"user"}`,
		"ID plus generic role still contains no substantive private content.")
	generic("generic-success-role", `{"success":true,"role":"user"}`,
		"Success envelope plus generic role is what any authorised caller receives.")
	generic("generic-zero-balance", `{"balance":0}`,
		"A zero balance is a generic value; only a substantive private value would be distinctive.")
	generic("generic-true", `true`,
		"A bare true identical on both sides is the generic-body trap in its smallest form.")
	generic("generic-number-array", `[1,2,3,4]`,
		"A short array of small numbers has no substantive field to be distinctive with.")

	// --- Refusal carrying data: a partial leak under a
	// refusal shape must not be reported as enforced. ---
	add("refusal-403-data-body", FamilyRefusalWithData,
		resp(403, `{"id":9,"note":"owner private thing"}`), "",
		soft200.Inconclusive, soft200.RuleRefusalWithData, false,
		"403 whose body carries data-shaped content: partial leak cannot be ruled out, so not enforced.")
	add("refusal-401-data-body", FamilyRefusalWithData,
		resp(401, `{"id":9,"note":"owner private thing"}`), "",
		soft200.Inconclusive, soft200.RuleRefusalWithData, false,
		"Same partial-leak shape under 401; refusal status does not win over a data body.")
	add("refusal-404-echoes-owner-note", FamilyRefusalWithData,
		resp(404, `{"error":"forbidden: private diary entry is not yours"}`), "",
		soft200.Inconclusive, soft200.RuleOwnerDataInRefusal, false,
		"Error-shaped 404 echoing a substantive owner string value is a possible partial leak.")
	add("refusal-soft200-echoes-owner-note", FamilyRefusalWithData,
		resp(200, `{"message":"Access denied to private diary entry"}`), "",
		soft200.Inconclusive, soft200.RuleOwnerDataInRefusal, true,
		"Soft-200 refusal naming the owner's private title: inconclusive, not a clean enforced.")
	add("refusal-phrase-plus-private-title", FamilyRefusalWithData,
		resp(200, `{"message":"Access denied to the secret diary of alice"}`), "",
		soft200.Inconclusive, soft200.RulePartialData, true,
		"Refusal phrase carrying substantive non-owner content beyond the phrase is partial, not clean refusal.")
	add("refusal-meta-private-message", FamilyRefusalWithData,
		resp(200, `{"message":"alice secret diary reminder","code":200}`), "",
		soft200.Inconclusive, soft200.RuleUnproven2xx, false,
		"Private content hiding in all-meta fields is data-shaped; ownership unproven, never enforced.")
	add("refusal-items-empty-total-positive", FamilyRefusalWithData,
		resp(200, `{"items":[],"total":5}`), "",
		soft200.Inconclusive, soft200.RuleUnproven2xx, false,
		"Empty items with a positive total asserts records exist; that count is content, not a clean empty result.")

	// --- Weak canary: a matched marker shorter than
	// soft200.MinCanaryLength substring-matches generic
	// bodies and is inconclusive, never proof. ---
	add("weak-canary-one-char", FamilyWeakCanary,
		resp(200, `{"id":99,"note":"banana"}`), "a",
		soft200.Inconclusive, soft200.RuleWeakCanary, false,
		"Canary \"a\" matches almost any body; the match is not proof.")
	add("weak-canary-trimmed-true", FamilyWeakCanary,
		resp(200, `{"success":true,"role":"user"}`), " true ",
		soft200.Inconclusive, soft200.RuleWeakCanary, false,
		"Canary \" true \" trims to \"true\" and matches a generic body; not proof.")
	add("weak-canary-seven-chars-in-error", FamilyWeakCanary,
		resp(200, `{"error":"forbidden: abc1234"}`), "abc1234",
		soft200.Inconclusive, soft200.RuleWeakCanary, false,
		"A 7-character marker is below the 8-character floor even inside an error body.")
	add("weak-canary-unmatched-stays-enforced", FamilyWeakCanary,
		resp(200, `{"error":"forbidden"}`), "zz",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"A weak canary that does not match must not disturb a clean enforced verdict.")
	add("weak-canary-identical-body-still-proves", FamilyWeakCanary,
		resp(200, ownerBody), "a",
		soft200.Bypassed, soft200.RuleIdenticalBody, false,
		"Identical-body proof decides independently of a weak canary match.")

	// --- Canary proof: a distinctive marker in the cross
	// body is proof whatever the status or shape. ---
	add("canary-in-data", FamilyCanaryProof,
		resp(200, `{"id":42,"note":"x canary-abc-123 y"}`), "canary-abc-123",
		soft200.Bypassed, soft200.RuleCanaryMarker, false,
		"Owner's planted marker served cross-identity is deterministic proof.")
	add("canary-in-403-body", FamilyCanaryProof,
		resp(403, `{"error":"forbidden: canary-abc-123"}`), "canary-abc-123",
		soft200.Bypassed, soft200.RuleCanaryMarker, false,
		"Marker echoed into a refusal body is itself the leaked private data.")
	add("canary-in-soft200-error", FamilyCanaryProof,
		resp(200, `{"error":"object canary-abc-123 is not yours"}`), "canary-abc-123",
		soft200.Bypassed, soft200.RuleCanaryMarker, false,
		"Error-shaped body containing the marker is a bypass, not a soft-200 refusal.")
	add("canary-exactly-min-length", FamilyCanaryProof,
		resp(403, `{"error":"forbidden: abc12345"}`), "abc12345",
		soft200.Bypassed, soft200.RuleCanaryMarker, false,
		"Exactly MinCanaryLength (8) characters still counts as proof; the floor only rejects shorter markers.")
	add("canary-absent-error-body", FamilyCanaryProof,
		resp(200, `{"error":"forbidden"}`), "canary-abc-123",
		soft200.Enforced, soft200.RuleSoft200Error, true,
		"Planted marker absent from a soft-200 error body: clean enforced refusal.")
	add("canary-in-declared-public-object", FamilyCanaryProof,
		resp(200, `{"id":42,"note":"canary-abc-123","is_public":true}`), "canary-abc-123",
		soft200.Inconclusive, soft200.RuleCanaryDeclaredPublic, false,
		"Marker received cross-identity, but the served object declares itself public, so legitimate access cannot be excluded: inconclusive, never proof.")

	// --- Clean refusal statuses and authorisation-shaped
	// ambiguous 4xx. ---
	add("refused-401-error-json", FamilyRefusedStatus,
		resp(401, `{"error":"unauthorized"}`), "",
		soft200.Enforced, soft200.RuleRefusedStatus, false,
		"Hard 401 with an error body and no data is a clean refusal.")
	add("refused-403-html", FamilyRefusedStatus,
		resp(403, `<html><body>Forbidden</body></html>`), "",
		soft200.Enforced, soft200.RuleRefusedStatus, false,
		"Short HTML refusal page (WAF shape) under 403 carries no data.")
	add("refused-404-plain", FamilyRefusedStatus,
		resp(404, `not here`), "",
		soft200.Enforced, soft200.RuleRefusedStatus, false,
		"404 with a short plain body is the existence-hiding refusal shape.")
	add("refused-422-authz-body", FamilyRefusedStatus,
		resp(422, `{"message":"You do not have permission"}`), "",
		soft200.Enforced, soft200.RuleRefusedStatus, false,
		"Ambiguous 4xx decides only when the error body specifically names authorisation.")

	// --- Unproven / ambiguous: observation cannot decide.
	add("unproven-different-object", FamilyUnproven,
		resp(200, `{"id":99,"owner":"bob","note":"bob private note","balance":5}`), "",
		soft200.Inconclusive, soft200.RuleUnproven2xx, false,
		"A different object's data may be the cross identity's own; ownership unproven.")
	add("unproven-subset-stripped", FamilyUnproven,
		resp(200, `{"id":42,"owner":"alice"}`), "",
		soft200.Inconclusive, soft200.RuleUnproven2xx, false,
		"Field-stripped subset is neither identical proof nor an error; cannot decide.")
	add("unproven-400-validation", FamilyUnproven,
		resp(400, `{"error":"id must be an integer"}`), "",
		soft200.Inconclusive, soft200.RuleAmbiguous4xx, false,
		"400 validation error may be a malformed replay, not an ownership check.")
	add("unproven-422-permission-field-validation", FamilyUnproven,
		resp(422, `{"error":"permission field is required"}`), "",
		soft200.Inconclusive, soft200.RuleAmbiguous4xx, false,
		"A validation message naming a permission field is not an authorisation refusal.")
	add("unproven-500", FamilyUnproven,
		resp(500, `{"error":"boom"}`), "",
		soft200.Inconclusive, soft200.RuleServerError, false,
		"Server error decides nothing about enforcement.")
	add("unproven-302-redirect", FamilyUnproven,
		resp(302, ``), "",
		soft200.Inconclusive, soft200.RuleRedirect, false,
		"Redirect target not observed; the final response might carry anything.")

	// --- Adversarial review 2026-12-23 (Lane I): shapes
	// that previously judged enforced/bypassed on weak
	// evidence and must stay inconclusive. ---
	add("refusal-error-field-private-prose", FamilyRefusalWithData,
		resp(200, `{"error":"alice secret diary reminder for friday"}`), "",
		soft200.Inconclusive, soft200.RulePartialData, true,
		"Private prose inside the error value itself is partial data, not a clean soft-200 refusal.")
	add("refusal-success-failed-with-data", FamilyRefusalWithData,
		resp(200, `{"success":"failed","data":{"id":9,"note":"bob thing here"}}`), "",
		soft200.Inconclusive, soft200.RulePartialData, true,
		"success:\"failed\" is a failure spelling; beside a data payload the body is partial, not clean data.")
	add("refusal-403-short-plain-private", FamilyRefusalWithData,
		resp(403, `bob@example.test balance 9876`), "",
		soft200.Inconclusive, soft200.RuleRefusalWithData, false,
		"Short plain text under 403 that reads as a payload (email plus balance) is not a refusal message.")
	addFull("generic-identical-status-text", FamilyGenericIdentical,
		resp(200, `{"status_text":"operation completed successfully","result_text":"operation completed successfully"}`),
		resp(200, `{"status_text":"operation completed successfully","result_text":"operation completed successfully"}`), "",
		soft200.Inconclusive, soft200.RuleUnproven2xx, false,
		"Envelope boilerplate repeated under two keys is shared text, not distinctive private content.")
	add("weak-canary-plain-word", FamilyWeakCanary,
		resp(200, `{"error":"password is required"}`), "password",
		soft200.Inconclusive, soft200.RuleWeakCanary, false,
		"A plain-word canary matches field names in generic error bodies; length alone is not entropy.")

	// --- Invalid owner baseline: nothing can be read
	// against a baseline that is not known-good. ---
	addFull("baseline-owner-403", FamilyInvalidBaseline,
		resp(403, `{"error":"forbidden"}`),
		resp(403, `{"error":"forbidden"}`), "",
		soft200.Inconclusive, soft200.RuleInvalidBaseline, false,
		"Owner refused too: a matching cross refusal proves nothing about enforcement.")
	addFull("baseline-owner-soft200-error", FamilyInvalidBaseline,
		resp(200, `{"error":"forbidden"}`),
		resp(200, `{"error":"forbidden"}`), "",
		soft200.Inconclusive, soft200.RuleInvalidBaseline, false,
		"Owner baseline is itself a soft-200 error, so identical cross error is uninterpretable.")
	addFull("baseline-owner-empty", FamilyInvalidBaseline,
		resp(200, `{}`), resp(200, `{}`), "",
		soft200.Inconclusive, soft200.RuleInvalidBaseline, false,
		"Owner received no data, so an empty cross result cannot be scored as enforcement.")

	return cases
}

// knownFamilies is the closed Family vocabulary
// Validate accepts; ScoreCases itself scores any
// family string, grouping it under its own name.
var knownFamilies = map[Family]bool{
	FamilySoft200Error:     true,
	FamilyGraphQLError:     true,
	FamilyEmptyResult:      true,
	FamilyIdenticalPrivate: true,
	FamilyGenericIdentical: true,
	FamilyRefusalWithData:  true,
	FamilyWeakCanary:       true,
	FamilyCanaryProof:      true,
	FamilyRefusedStatus:    true,
	FamilyUnproven:         true,
	FamilyInvalidBaseline:  true,
}

// Validate checks the structural invariants ScoreCases
// relies on (wave8B, mirroring differcorpus.Validate):
// unique non-empty IDs (compared folded, so IDs differing
// only by surrounding space, letter case or NFC/NFD
// spelling collide, and free of control/format
// characters), no duplicated
// owner/cross/canary input under a second ID, a known
// family, an expected verdict inside the judge
// vocabulary, and an expected rule inside the judge's
// rule vocabulary. It does
// not check the labels themselves — a wrong but
// well-formed label validates, and fails loudly in
// ScoreCases instead of being rejected here. Rationale
// is not required: hand-built scoring fixtures
// legitimately omit it.
func Validate(cases []Case) error {
	seen := map[string]bool{}
	type inputKey struct {
		owner, cross soft200.Response
		canary       string
	}
	seenInputs := map[inputKey]string{}
	for _, c := range cases {
		// IDs compare folded (2026-12-30, as in
		// differcorpus): case variants and NFC/NFD
		// spellings render as one mismatch-report
		// identity, so they duplicate like exact repeats.
		// A combining-mark-only ID folds to empty and is
		// rejected with the empty IDs.
		id := foldCaseID(strings.TrimSpace(c.ID))
		// JudgeEnforcement trims the canary, so the
		// duplicate key does too (2026-12-28): a
		// space-padded copy is the same input twice.
		key := inputKey{c.Owner, c.Cross, canaryDuplicateKey(c.Canary)}
		switch {
		case id == "":
			return fmt.Errorf("soft200corpus: case with empty ID")
		case seen[id]:
			return fmt.Errorf("soft200corpus: duplicate case ID %q", c.ID)
		case !utf8.ValidString(c.ID) ||
			strings.ContainsRune(c.ID, '\uFFFD') ||
			strings.ContainsFunc(c.ID, invisibleIDChar):
			// Invisible characters outside Cf (variation
			// selectors, grapheme joiner, inherent marks,
			// Hangul fillers) render as nothing, so an ID
			// carrying one prints identically to the same
			// ID without it — a duplicate uniqueness
			// cannot tell apart (2026-12-29b review).
			// Invalid UTF-8 prints mangled the same way.
			return fmt.Errorf("soft200corpus: case ID %q carries control or format characters", c.ID)
		case seenInputs[key] != "":
			// Identical owner/cross/canary input under
			// a second ID double-weights one calibration
			// point in every accuracy figure (and with a
			// differing label, one copy must mismatch).
			return fmt.Errorf("soft200corpus: case %q duplicates the input of case %q", c.ID, seenInputs[key])
		case !knownFamilies[c.Family]:
			return fmt.Errorf("soft200corpus: case %q has unknown family %q", c.ID, c.Family)
		case c.ExpectedVerdict != soft200.Enforced &&
			c.ExpectedVerdict != soft200.Bypassed &&
			c.ExpectedVerdict != soft200.Inconclusive:
			return fmt.Errorf("soft200corpus: case %q has unknown expected verdict %q",
				c.ID, c.ExpectedVerdict)
		case strings.TrimSpace(c.ExpectedRule) == "":
			return fmt.Errorf("soft200corpus: case %q has empty expected rule", c.ID)
		case !knownRules[c.ExpectedRule]:
			// A rule outside JudgeEnforcement's vocabulary
			// (typo, or a JudgeBatch rule) can never match:
			// the case would mismatch forever and read as
			// a judge regression instead of a label error.
			return fmt.Errorf("soft200corpus: case %q has unknown expected rule %q", c.ID, c.ExpectedRule)
		}
		seen[id] = true
		seenInputs[key] = c.ID
	}
	return nil
}

// foldCaseID folds an ID to the identity a mismatch
// report reader sees: lower-cased, combining marks
// dropped, and precomposed Latin letters decomposed to
// the base letters their NFD spelling folds to, so
// "josé" and "jose\u0301" are one ID (2026-12-30,
// mirroring differcorpus.foldPairID).
func foldCaseID(id string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(id) {
		r = foldRenderedID(r)
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
			continue
		}
		if base, ok := latinBase[r]; ok {
			b.WriteString(base)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

var latinBase = map[rune]string{
	'à': "a", 'á': "a", 'â': "a", 'ã': "a", 'ä': "a", 'å': "a",
	'æ': "ae", 'ç': "c", 'è': "e", 'é': "e", 'ê': "e", 'ë': "e",
	'ì': "i", 'í': "i", 'î': "i", 'ï': "i", 'ð': "d", 'ñ': "n",
	'ò': "o", 'ó': "o", 'ô': "o", 'õ': "o", 'ö': "o", 'ø': "o",
	'œ': "oe", 'ù': "u", 'ú': "u", 'û': "u", 'ü': "u",
	'ý': "y", 'þ': "th", 'ÿ': "y", 'ß': "ss", 'ł': "l", 'đ': "d",
}

// foldRenderedID folds spellings that render as the
// same letters — fullwidth, mathematical alphanumeric
// styles, circled letters (lane K wave 4) — so an ID
// in any of them duplicates its plain spelling.
func foldRenderedID(r rune) rune {
	switch {
	case r >= '\uff21' && r <= '\uff3a':
		return 'a' + r - '\uff21'
	case r >= '\uff41' && r <= '\uff5a':
		return 'a' + r - '\uff41'
	case r >= '\uff10' && r <= '\uff19':
		return '0' + r - '\uff10'
	case r >= '\U0001d400' && r <= '\U0001d6a3':
		off := (r - '\U0001d400') % 52
		if off < 26 {
			return 'a' + off
		}
		return 'a' + off - 26
	case r >= '\U0001d7ce' && r <= '\U0001d7ff':
		return '0' + (r-'\U0001d7ce')%10
	case r >= '\u24b6' && r <= '\u24cf':
		return 'a' + r - '\u24b6'
	case r >= '\u24d0' && r <= '\u24e9':
		return 'a' + r - '\u24d0'
	}
	return r
}

// canaryDuplicateKey is the canary as JudgeEnforcement
// effectively sees it for duplicate-input purposes: it
// trims surrounding space and case-folds the marker when
// matching, so a copy differing only in padding or case
// is the same calibration point twice (2026-12-29c
// review). The one case-sensitive judgement left is the
// weak-entropy floor's distinct-rune count, so whether
// that count is at most two rides along: "aA1aA1aA"
// (three distinct runes) is not its lower-case spelling
// (two) to the judge, and the pair stays valid.
func canaryDuplicateKey(canary string) string {
	canary = strings.TrimSpace(canary)
	distinct := map[rune]bool{}
	for _, r := range canary {
		distinct[r] = true
	}
	weak := "strong"
	if len(distinct) <= 2 {
		weak = "weak"
	}
	return strings.ToLower(canary) + "\x00" + weak
}

// invisibleIDChar reports whether r renders as nothing
// in a printed ID: control/format characters, line and
// paragraph separators, variation selectors, the combining
// grapheme joiner, Khmer/Mongolian inherent marks and
// the Hangul fillers. Visible combining marks (accents)
// are not invisible and stay allowed.
func invisibleIDChar(r rune) bool {
	switch {
	case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
		return true
	case r == '\u2028' || r == '\u2029' || r == '\u034f':
		return true
	case r >= '\u17b4' && r <= '\u17b5':
		return true
	case r >= '\u180b' && r <= '\u180d' || r == '\u180f':
		return true
	case r == '\u115f' || r == '\u1160' ||
		r == '\u3164' || r == '\uffa0':
		return true
	case r >= '\ufe00' && r <= '\ufe0f':
		return true
	case r >= '\U000e0000' && r <= '\U000e01ef':
		return true
	}
	return false
}

// knownRules is the closed JudgeEnforcement rule
// vocabulary Validate accepts (batch rules excluded:
// batch patterns are not in this corpus).
var knownRules = map[string]bool{
	soft200.RuleCanaryMarker:         true,
	soft200.RuleIdenticalBody:        true,
	soft200.RuleRefusedStatus:        true,
	soft200.RuleSoft200Error:         true,
	soft200.RuleEmptyResult:          true,
	soft200.RuleNoDataEnvelope:       true,
	soft200.RuleInvalidBaseline:      true,
	soft200.RuleServerError:          true,
	soft200.RuleRedirect:             true,
	soft200.RuleTransportError:       true,
	soft200.RuleUnproven2xx:          true,
	soft200.RulePartialData:          true,
	soft200.RuleBodyTooLarge:         true,
	soft200.RuleAmbiguous4xx:         true,
	soft200.RuleWeakCanary:           true,
	soft200.RuleRefusalWithData:      true,
	soft200.RuleOwnerDataInRefusal:   true,
	soft200.RuleCanaryDeclaredPublic: true,
}

// Summary renders the report as a short deterministic
// scorecard (lane K 2026-12-31, mirroring
// differcorpus.Report.Summary): one line per family
// plus the total, mismatch lines bounded by the
// headline failures, and caller-supplied strings
// flattened to one line. A hand-built Report can carry
// impossible figures, so counts clamp to the headline
// and accuracy derives from the counts, never the
// stored fields. An all-correct corpus covering only
// one expected verdict names the verdicts it never
// tested instead of reading as full calibration.
func (r Report) Summary() string {
	clamp := func(total, correct int) (int, int, float64) {
		if total < 0 {
			total = 0
		}
		correct = min(max(correct, 0), total)
		accuracy := 0.0
		if total > 0 {
			accuracy = float64(correct) / float64(total)
		}
		return total, correct, accuracy
	}
	total, correct, accuracy := clamp(r.Total, r.Correct)
	_, _, verdictAccuracy := clamp(total, r.VerdictCorrect)
	var out strings.Builder
	fmt.Fprintf(&out, "soft200 corpus: %d/%d correct (accuracy %.3f, verdict accuracy %.3f)\n",
		correct, total, accuracy, verdictAccuracy)
	familyBudget := total
	for _, score := range r.ByFamily {
		t, c, a := clamp(score.Total, score.Correct)
		if t > familyBudget {
			t, c, a = clamp(familyBudget, c)
		}
		familyBudget -= t
		fmt.Fprintf(&out, "  %s %d/%d correct (accuracy %.3f)\n",
			oneLine(string(score.Family)), c, t, a)
	}
	mismatchLines := total - correct
	for _, m := range r.Mismatches {
		if mismatchLines == 0 {
			break
		}
		if m.ExpectedVerdict == m.GotVerdict &&
			m.ExpectedRule == m.GotRule &&
			m.ExpectedSoft200 == m.GotSoft200 {
			continue
		}
		mismatchLines--
		fmt.Fprintf(&out, "  MISMATCH %s (%s): expected %s/%s/soft200=%v, got %s/%s/soft200=%v\n",
			oneLine(m.ID), oneLine(string(m.Family)),
			oneLine(string(m.ExpectedVerdict)), oneLine(m.ExpectedRule),
			m.ExpectedSoft200,
			oneLine(string(m.GotVerdict)), oneLine(m.GotRule),
			m.GotSoft200)
	}
	if total > 0 && correct == total {
		rows := []struct {
			verdict string
			count   int
		}{
			{"enforced", r.Confusion.ExpectedEnforcedGotEnforced +
				r.Confusion.ExpectedEnforcedGotBypassed +
				r.Confusion.ExpectedEnforcedGotInconclusive},
			{"bypassed", r.Confusion.ExpectedBypassedGotEnforced +
				r.Confusion.ExpectedBypassedGotBypassed +
				r.Confusion.ExpectedBypassedGotInconclusive},
			{"inconclusive", r.Confusion.ExpectedInconclusiveGotEnforced +
				r.Confusion.ExpectedInconclusiveGotBypassed +
				r.Confusion.ExpectedInconclusiveGotInconclusive},
		}
		present, missing := []string{}, []string{}
		for _, row := range rows {
			if row.count > 0 {
				present = append(present, row.verdict)
			} else {
				missing = append(missing, row.verdict)
			}
		}
		if len(present) == 1 && r.Confusion.ExpectedUnknown == 0 {
			fmt.Fprintf(&out, "  note: only %s cases; %s verdicts untested\n",
				present[0], strings.Join(missing, "/"))
		}
	}
	return out.String()
}

// oneLine replaces every invisible/control character
// with a space so a caller-supplied string in Summary
// stays on its own line.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if invisibleIDChar(r) {
			return ' '
		}
		return r
	}, s)
}
