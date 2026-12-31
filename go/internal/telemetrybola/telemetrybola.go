// Package telemetrybola joins three operator-supplied
// telemetry records — access log, authentication mapping
// and ownership record — into per-request reader/object/
// owner/status tuples and labels cross-principal access
// to privately owned objects.
//
// Why (research 2026-12-29): a BOLA request is byte-for-
// byte indistinguishable from a legitimate one; only the
// join of who asked, who owns the object and whether it
// succeeded separates violation from normal use (SSRN
// passive BOLA detection, Sep 2026: shared-owner guard
// removed 180 false positives; sequentiality separates
// enumeration from isolated access). Action-level
// (state-changing) BOLA is 41.7% of confirmed cases in
// arXiv:2605.25865, so mutating violations are counted
// separately, never buried in reads.
//
// Honesty: records are operator-supplied; authenticity
// is not verified, no traffic is sent, and a passive
// label is not an evidence pack. Absence of a violation
// row is not proof of authorisation — only that these
// records contain no successful cross-principal access
// to a known private object. Unknown session/object
// rows are inconclusive, never violations and never
// clean. Session values are labels only; credential
// fields are refused by strict decoding.
package telemetrybola

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

const Notice = "Passive telemetry join only: no traffic was sent. " +
	"Access, authentication and ownership records are operator-supplied; their authenticity is not verified, and a violation label here is not an evidence pack — replay proof carries the finding. " +
	"Unknown session or object rows are inconclusive, never violations and never clean. " +
	"Absence of a violation row is not proof of authorisation, only that these records show no successful cross-principal access to a known private object."

const (
	MaxAccess    = 100000
	MaxAuth      = 10000
	MaxOwnership = 100000
	maxBytes     = 32 << 20
	EnumRunMin   = 5
)

type Access struct {
	Session  string `json:"session"`
	ObjectID string `json:"object_id"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Status   int    `json:"status"`
}
type Auth struct {
	Session   string `json:"session"`
	Principal string `json:"principal"`
	Role      string `json:"role,omitempty"`
}
type Ownership struct {
	ObjectID   string   `json:"object_id"`
	Owner      string   `json:"owner"`
	Visibility string   `json:"visibility,omitempty"` // private (default) | public | shared
	SharedWith []string `json:"shared_with,omitempty"`
}
type Input struct {
	Access    []Access    `json:"access"`
	Auth      []Auth      `json:"auth"`
	Ownership []Ownership `json:"ownership"`
}

type Options struct {
	FailOnViolation     bool
	FailOnStateChanging bool
	FailOnEnumeration   bool
	MaxViolations       int
	MaxSet              bool
}

type Row struct {
	Index         int    `json:"index"`
	Reader        string `json:"reader,omitempty"`
	Owner         string `json:"owner,omitempty"`
	ObjectID      string `json:"object_id"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	Status        int    `json:"status"`
	Verdict       string `json:"verdict"` // violation|expected_own|expected_shared|public|refused|inconclusive
	StateChanging bool   `json:"state_changing"`
	Reason        string `json:"reason"`
}
type Enumeration struct {
	Reader        string `json:"reader"`
	DistinctIDs   int    `json:"distinct_numeric_ids"`
	LongestRun    int    `json:"longest_sequential_run"`
	DistinctOwner int    `json:"distinct_owners"`
	Flagged       bool   `json:"flagged"`
}
type Gate struct {
	Tripped bool     `json:"tripped"`
	Reasons []string `json:"reasons"`
}
type Report struct {
	SchemaVersion   int           `json:"schema_version"`
	Notice          string        `json:"notice"`
	Total           int           `json:"total_access"`
	Violations      int           `json:"violations"`
	StateChanging   int           `json:"state_changing_violations"`
	ReadViolations  int           `json:"read_violations"`
	ExpectedOwn     int           `json:"expected_own"`
	ExpectedShared  int           `json:"expected_shared"`
	Public          int           `json:"public"`
	Refused         int           `json:"refused"`
	Inconclusive    int           `json:"inconclusive"`
	DistinctReaders int           `json:"distinct_violation_readers"`
	DistinctOwners  int           `json:"distinct_violation_owners"`
	Rows            []Row         `json:"rows"`
	Enumeration     []Enumeration `json:"enumeration"`
	Gate            Gate          `json:"gate"`
}

func clean(s string) bool {
	// Wave3 lane C: invalid UTF-8 was accepted and then
	// silently mangled by JSON marshalling, renaming the
	// identity the report claimed to name.
	if len(s) > 512 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	return true
}
func scrubPath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	return p
}

// stateChanging: only the safe methods are reads
// (lane G, 2026-12-31). A four-method allowlist counted
// PURGE/PROPFIND/MKCOL violations as reads, burying
// mutating access in the read count; an unknown method
// is state-changing until proven safe.
func stateChanging(m string) bool {
	switch m {
	case "GET", "HEAD", "OPTIONS", "TRACE", "QUERY":
		return false
	}
	return true
}

// secretShaped marks credential-shaped material in a
// field the report would echo (reader, owner, object,
// path). Session labels are never emitted, so they are
// not checked here.
func secretShaped(s string) bool {
	// Wave3 lane C: scan the folded spelling too —
	// homoglyph/fullwidth/zero-width "tоken=" and
	// percent-encoded "token%3D" are the same label a
	// reader sees, and must not smuggle a credential
	// past the hint list into an echoed field.
	folded := proofcontract.FoldIdentityLabel(s)
	pct := strings.NewReplacer(
		"%3d", "=", "%3a", ":", "%20", " ",
	).Replace(strings.ToLower(s))
	for _, view := range []string{strings.ToLower(s), folded, pct} {
		for _, hint := range []string{
			"bearer ", "bearer:", "token=", "token:", "password", "passwd",
			"secret", "api_key", "apikey", "api-key", "cookie=",
			"cookie:", "set-cookie", "authorization", "b0la-canary-",
			"ghp_", "gho_", "github_pat_", "sk_live_", "rk_live_",
			"sk-", "aiza", "whsec_", "npm_", "hf_", "glpat-",
			"xoxb-", "xoxp-", "akia", "-----begin", "private key",
			"session=", "access_token", "auth_token", "eyj",
		} {
			if strings.Contains(view, hint) {
				return true
			}
		}
	}
	if i := strings.Index(s, "://"); i >= 0 {
		rest := s[i+3:]
		if at := strings.Index(rest, "@"); at > 0 && strings.Contains(rest[:at], ":") {
			return true
		}
	}
	return false
}

// exactJSONKeys is every key the input/report schemas
// spell. Go's decoder matches struct fields
// case-insensitively and takes the last duplicate, so a
// case-variant or repeated key means different records
// to different readers; both are refused before decode
// (lane V second pass, 2026-12-29).
var exactJSONKeys = map[string]bool{
	"access": true, "auth": true, "ownership": true,
	"session": true, "object_id": true, "method": true,
	"path": true, "status": true, "principal": true,
	"role": true, "owner": true, "visibility": true,
	"shared_with": true, "schema_version": true,
	"notice": true, "total_access": true,
	"violations": true, "state_changing_violations": true,
	"read_violations": true, "expected_own": true,
	"expected_shared": true, "public": true,
	"refused": true, "inconclusive": true,
	"distinct_violation_readers": true,
	"distinct_violation_owners":  true, "rows": true,
	"enumeration": true, "gate": true, "index": true,
	"reader": true, "verdict": true,
	"state_changing": true, "reason": true,
	"distinct_numeric_ids":   true,
	"longest_sequential_run": true,
	"distinct_owners":        true, "flagged": true,
	"tripped": true, "reasons": true,
}

func rejectAmbiguousKeys(raw []byte) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("telemetrybola: document is not valid UTF-8")
	}
	if err := rejectUnpairedSurrogates(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := scanAmbiguousValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("telemetrybola: document has trailing data")
	}
	return nil
}

func scanAmbiguousValue(dec *json.Decoder, depth int) error {
	if depth > 64 {
		return fmt.Errorf("telemetrybola: document JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("telemetrybola: document is not valid JSON: %w", err)
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("telemetrybola: document is not valid JSON: %w", err)
			}
			key, _ := keyTok.(string)
			// encoding/json also folds long-s/Kelvin when
			// matching fields (ſtatus fills Status), so the
			// duplicate/exact-spelling scan must fold them
			// too, not only case (lane AQ third pass).
			folded := strings.Map(func(r rune) rune {
				switch r {
				case 'ſ':
					return 's'
				case 'K':
					return 'k'
				}
				return unicode.ToLower(r)
			}, key)
			if seen[folded] {
				return fmt.Errorf("telemetrybola: document repeats JSON key (duplicate or case-variant keys are parser-ambiguous)")
			}
			seen[folded] = true
			if !exactJSONKeys[key] && exactJSONKeys[folded] {
				return fmt.Errorf("telemetrybola: document key is not spelled exactly (case-variant keys are parser-ambiguous)")
			}
			if err := scanAmbiguousValue(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := scanAmbiguousValue(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("telemetrybola: document is not valid JSON")
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("telemetrybola: document is not valid JSON: %w", err)
	}
	return nil
}

// rejectUnpairedSurrogates refuses a \u escape for a
// lone surrogate: Go replaces it with U+FFFD while
// JS/Python keep it, so the same bytes name different
// identities to different readers.
func rejectUnpairedSurrogates(data []byte) error {
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 < len(data) && data[i+1] == 'u' && i+5 < len(data) {
				if v, err := strconv.ParseUint(string(data[i+2:i+6]), 16, 32); err == nil {
					switch {
					case v >= 0xd800 && v <= 0xdbff:
						if i+11 >= len(data) || data[i+6] != '\\' || data[i+7] != 'u' {
							return fmt.Errorf("telemetrybola: unpaired surrogate escape in document JSON")
						}
						lo, err := strconv.ParseUint(string(data[i+8:i+12]), 16, 32)
						if err != nil || lo < 0xdc00 || lo > 0xdfff {
							return fmt.Errorf("telemetrybola: unpaired surrogate escape in document JSON")
						}
						i += 11
						continue
					case v >= 0xdc00 && v <= 0xdfff:
						return fmt.Errorf("telemetrybola: unpaired surrogate escape in document JSON")
					}
				}
			}
			i++
		}
	}
	return nil
}

func ParseInput(raw []byte) (Input, error) {
	if len(raw) > maxBytes {
		return Input{}, fmt.Errorf("telemetrybola: input exceeds the %d-byte bound", maxBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return Input{}, fmt.Errorf("telemetrybola: input is empty")
	}
	if err := rejectAmbiguousKeys(raw); err != nil {
		return Input{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in Input
	if err := dec.Decode(&in); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return Input{}, fmt.Errorf("telemetrybola: input is not valid JSON: unknown field (credential fields are never accepted)")
		}
		return Input{}, fmt.Errorf("telemetrybola: input is not valid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Input{}, fmt.Errorf("telemetrybola: input has trailing data")
	}
	return in, nil
}

// canonicalMethod reports whether m is an HTTP method
// token in canonical (upper-case) form, the only form
// Build emits and ParseReport accepts.
func canonicalMethod(m string) bool {
	if m == "" || m != strings.ToUpper(strings.TrimSpace(m)) {
		return false
	}
	for _, r := range m {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			continue
		}
		switch r {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

func foldedJoin(xs []string) string {
	folded := make([]string, len(xs))
	for i, x := range xs {
		folded[i] = proofcontract.FoldIdentityLabel(x)
	}
	sort.Strings(folded)
	return strings.Join(folded, "\x00")
}

func Build(in Input, opts Options) (Report, error) {
	if len(in.Access) == 0 {
		return Report{}, fmt.Errorf("telemetrybola: access record is empty")
	}
	if len(in.Access) > MaxAccess || len(in.Auth) > MaxAuth || len(in.Ownership) > MaxOwnership {
		return Report{}, fmt.Errorf("telemetrybola: record count out of range")
	}
	if opts.MaxSet && opts.MaxViolations < 0 {
		return Report{}, fmt.Errorf("telemetrybola: max violations must not be negative")
	}
	auth := map[string]Auth{}
	for i, a := range in.Auth {
		a.Session, a.Principal = strings.TrimSpace(a.Session), strings.TrimSpace(a.Principal)
		a.Role = proofcontract.FoldIdentityLabel(a.Role)
		if a.Session == "" || a.Principal == "" || !clean(a.Session) || !clean(a.Principal) || !clean(a.Role) ||
			secretShaped(a.Principal) {
			return Report{}, fmt.Errorf("telemetrybola: auth row %d has an empty or invalid field", i)
		}
		if prev, ok := auth[a.Session]; ok &&
			(proofcontract.FoldIdentityLabel(prev.Principal) != proofcontract.FoldIdentityLabel(a.Principal) || prev.Role != a.Role) {
			return Report{}, fmt.Errorf("telemetrybola: auth row %d conflicts for the same session label", i)
		}
		auth[a.Session] = a
	}
	own := map[string]Ownership{}
	for i, o := range in.Ownership {
		o.ObjectID, o.Owner = strings.TrimSpace(o.ObjectID), strings.TrimSpace(o.Owner)
		o.Visibility = proofcontract.FoldIdentityLabel(o.Visibility)
		if o.Visibility == "" {
			o.Visibility = "private"
		}
		switch o.Visibility {
		case "private", "public", "shared":
		default:
			return Report{}, fmt.Errorf("telemetrybola: ownership row %d has a non-canonical visibility", i)
		}
		if o.ObjectID == "" || o.Owner == "" || !clean(o.ObjectID) || !clean(o.Owner) ||
			secretShaped(o.ObjectID) || secretShaped(o.Owner) {
			return Report{}, fmt.Errorf("telemetrybola: ownership row %d has an empty or invalid field", i)
		}
		if len(o.SharedWith) > MaxAuth {
			return Report{}, fmt.Errorf("telemetrybola: ownership row %d shared_with list exceeds the %d-entry bound", i, MaxAuth)
		}
		shared := map[string]string{}
		for _, s := range o.SharedWith {
			s = strings.TrimSpace(s)
			if s == "" || !clean(s) || secretShaped(s) {
				return Report{}, fmt.Errorf("telemetrybola: ownership row %d has an invalid shared_with entry", i)
			}
			if _, ok := shared[proofcontract.FoldIdentityLabel(s)]; !ok {
				shared[proofcontract.FoldIdentityLabel(s)] = s
			}
		}
		o.SharedWith = nil
		for _, s := range shared {
			o.SharedWith = append(o.SharedWith, s)
		}
		sort.Strings(o.SharedWith)
		if prev, ok := own[o.ObjectID]; ok {
			if proofcontract.FoldIdentityLabel(prev.Owner) != proofcontract.FoldIdentityLabel(o.Owner) || prev.Visibility != o.Visibility || foldedJoin(prev.SharedWith) != foldedJoin(o.SharedWith) {
				return Report{}, fmt.Errorf("telemetrybola: ownership row %d conflicts for the same object", i)
			}
			continue
		}
		own[o.ObjectID] = o
	}
	rep := Report{SchemaVersion: 1, Notice: Notice, Total: len(in.Access), Rows: []Row{}, Enumeration: []Enumeration{}}
	readers, owners := map[string]bool{}, map[string]bool{}
	type enumAcc struct {
		display string
		ids     map[int64]bool
		owners  map[string]bool
	}
	enums := map[string]*enumAcc{}
	for i, ac := range in.Access {
		ac.Session, ac.ObjectID = strings.TrimSpace(ac.Session), strings.TrimSpace(ac.ObjectID)
		ac.Method = strings.ToUpper(strings.TrimSpace(ac.Method))
		ac.Path = scrubPath(strings.TrimSpace(ac.Path))
		if ac.Session == "" || ac.ObjectID == "" || ac.Method == "" || ac.Path == "" ||
			!clean(ac.Session) || !clean(ac.ObjectID) || !clean(ac.Method) || !clean(ac.Path) ||
			secretShaped(ac.ObjectID) || secretShaped(ac.Path) ||
			!canonicalMethod(ac.Method) ||
			ac.Status < 100 || ac.Status > 599 {
			return Report{}, fmt.Errorf("telemetrybola: access row %d has an empty or invalid field", i)
		}
		row := Row{Index: i, ObjectID: ac.ObjectID, Method: ac.Method, Path: ac.Path, Status: ac.Status, StateChanging: stateChanging(ac.Method)}
		a, hasAuth := auth[ac.Session]
		o, hasOwn := own[ac.ObjectID]
		if hasAuth {
			row.Reader = a.Principal
		}
		if hasOwn {
			row.Owner = o.Owner
		}
		success := ac.Status >= 200 && ac.Status < 300
		switch {
		case !hasAuth || !hasOwn:
			row.Verdict, row.Reason = "inconclusive", "unknown session or object in the supplied records; the join cannot label this row"
			rep.Inconclusive++
		case !success:
			// Refusal/redirect/error: no successful access is
			// recorded, whatever the ownership relation. A 5xx
			// after a write is not proof either way, so only
			// explicit refusal statuses count as refused.
			if ac.Status == 401 || ac.Status == 403 || ac.Status == 404 {
				row.Verdict, row.Reason = "refused", "server refused or hid the object; no successful cross-principal access recorded"
				rep.Refused++
			} else {
				row.Verdict, row.Reason = "inconclusive", "non-success status does not prove access was granted or refused"
				rep.Inconclusive++
			}
		case proofcontract.FoldIdentityLabel(a.Principal) == proofcontract.FoldIdentityLabel(o.Owner):
			row.Verdict, row.Reason = "expected_own", "reader owns the object"
			rep.ExpectedOwn++
		case a.Role == "admin":
			row.Verdict, row.Reason = "expected_shared", "reader role is recorded admin; vertical access is expected here, not a horizontal violation"
			rep.ExpectedShared++
		case o.Visibility == "public" && row.StateChanging:
			// Wave3 lane C: public readability does not
			// authorise a stranger's write/delete; that
			// was buried in the public bucket with the
			// gate passing (fptriage already ruled this).
			row.Verdict, row.Reason = "violation", "state-changing access to a public object by a non-owner; public readability does not authorise writes"
			countViolation(&rep, row, readers, owners)
		case o.Visibility == "public":
			row.Verdict, row.Reason = "public", "object is recorded public"
			rep.Public++
		case o.Visibility == "shared" || contains(o.SharedWith, a.Principal):
			// Shared-owner guard: legitimate sharing must not
			// become a violation label.
			if contains(o.SharedWith, a.Principal) {
				row.Verdict, row.Reason = "expected_shared", "reader is in the recorded shared_with list"
				rep.ExpectedShared++
			} else {
				row.Verdict, row.Reason = "violation", "shared object accessed by a principal outside shared_with"
				countViolation(&rep, row, readers, owners)
			}
		default:
			row.Verdict, row.Reason = "violation", "successful cross-principal access to a privately owned object"
			countViolation(&rep, row, readers, owners)
		}
		if row.Verdict == "violation" {
			if n, err := strconv.ParseInt(ac.ObjectID, 10, 64); err == nil {
				// Keyed by folded identity: one reader
				// spelled with case/format variants must
				// not split the sequential run under the
				// flag threshold (lane V second pass).
				key := proofcontract.FoldIdentityLabel(row.Reader)
				e := enums[key]
				if e == nil {
					e = &enumAcc{display: row.Reader, ids: map[int64]bool{}, owners: map[string]bool{}}
					enums[key] = e
				}
				e.ids[n] = true
				e.owners[proofcontract.FoldIdentityLabel(row.Owner)] = true
			}
		}
		rep.Rows = append(rep.Rows, row)
	}
	rep.DistinctReaders, rep.DistinctOwners = len(readers), len(owners)
	for _, e := range enums {
		ids := make([]int64, 0, len(e.ids))
		for n := range e.ids {
			ids = append(ids, n)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		longest, run := 0, 0
		for i, n := range ids {
			if i > 0 && n == ids[i-1]+1 {
				run++
			} else {
				run = 1
			}
			if run > longest {
				longest = run
			}
		}
		rep.Enumeration = append(rep.Enumeration, Enumeration{
			Reader: e.display, DistinctIDs: len(ids), LongestRun: longest,
			DistinctOwner: len(e.owners), Flagged: longest >= EnumRunMin,
		})
	}
	sort.Slice(rep.Enumeration, func(i, j int) bool { return rep.Enumeration[i].Reader < rep.Enumeration[j].Reader })
	rep.Gate = gate(rep, opts)
	return rep, nil
}

func contains(xs []string, x string) bool {
	// Identity labels fold the same way the proof
	// contract folds them: a zero-width/fullwidth
	// spelling of a sharee is still that sharee, never
	// a violation (lane A, 2026-12-29).
	fx := proofcontract.FoldIdentityLabel(x)
	for _, v := range xs {
		if proofcontract.FoldIdentityLabel(v) == fx {
			return true
		}
	}
	return false
}
func countViolation(rep *Report, row Row, readers, owners map[string]bool) {
	rep.Violations++
	if row.StateChanging {
		rep.StateChanging++
	} else {
		rep.ReadViolations++
	}
	readers[proofcontract.FoldIdentityLabel(row.Reader)] = true
	owners[proofcontract.FoldIdentityLabel(row.Owner)] = true
}
func gate(rep Report, opts Options) Gate {
	g := Gate{Reasons: []string{}}
	if opts.FailOnViolation && rep.Violations > 0 {
		g.Reasons = append(g.Reasons, fmt.Sprintf("%d violation row(s) recorded", rep.Violations))
	}
	if opts.FailOnStateChanging && rep.StateChanging > 0 {
		g.Reasons = append(g.Reasons, fmt.Sprintf("%d state-changing violation row(s) recorded", rep.StateChanging))
	}
	if opts.FailOnEnumeration {
		for _, e := range rep.Enumeration {
			if e.Flagged {
				g.Reasons = append(g.Reasons, fmt.Sprintf("reader %s shows a sequential run of %d object ids", e.Reader, e.LongestRun))
			}
		}
	}
	if opts.MaxSet && rep.Violations > opts.MaxViolations {
		g.Reasons = append(g.Reasons, fmt.Sprintf("violations %d exceed max %d", rep.Violations, opts.MaxViolations))
	}
	g.Tripped = len(g.Reasons) > 0
	return g
}

// canonicalReasons are the only row reasons Build
// emits, per verdict. A hand-edited reason is a
// hand-edited report.
var canonicalReasons = map[string][]string{
	"violation": {
		"successful cross-principal access to a privately owned object",
		"shared object accessed by a principal outside shared_with",
		"state-changing access to a public object by a non-owner; public readability does not authorise writes",
	},
	"expected_own": {"reader owns the object"},
	"expected_shared": {
		"reader is in the recorded shared_with list",
		"reader role is recorded admin; vertical access is expected here, not a horizontal violation",
	},
	"public":  {"object is recorded public"},
	"refused": {"server refused or hid the object; no successful cross-principal access recorded"},
	"inconclusive": {
		"unknown session or object in the supplied records; the join cannot label this row",
		"non-success status does not prove access was granted or refused",
	},
}

// ParseReport strictly decodes a telemetry-bola --json
// artefact and recounts it; hand-edited headlines refuse.
// The recount is complete (lane V second pass,
// 2026-12-29): duplicate/case-variant keys, verdict vs
// status/identity coherence, canonical reasons, the
// enumeration section re-derived from the violation
// rows under folded identity, and gate reasons checked
// against the counts they cite — a stripped or invented
// enumeration/gate section refuses like a stripped
// headline.
func ParseReport(raw []byte) (Report, error) {
	if len(raw) > maxBytes || len(bytes.TrimSpace(raw)) == 0 {
		return Report{}, fmt.Errorf("telemetrybola: report is empty or oversize")
	}
	if err := rejectAmbiguousKeys(raw); err != nil {
		return Report{}, err
	}
	if err := requireReportShape(raw); err != nil {
		return Report{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rep Report
	if err := dec.Decode(&rep); err != nil {
		return Report{}, fmt.Errorf("telemetrybola: report is not valid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Report{}, fmt.Errorf("telemetrybola: report has trailing data")
	}
	if rep.SchemaVersion != 1 || rep.Notice != Notice {
		return Report{}, fmt.Errorf("telemetrybola: report schema or notice mismatch — refusing a hand-edited report")
	}
	if rep.Total != len(rep.Rows) || len(rep.Rows) == 0 || len(rep.Rows) > MaxAccess {
		return Report{}, fmt.Errorf("telemetrybola: report total disagrees with rows")
	}
	var v, sc, rd, ownN, sh, pub, ref, inc int
	readers, owners := map[string]bool{}, map[string]bool{}
	type enumWant struct {
		ids     map[int64]bool
		owners  map[string]bool
		display map[string]bool
	}
	enumWants := map[string]*enumWant{}
	for i, r := range rep.Rows {
		if r.Index != i || r.ObjectID == "" || r.Method == "" || r.Path == "" || r.Status < 100 || r.Status > 599 ||
			!clean(r.Reader) || !clean(r.Owner) || !clean(r.ObjectID) || !clean(r.Path) || scrubPath(r.Path) != r.Path ||
			secretShaped(r.Reader) || secretShaped(r.Owner) || secretShaped(r.ObjectID) || secretShaped(r.Path) ||
			r.Reader != strings.TrimSpace(r.Reader) || r.Owner != strings.TrimSpace(r.Owner) ||
			r.ObjectID != strings.TrimSpace(r.ObjectID) || r.Path != strings.TrimSpace(r.Path) ||
			!canonicalMethod(r.Method) ||
			r.StateChanging != stateChanging(r.Method) {
			return Report{}, fmt.Errorf("telemetrybola: report row %d is not canonical", i)
		}
		reasons, known := canonicalReasons[r.Verdict]
		if !known {
			return Report{}, fmt.Errorf("telemetrybola: report row %d has a non-canonical verdict", i)
		}
		reasonOK := false
		for _, want := range reasons {
			if r.Reason == want {
				reasonOK = true
			}
		}
		if !reasonOK {
			return Report{}, fmt.Errorf("telemetrybola: report row %d reason is not canonical — refusing a hand-edited report", i)
		}
		success := r.Status >= 200 && r.Status < 300
		foldReader := proofcontract.FoldIdentityLabel(r.Reader)
		foldOwner := proofcontract.FoldIdentityLabel(r.Owner)
		distinct := r.Reader != "" && r.Owner != "" && foldReader != foldOwner
		switch r.Verdict {
		case "violation":
			v++
			if r.StateChanging {
				sc++
			} else {
				rd++
			}
			if !success || !distinct {
				return Report{}, fmt.Errorf("telemetrybola: report row %d violation lacks a successful distinct reader/owner access", i)
			}
			readers[foldReader], owners[foldOwner] = true, true
			if n, err := strconv.ParseInt(r.ObjectID, 10, 64); err == nil {
				e := enumWants[foldReader]
				if e == nil {
					e = &enumWant{ids: map[int64]bool{}, owners: map[string]bool{}, display: map[string]bool{}}
					enumWants[foldReader] = e
				}
				e.ids[n] = true
				e.owners[foldOwner] = true
				e.display[r.Reader] = true
			}
		case "expected_own":
			ownN++
			if !success || r.Reader == "" || foldReader != foldOwner {
				return Report{}, fmt.Errorf("telemetrybola: report row %d expected_own is not the owner's successful access", i)
			}
		case "expected_shared":
			sh++
			if !success || !distinct {
				return Report{}, fmt.Errorf("telemetrybola: report row %d expected_shared is not a successful distinct-identity access", i)
			}
		case "public":
			pub++
			if !success || !distinct || r.StateChanging {
				return Report{}, fmt.Errorf("telemetrybola: report row %d public is not a successful distinct-identity read", i)
			}
		case "refused":
			ref++
			// Build labels an unknown-join row
			// inconclusive before refused, so a refused
			// row always names both identities.
			if r.Reader == "" || r.Owner == "" {
				return Report{}, fmt.Errorf("telemetrybola: report row %d refused beside an unknown identity", i)
			}
			if r.Status != 401 && r.Status != 403 && r.Status != 404 {
				return Report{}, fmt.Errorf("telemetrybola: report row %d refused verdict on a non-refusal status", i)
			}
		case "inconclusive":
			inc++
			// Build labels a known reader/owner pair at
			// 2xx or a refusal status with a definite
			// verdict; inconclusive there is hand-edited.
			if r.Reader != "" && r.Owner != "" &&
				(success || r.Status == 401 || r.Status == 403 || r.Status == 404) {
				return Report{}, fmt.Errorf("telemetrybola: report row %d inconclusive beside a known labelled access", i)
			}
		}
	}
	if v != rep.Violations || sc != rep.StateChanging || rd != rep.ReadViolations || ownN != rep.ExpectedOwn ||
		sh != rep.ExpectedShared || pub != rep.Public || ref != rep.Refused || inc != rep.Inconclusive ||
		len(readers) != rep.DistinctReaders || len(owners) != rep.DistinctOwners {
		return Report{}, fmt.Errorf("telemetrybola: report headlines disagree with rows — refusing a hand-edited report")
	}
	if len(rep.Enumeration) != len(enumWants) {
		return Report{}, fmt.Errorf("telemetrybola: report enumeration disagrees with rows — refusing a hand-edited report")
	}
	seenEnum := map[string]bool{}
	for i, e := range rep.Enumeration {
		// One entry per folded reader: two spellings of
		// one reader must not stand in for a deleted
		// second reader (lane G, 2026-12-30).
		if seenEnum[proofcontract.FoldIdentityLabel(e.Reader)] {
			return Report{}, fmt.Errorf("telemetrybola: report enumeration %d duplicates a folded reader", i)
		}
		seenEnum[proofcontract.FoldIdentityLabel(e.Reader)] = true
		if e.Reader == "" || e.Reader != strings.TrimSpace(e.Reader) || !clean(e.Reader) ||
			e.DistinctIDs < 0 || e.LongestRun < 0 || e.LongestRun > e.DistinctIDs ||
			e.Flagged != (e.LongestRun >= EnumRunMin) || (i > 0 && rep.Enumeration[i-1].Reader >= e.Reader) {
			return Report{}, fmt.Errorf("telemetrybola: report enumeration %d is not canonical", i)
		}
		want, ok := enumWants[proofcontract.FoldIdentityLabel(e.Reader)]
		if !ok || !want.display[e.Reader] {
			return Report{}, fmt.Errorf("telemetrybola: report enumeration %d names no violation reader in the rows", i)
		}
		ids := make([]int64, 0, len(want.ids))
		for n := range want.ids {
			ids = append(ids, n)
		}
		sort.Slice(ids, func(a, b int) bool { return ids[a] < ids[b] })
		longest, run := 0, 0
		for j, n := range ids {
			if j > 0 && n == ids[j-1]+1 {
				run++
			} else {
				run = 1
			}
			if run > longest {
				longest = run
			}
		}
		if e.DistinctIDs != len(ids) || e.LongestRun != longest || e.DistinctOwner != len(want.owners) {
			return Report{}, fmt.Errorf("telemetrybola: report enumeration %d disagrees with rows — refusing a hand-edited report", i)
		}
	}
	if rep.Gate.Tripped != (len(rep.Gate.Reasons) > 0) {
		return Report{}, fmt.Errorf("telemetrybola: report gate disagrees with its reasons")
	}
	seenReasons := map[string]bool{}
	lastRank, lastEnum := -1, -1
	enumReasons := 0
	for _, reason := range rep.Gate.Reasons {
		if seenReasons[reason] || !canonicalGateReason(reason, rep) {
			return Report{}, fmt.Errorf("telemetrybola: report gate reason is not canonical — refusing a hand-edited report")
		}
		// gate emits reasons in one fixed order:
		// violations, state-changing, enumeration (in
		// enumeration order), max-violations.
		rank, enumIdx := gateReasonRank(reason, rep)
		if rank < lastRank || (rank == 2 && enumIdx <= lastEnum) ||
			(rank == lastRank && rank != 2) {
			return Report{}, fmt.Errorf("telemetrybola: report gate reason order is not canonical — refusing a hand-edited report")
		}
		lastRank, lastEnum = rank, enumIdx
		if rank == 2 {
			enumReasons++
		}
		seenReasons[reason] = true
	}
	// gate emits enumeration reasons all-or-nothing:
	// one per flagged reader, or none when the option
	// is off. A proper subset is hand-edited
	// (lane BU wave10 second pass, 2026-12-30).
	flagged := 0
	for _, e := range rep.Enumeration {
		if e.Flagged {
			flagged++
		}
	}
	if enumReasons != 0 && enumReasons != flagged {
		return Report{}, fmt.Errorf("telemetrybola: report gate enumeration reasons are incomplete — refusing a hand-edited report")
	}
	return rep, nil
}

// canonicalGateReason reports whether reason is one
// Build's gate could emit for this report's counts.
func canonicalGateReason(reason string, rep Report) bool {
	switch reason {
	case fmt.Sprintf("%d violation row(s) recorded", rep.Violations):
		return rep.Violations > 0
	case fmt.Sprintf("%d state-changing violation row(s) recorded", rep.StateChanging):
		return rep.StateChanging > 0
	}
	for _, e := range rep.Enumeration {
		if e.Flagged && reason == fmt.Sprintf("reader %s shows a sequential run of %d object ids", e.Reader, e.LongestRun) {
			return true
		}
	}
	var violations, max int
	if n, err := fmt.Sscanf(reason, "violations %d exceed max %d", &violations, &max); err == nil && n == 2 &&
		reason == fmt.Sprintf("violations %d exceed max %d", violations, max) {
		return violations == rep.Violations && max >= 0 && violations > max
	}
	return false
}

// gateReasonRank orders canonical gate reasons as
// gate emits them; -1 for a non-canonical reason.
func gateReasonRank(reason string, rep Report) (int, int) {
	switch reason {
	case fmt.Sprintf("%d violation row(s) recorded", rep.Violations):
		return 0, -1
	case fmt.Sprintf("%d state-changing violation row(s) recorded", rep.StateChanging):
		return 1, -1
	}
	for i, e := range rep.Enumeration {
		if e.Flagged && reason == fmt.Sprintf("reader %s shows a sequential run of %d object ids", e.Reader, e.LongestRun) {
			return 2, i
		}
	}
	return 3, -1 // max-violations reason (canonicality checked by caller)
}

// requireReportShape rejects missing or null top-level
// (and gate) members (lane G, 2026-12-31): Build always
// emits every member, and a nulled enumeration or
// gate-reasons list must not decode as the empty list.
func requireReportShape(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil // strict decode reports the syntax error
	}
	check := func(obj map[string]json.RawMessage, keys []string, what string) error {
		allowed := map[string]bool{}
		for _, key := range keys {
			allowed[key] = true
			v, ok := obj[key]
			if !ok {
				return fmt.Errorf("telemetrybola: report %s is missing its %s member", what, key)
			}
			if string(v) == "null" {
				return fmt.Errorf("telemetrybola: report %s %s member is null", what, key)
			}
		}
		for key := range obj {
			if !allowed[key] {
				return fmt.Errorf("telemetrybola: report %s has a non-canonical key", what)
			}
		}
		return nil
	}
	if err := check(top, []string{
		"schema_version", "notice", "total_access", "violations",
		"state_changing_violations", "read_violations", "expected_own",
		"expected_shared", "public", "refused", "inconclusive",
		"distinct_violation_readers", "distinct_violation_owners",
		"rows", "enumeration", "gate",
	}, "document"); err != nil {
		return err
	}
	var gate map[string]json.RawMessage
	if err := json.Unmarshal(top["gate"], &gate); err == nil {
		if err := check(gate, []string{"tripped", "reasons"}, "gate"); err != nil {
			return err
		}
	}
	// Nested members (lane G, 2026-12-31): a deleted
	// row/enumeration member must not decode as zero.
	for _, spec := range []struct {
		key  string
		keys []string
		what string
	}{
		{"rows", []string{"index", "object_id", "method", "path",
			"status", "verdict", "state_changing", "reason"}, "row"},
		{"enumeration", []string{"reader", "distinct_numeric_ids",
			"longest_sequential_run", "distinct_owners", "flagged"},
			"enumeration"},
	} {
		var arr []json.RawMessage
		if err := json.Unmarshal(top[spec.key], &arr); err != nil {
			continue
		}
		for _, el := range arr {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(el, &obj); err != nil {
				continue
			}
			for _, key := range spec.keys {
				v, ok := obj[key]
				if !ok {
					return fmt.Errorf("telemetrybola: report %s is missing its %s member", spec.what, key)
				}
				if string(v) == "null" {
					return fmt.Errorf("telemetrybola: report %s %s member is null", spec.what, key)
				}
			}
			for key, v := range obj {
				if string(v) == "null" {
					return fmt.Errorf("telemetrybola: report %s %s member is null", spec.what, key)
				}
			}
		}
	}
	return nil
}

func RenderText(rep Report) string {
	var b strings.Builder
	b.WriteString("B0LA-HUNT3R passive telemetry BOLA join (telemetry-bola)\n")
	fmt.Fprintf(&b, "access rows: %d  violations: %d (read %d, state-changing %d)  expected own/shared/public: %d/%d/%d  refused: %d  inconclusive: %d\n",
		rep.Total, rep.Violations, rep.ReadViolations, rep.StateChanging, rep.ExpectedOwn, rep.ExpectedShared, rep.Public, rep.Refused, rep.Inconclusive)
	fmt.Fprintf(&b, "distinct violation readers/owners: %d/%d\n", rep.DistinctReaders, rep.DistinctOwners)
	b.WriteString("\nVIOLATION ROWS\n")
	shown := 0
	for _, r := range rep.Rows {
		if r.Verdict != "violation" {
			continue
		}
		fmt.Fprintf(&b, "  #%d %s %s object %s reader %s owner %s status %d state_changing=%v\n",
			r.Index, cleanField(r.Method), cleanField(r.Path), cleanField(r.ObjectID),
			cleanField(r.Reader), cleanField(r.Owner), r.Status, r.StateChanging)
		shown++
		if shown >= 50 {
			b.WriteString("  ... (truncated in text; --json carries every row)\n")
			break
		}
	}
	if shown == 0 {
		b.WriteString("  none in these records (not proof of authorisation)\n")
	}
	if len(rep.Enumeration) > 0 {
		b.WriteString("\nENUMERATION SEQUENTIALITY (violation rows, numeric ids)\n")
		for _, e := range rep.Enumeration {
			fmt.Fprintf(&b, "  %s distinct=%d longest_run=%d owners=%d flagged=%v\n", cleanField(e.Reader), e.DistinctIDs, e.LongestRun, e.DistinctOwner, e.Flagged)
		}
	}
	if rep.Gate.Tripped {
		b.WriteString("\ngate: TRIPPED\n")
		for _, r := range rep.Gate.Reasons {
			b.WriteString("  - " + cleanField(r) + "\n")
		}
	} else {
		b.WriteString("\ngate: PASS\n")
	}
	b.WriteString("\n" + Notice + "\n")
	return b.String()
}

// cleanField strips terminal control/format characters
// and redacts secret-shaped values whole (lane G,
// 2026-12-31), like the other renderers: a hand-built
// report must not inject escapes or leak credential
// material through RenderText.
func cleanField(s string) string {
	if i := strings.IndexAny(s, "?#"); i >= 0 &&
		(strings.HasPrefix(s, "/") || strings.Contains(s, "://")) {
		s = s[:i]
	}
	if secretShaped(s) {
		return "(redacted)"
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return '?'
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return s
}
