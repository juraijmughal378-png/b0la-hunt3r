// Package authasym is the read-vs-write authorisation asymmetry
// check: the same object, guarded on read but not on write.
//
// The pattern is confirmed in the wild, not a theory. CVE-2026-71507
// (Dolibarr, CVSS 6.5): the read route on a supplier bank account
// enforced the object-level check (403 for a caller who could not
// see that company), while the create/update/delete routes on the
// same object checked only the general "can edit companies" right —
// so a low-privilege API key could replace a supplier's IBAN and
// redirect the next SEPA payment run. The sibling read already had
// the check; the writes did not.
//
// The empirical case is broader than one CVE. In 107 classified
// HackerOne BOLA disclosures (Kaur, arXiv:2605.25865), Action-Level
// Object BOLA — an unauthorised state-changing action on another
// user's object — is 41.7% of confirmed cases, ahead of the classic
// identifier-substitution read (36.9%); state-changing operations
// are 46.4% of confirmed cases, and deletions alone 15.5%. A tool
// that only tests reads misses nearly half of real BOLA.
//
// This package works from the spec alone, like specsecurity: it
// groups the declared-auth inventory by path and flags every write
// operation (PUT, PATCH, DELETE, POST) whose declared auth is
// strictly weaker than the read (GET, or HEAD when no GET is
// declared) on the same resource, on this ladder:
//
//	secured / global (auth declared) > undeclared (not written down)
//	> public (explicitly no auth)
//
// A flag is a signal, not a finding: declared auth is paperwork,
// and the spec may lie. It becomes a finding only when the Week 4
// oracle confirms the write actually succeeds cross-identity.
// The check therefore never claims a vulnerability — it tells the
// replay engine (Week 3, when it opens) which write operations to
// try first, in the verb order the evidence supports: PUT, then
// PATCH, then DELETE, then POST.
package authasym

import (
	"fmt"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// writeMethods are the state-changing verbs, in the order the
// evidence says to try them: PUT highest BOLA frequency, then
// PATCH, then DELETE, then POST (vibe-eval, AI-generated CRUD
// catalog, Nov 2025–Apr 2026).
var writeMethods = []string{"PUT", "PATCH", "DELETE", "POST"}

// Asymmetry is one write operation whose declared auth is weaker
// than the read operation on the same path.
type Asymmetry struct {
	// Path is the OpenAPI path template, e.g.
	// /identity/api/v2/user/videos/{video_id}.
	Path string
	// ReadMethod is "GET"; ReadState its declared-auth state.
	ReadMethod string
	ReadState  string
	// WriteMethod / WriteState are the weaker write operation.
	WriteMethod string
	WriteState  string
	// Kind names the shape: write-public-while-read-secured,
	// write-undeclared-while-read-secured,
	// write-public-while-read-undeclared, or the honest
	// write-unknown-while-read-* for an unrecognised state.
	Kind string
}

// Detail explains the asymmetry in one sentence, naming what a
// caller refused the read could still do.
func (a Asymmetry) Detail() string {
	return fmt.Sprintf("%s on %s declares %s, but %s declares %s — "+
		"a caller refused the read could still perform the write",
		cleanDetail(a.ReadMethod), cleanDetail(a.Path), cleanDetail(a.ReadState),
		cleanDetail(a.WriteMethod), cleanDetail(a.WriteState))
}

// cleanDetail folds control characters in a spec-supplied string
// so a hostile path cannot forge report lines.
func cleanDetail(value string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '�'
		}
		return r
	}, value)
}

// strength ranks a declared-auth state on the ladder
// secured/global (3) > undeclared (2) > public (1). Unknown states
// rank 0, so they never hide a weaker write.
func strength(state string) int {
	switch state {
	case "secured", "global":
		return 3
	case "undeclared":
		return 2
	case "public":
		return 1
	default:
		return 0
	}
}

// kindName names the shape of a read/write strength gap.
func kindName(readState, writeState string) string {
	readLabel := readState
	if readState == "global" {
		readLabel = "secured"
	}
	switch writeState {
	case "public", "undeclared":
		return "write-" + writeState + "-while-read-" + readLabel
	default:
		// An unrecognised state is labelled unknown, never
		// dressed up as a state it is not.
		return "write-unknown-while-read-" + readLabel
	}
}

// resourceRoot strips trailing parameter segments from a path
// template, so operations on a collection and on one of its items
// group together: GET /thirdparties/{id}/bankaccounts and PUT
// /thirdparties/{id}/bankaccounts/{rowid} are the same resource,
// and the read-vs-write comparison must see them together — in
// the Dolibarr case the guarded read and the unguarded writes sit
// on exactly those two templates. Only trailing parameters are
// stripped, so /api/users/{id} and /api/users/{id}/posts/{post_id}
// stay separate resources. A parameter may sit inside its segment
// ({id}.json) or be percent-encoded (%7Bid%7D), and a trailing
// slash does not make a different resource.
func resourceRoot(path string) string {
	path = strings.TrimSpace(path)
	for len(path) > 1 && strings.HasSuffix(path, "/") {
		path = path[:len(path)-1]
	}
	for {
		i := strings.LastIndex(path, "/")
		if i < 0 {
			return path
		}
		seg := path[i+1:]
		if !isParamSegment(seg) {
			return path
		}
		path = path[:i]
		if path == "" {
			return "/"
		}
	}
}

// isParamSegment reports whether a path segment carries a
// `{param}` template, raw or percent-encoded.
func isParamSegment(seg string) bool {
	if open := strings.Index(seg, "{"); open >= 0 && strings.Contains(seg[open:], "}") {
		return true
	}
	lower := strings.ToLower(seg)
	open := strings.Index(lower, "%7b")
	return open >= 0 && strings.Contains(lower[open:], "%7d")
}

// FindAsymmetries returns every write operation on a resource
// whose declared auth is strictly weaker than that resource's
// read, sorted by (path, write method in verb-try order). A
// resource is a path template with trailing parameter segments
// stripped, so a guarded read on the collection covers unguarded
// writes on its items (the Dolibarr shape). The read baseline is
// the strongest GET on the resource — or HEAD when no GET is
// declared, GET winning ties; a resource with no read, or with
// no weaker write, contributes nothing. A write that is stronger
// than its read (public read, secured write) is not flagged:
// guarding the write more than the read is not a hole. Method and
// state spelling is normalised (case, padding), and an exact
// duplicate write entry is reported once.
func FindAsymmetries(inventory []models.OperationSecurity) []Asymmetry {
	byRoot := make(map[string][]models.OperationSecurity)
	for _, op := range inventory {
		op.Method = strings.ToUpper(strings.TrimSpace(op.Method))
		op.State = strings.ToLower(strings.TrimSpace(op.State))
		op.Path = strings.TrimSpace(op.Path)
		root := resourceRoot(op.Path)
		byRoot[root] = append(byRoot[root], op)
	}
	roots := make([]string, 0, len(byRoot))
	for root := range byRoot {
		roots = append(roots, root)
	}
	sort.Strings(roots)
	out := []Asymmetry{}
	for _, root := range roots {
		ops := byRoot[root]
		var read *models.OperationSecurity
		// Writes indexed by (path, method): scanning every write
		// for every path is quadratic on a huge single resource.
		writes := make(map[string]map[string][]models.OperationSecurity)
		for _, op := range ops {
			if writes[op.Path] == nil {
				writes[op.Path] = make(map[string][]models.OperationSecurity)
			}
			writes[op.Path][op.Method] = append(writes[op.Path][op.Method], op)
			if op.Method == "GET" || op.Method == "HEAD" {
				better := read == nil || strength(op.State) > strength(read.State) ||
					(strength(op.State) == strength(read.State) &&
						read.Method == "HEAD" && op.Method == "GET")
				if better {
					op := op
					read = &op
				}
			}
		}
		if read == nil {
			continue
		}
		// Writes on one path, in verb-try order, then the next
		// path in sorted order — so the output is deterministic.
		writePaths := make([]string, 0, len(writes))
		for path := range writes {
			writePaths = append(writePaths, path)
		}
		sort.Strings(writePaths)
		seen := make(map[string]bool)
		for _, path := range writePaths {
			for _, method := range writeMethods {
				for _, write := range writes[path][method] {
					if strength(write.State) >= strength(read.State) {
						continue
					}
					key := write.Path + "\x00" + write.Method + "\x00" + write.State
					if seen[key] {
						continue
					}
					seen[key] = true
					out = append(out, Asymmetry{
						Path:        write.Path,
						ReadMethod:  read.Method,
						ReadState:   read.State,
						WriteMethod: write.Method,
						WriteState:  write.State,
						Kind:        kindName(read.State, write.State),
					})
				}
			}
		}
	}
	return out
}
