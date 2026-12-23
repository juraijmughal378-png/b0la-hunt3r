package main

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// confirmTwiceBound is the read-path second-clean-run
// bar (2026-12-23, Week 4 audit section 2): both runs
// must confirm the same finding AND bind the same
// object (normalised URL identity hash) and, for
// private-value proof, the same proof value hash —
// field-name-only binding no longer reproduces a
// finding. The proof hash is the decision's own
// MarkerHash (Judge records sha256(value) there for
// private-value proof), so no raw value is handled
// here. Write/delete paths keep plain ConfirmTwice:
// their proof binds through owner-side pre/post state
// hashes and cleanup, and a re-planted object may
// legitimately carry a new ID on the second run.
func confirmTwiceBound(first, second oracle.Decision, firstURL, secondURL string) oracle.Decision {
	return oracle.ConfirmTwiceBound(
		oracle.BoundRun{Decision: first, ObjectURL: firstURL, ProofValueHash: first.MarkerHash},
		oracle.BoundRun{Decision: second, ObjectURL: secondURL, ProofValueHash: second.MarkerHash},
	).Decision
}
