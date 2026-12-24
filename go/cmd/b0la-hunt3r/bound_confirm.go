package main

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// confirmTwiceBound is the second-clean-run bar
// (2026-12-23, Week 4 audit section 2; request binding
// added 2026-12-24 lane X): both runs must confirm the
// same finding AND bind the same request — method,
// object URL identity and exact request-body hash —
// and, for private-value proof, the same proof value
// hash. Field-name-only binding no longer reproduces a
// finding, and neither does a swapped body object or a
// method change on one URL. The proof hash is the
// decision's own MarkerHash (Judge/JudgeWrite record
// sha256(value) there), so no raw value is handled here.
//
// Read paths (replay, matrix read) and same-object
// write paths (verify-write, matrix write: restore puts
// the canary back and the identical write re-runs) both
// use this helper with each run's actual sent exchange.
// Fresh-object designs deliberately do not: delete-lab
// and markerless-delete plant a new object per run, so
// object binding would downgrade their legitimate
// reproduction; their marker/token hash, removal and
// cleanup gates bind instead.
func confirmTwiceBound(first, second oracle.Decision, firstEx, secondEx models.Exchange) oracle.Decision {
	return oracle.ConfirmTwiceBound(
		oracle.BoundRun{
			Decision: first, ObjectURL: firstEx.URL,
			ProofValueHash:  first.MarkerHash,
			Method:          firstEx.Method,
			RequestBodyHash: oracle.RequestBodyHash(firstEx.RequestBody),
		},
		oracle.BoundRun{
			Decision: second, ObjectURL: secondEx.URL,
			ProofValueHash:  second.MarkerHash,
			Method:          secondEx.Method,
			RequestBodyHash: oracle.RequestBodyHash(secondEx.RequestBody),
		},
	).Decision
}
