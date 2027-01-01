package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

// cmdDeleteLive runs the controlled local DELETE lab
// proof harness (stateverify.RunDeleteLab, CLI 190,
// 2026-12-20), the REST sibling of gql-live: a
// self-built in-process lab whose cross-account DELETE
// shape is selected by --mode, judged by the real
// stateverify/oracle over loopback HTTP and reproduced
// twice. The mode set is enumerated from
// stateverify.DeleteLabModes — the same list Valid
// accepts — so --list-modes, --all and the unknown-mode
// error can never drift from the harness.
//
// Reviewer notes (2026-12-20): this is deliberately not
// a gql-live mode (the GraphQL lab's
// vulnerable/defended/partial resolver switch has no
// equivalent for REST shapes like lying_204_noop or
// partial_rate_limited), and there is deliberately no
// --serve: the delete lab's identities are plain labels
// by design, so serving it beyond the in-process
// harness would need real authentication first.
// Loopback only, self-built lab — it proves engine
// judging of DELETE shapes, not any third-party
// product.
const deleteLiveUsage = "usage: b0la-hunt3r delete-live [--mode <mode>|--all] [--json] | --list-modes [--json]"

func deleteLabModeNames() []string {
	modes := stateverify.DeleteLabModes()
	names := make([]string, len(modes))
	for i, m := range modes {
		names[i] = string(m)
	}
	return names
}

func cmdDeleteLive(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	argv, ok := normalizeValueFlags(argv,
		[]string{"--mode"}, deleteLiveUsage, stderr)
	if !ok {
		return 2
	}
	mode := stateverify.DeleteLabVulnerable
	modeSet, all, listModes, asJSON := false, false, false, false
	seenFlag := map[string]bool{}
	for i := 0; i < len(argv); i++ {
		if seenFlag[argv[i]] {
			fmt.Fprintln(stderr, deleteLiveUsage)
			return 2
		}
		seenFlag[argv[i]] = true
		switch argv[i] {
		case "--mode":
			if i+1 >= len(argv) || strings.HasPrefix(argv[i+1], "--") {
				fmt.Fprintln(stderr, deleteLiveUsage)
				return 2
			}
			mode = stateverify.DeleteLabMode(argv[i+1])
			modeSet = true
			i++
		case "--all":
			all = true
		case "--list-modes":
			listModes = true
		case "--json":
			asJSON = true
		default:
			// Never echo the argument: an unknown
			// --flag=value would write the value to
			// stderr/logs.
			fmt.Fprintln(stderr, deleteLiveUsage)
			return 2
		}
	}
	if listModes {
		if modeSet || all {
			fmt.Fprintln(stderr, deleteLiveUsage)
			return 2
		}
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(deleteLabModeNames()); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return 2
			}
			return 0
		}
		for _, name := range deleteLabModeNames() {
			fmt.Fprintln(stdout, name)
		}
		return 0
	}
	if all && modeSet {
		fmt.Fprintln(stderr, deleteLiveUsage)
		return 2
	}
	if !all && !mode.Valid() {
		// The supplied value is withheld for the same
		// reason unknown flags are; the valid set is
		// the enumeration itself.
		fmt.Fprintf(stderr, "ERROR: unknown mode (want one of: %s)\n",
			strings.Join(deleteLabModeNames(), "|"))
		return 2
	}
	modes := []stateverify.DeleteLabMode{mode}
	if all {
		modes = stateverify.DeleteLabModes()
	}
	results := make([]stateverify.DeleteLabResult, 0, len(modes))
	for _, m := range modes {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		res, err := stateverify.RunDeleteLab(ctx, m)
		cancel()
		if err != nil {
			// m comes from the enumeration (or was
			// Valid-checked), so naming it is safe.
			fmt.Fprintf(stderr, "ERROR: delete-live mode %s: %v\n", m, err)
			return 2
		}
		results = append(results, res)
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		var payload any
		if all {
			views := make([]deleteLiveView, len(results))
			for i, res := range results {
				views[i] = deleteLiveViewOf(res)
			}
			payload = views
		} else {
			payload = deleteLiveViewOf(results[0])
		}
		if err := enc.Encode(payload); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		return 0
	}
	for _, res := range results {
		fmt.Fprintf(stdout, "Delete live lab proof (mode=%s, controlled local lab)\n", res.Mode)
		fmt.Fprintf(stdout, "  %-18s %s class=%s reportable=%v reproductions=%d runs=%d cleanup_verified=%v objects_remaining=%d cross_delete_attempts=%d\n",
			"delete", res.Decision.Verdict, gqlClassOrDash(res.Decision),
			res.Decision.Reportable, res.Decision.Reproductions, len(res.Runs),
			res.CleanupVerified, res.ObjectsRemaining, res.CrossDeleteAttempts)
		fmt.Fprintf(stdout, "  controls owner_delete_ok=%v attacker_baseline_clean=%v unauthenticated_clean=%v\n",
			res.Controls.OwnerDeleteOK, res.Controls.AttackerBaselineClean,
			res.Controls.UnauthenticatedClean)
		fmt.Fprintf(stdout, "  reason: %s\n", res.Decision.Reason)
	}
	return 0
}

// deleteLiveView is the --json shape: snake_case and
// marker-hash only, matching gql-live's report style.
// Class follows gqlClassOrDash — only a CONFIRMED
// verdict earns a class, so a defended or partial
// delete never prints object_delete beside a
// non-finding.
type deleteLiveView struct {
	Mode                string              `json:"mode"`
	Verdict             string              `json:"verdict"`
	Rule                string              `json:"rule"`
	Class               string              `json:"class"`
	Reportable          bool                `json:"reportable"`
	Reproductions       int                 `json:"reproductions"`
	Reason              string              `json:"reason"`
	Runs                []deleteLiveRunView `json:"runs"`
	Controls            deleteLiveControls  `json:"controls"`
	CleanupVerified     bool                `json:"cleanup_verified"`
	ObjectsRemaining    int                 `json:"objects_remaining"`
	CrossDeleteAttempts int                 `json:"cross_delete_attempts"`
	MarkerHash          string              `json:"marker_hash"`
	Note                string              `json:"note"`
}

type deleteLiveRunView struct {
	ObjectID        string `json:"object_id"`
	Verdict         string `json:"verdict"`
	PreStatus       int    `json:"pre_status"`
	WriteStatus     int    `json:"write_status"`
	PostStatus      int    `json:"post_status"`
	CleanupVerified bool   `json:"cleanup_verified"`
}

type deleteLiveControls struct {
	OwnerDeleteOK         bool `json:"owner_delete_ok"`
	AttackerBaselineClean bool `json:"attacker_baseline_clean"`
	UnauthenticatedClean  bool `json:"unauthenticated_clean"`
}

func deleteLiveViewOf(res stateverify.DeleteLabResult) deleteLiveView {
	view := deleteLiveView{
		Mode:                string(res.Mode),
		Verdict:             string(res.Decision.Verdict),
		Rule:                res.Decision.Rule,
		Class:               gqlClassOrDash(res.Decision),
		Reportable:          res.Decision.Reportable,
		Reproductions:       res.Decision.Reproductions,
		Reason:              res.Decision.Reason,
		Runs:                make([]deleteLiveRunView, 0, len(res.Runs)),
		CleanupVerified:     res.CleanupVerified,
		ObjectsRemaining:    res.ObjectsRemaining,
		CrossDeleteAttempts: res.CrossDeleteAttempts,
		MarkerHash:          res.MarkerHash,
		Note:                "controlled local lab; proves engine judging of DELETE shapes, not any third-party product",
		Controls: deleteLiveControls{
			OwnerDeleteOK:         res.Controls.OwnerDeleteOK,
			AttackerBaselineClean: res.Controls.AttackerBaselineClean,
			UnauthenticatedClean:  res.Controls.UnauthenticatedClean,
		},
	}
	for _, run := range res.Runs {
		view.Runs = append(view.Runs, deleteLiveRunView{
			ObjectID:        run.ObjectID,
			Verdict:         string(run.Decision.Verdict),
			PreStatus:       run.PreStatus,
			WriteStatus:     run.WriteStatus,
			PostStatus:      run.PostStatus,
			CleanupVerified: run.CleanupVerified,
		})
	}
	return view
}
