package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/gqllab"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// cmdGQLLive runs the controlled local GraphQL lab
// proof suite (CLI 188, 2026-12-19): direct document,
// node(id:) global-ID refetch, nested viewer.documents
// and deleteDocument, each judged by the deterministic
// oracle / stateverify and reproduced twice. Loopback
// only, self-built lab — it proves engine judging of
// GraphQL shapes, not any third-party product.
func cmdGQLLive(argv []string, stdout, stderr io.Writer) int {
	mode := gqllab.Vulnerable
	asJSON := false
	for i := 0; i < len(argv); i++ {
		if argv[i] == "--mode" && i+1 < len(argv) {
			mode = gqllab.Mode(argv[i+1])
			i++
			continue
		}
		if argv[i] == "--json" {
			asJSON = true
			continue
		}
		fmt.Fprintln(stderr, "usage: b0la-hunt3r gql-live [--mode vulnerable|defended|partial] [--json]")
		return 2
	}
	if !gqllab.ValidMode(mode) {
		fmt.Fprintf(stderr, "ERROR: unknown mode %q (vulnerable|defended|partial)\n", mode)
		return 2
	}
	srv, err := gqllab.New(mode)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rep, err := gqllab.RunProofs(ctx, ts.URL, srv)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		return 0
	}
	fmt.Fprintf(stdout, "GraphQL live lab proof (mode=%s, controlled local lab)\n", rep.Mode)
	for _, p := range rep.Paths {
		fmt.Fprintf(stdout, "  %-18s %s class=%s reportable=%v reproductions=%d (%d ms)\n",
			p.Path, p.Decision.Verdict, gqlClassOrDash(p.Decision), p.Decision.Reportable,
			p.Decision.Reproductions, p.DurationMS)
	}
	fmt.Fprintf(stdout, "  %-18s %s class=%s reportable=%v runs=%d cleanup_verified=%v (%d ms)\n",
		rep.Delete.Path, rep.Delete.Decision.Verdict, gqlClassOrDash(rep.Delete.Decision),
		rep.Delete.Decision.Reportable, rep.DeleteRuns, rep.CleanupOK, rep.Delete.DurationMS)
	fmt.Fprintf(stdout, "  total %d ms; note: %s\n", rep.ElapsedMS, rep.Note)
	return 0
}

// gqlClassOrDash hides the class on non-confirmed verdicts:
// a defended delete may carry a state_transition class
// internally, but printing it beside NOT_CONFIRMED reads
// like a finding class. Only CONFIRMED earns a class.
func gqlClassOrDash(d oracle.Decision) string {
	if d.Verdict != oracle.Confirmed || d.Class == "" {
		return "-"
	}
	return string(d.Class)
}
