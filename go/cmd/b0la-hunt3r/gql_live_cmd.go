package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canaryfile"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/dvgaprobe"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/gqllab"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/identities"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// cmdGQLLive runs the controlled local GraphQL lab
// proof suite (CLI 188, 2026-12-19; paths extended
// 2026-12-20): direct document, node(id:) global-ID
// refetch, nodes(ids:) bulk, aliased and batched node
// reads, fragment/literal-ID reads, nested
// viewer.documents, deleteDocument and the
// second-identifier updateDocument mutation, each
// judged by the deterministic oracle / stateverify
// and reproduced twice. Loopback
// only, self-built lab — it proves engine judging of
// GraphQL shapes, not any third-party product.
const gqlLiveUsage = "usage: b0la-hunt3r gql-live [--mode vulnerable|defended|partial] [--json] | --serve [--port N] [--marker-file <path>] [--identities-out <path>] | --dvga-url <loopback-url> --identities <f> --owner <label> --as <label> --allow-writes --dvga-operator-ack --marker-file <path> [--json]"

func cmdGQLLive(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	// Value flags accept --name=value (house rule,
	// wave 12; glued form lane I 2026-12-31).
	argv, ok := normalizeValueFlags(argv,
		[]string{"--mode", "--port", "--marker-file",
			"--dvga-url", "--identities", "--owner", "--as",
			"--identities-out"}, gqlLiveUsage, stderr)
	if !ok {
		return 2
	}
	mode := gqllab.Vulnerable
	asJSON := false
	serve := false
	port := 4000
	markerFile, identitiesOut := "", ""
	dvgaURL, identitiesFile, ownerLabel, asLabel := "", "", "", ""
	allowWrites := false
	dvgaOperatorAck := false
	seenFlag := map[string]bool{}
	value := func(i int) (string, bool) {
		if i+1 >= len(argv) || strings.HasPrefix(argv[i+1], "--") {
			return "", false
		}
		return argv[i+1], true
	}
	for i := 0; i < len(argv); i++ {
		if seenFlag[argv[i]] {
			fmt.Fprintln(stderr, gqlLiveUsage)
			return 2
		}
		seenFlag[argv[i]] = true
		switch argv[i] {
		case "--mode":
			if _, ok := value(i); !ok {
				fmt.Fprintln(stderr, gqlLiveUsage)
				return 2
			}
			mode = gqllab.Mode(argv[i+1])
			i++
		case "--json":
			asJSON = true
		case "--serve":
			serve = true
		case "--port":
			if _, ok := value(i); !ok {
				fmt.Fprintln(stderr, gqlLiveUsage)
				return 2
			}
			n, err := strconv.Atoi(argv[i+1])
			if err != nil || n < 0 || n > 65535 {
				fmt.Fprintln(stderr, "ERROR: invalid --port")
				return 2
			}
			port = n
			i++
		case "--marker-file":
			if _, ok := value(i); !ok {
				fmt.Fprintln(stderr, gqlLiveUsage)
				return 2
			}
			markerFile = argv[i+1]
			i++
		case "--dvga-url", "--identities", "--owner", "--as":
			if _, ok := value(i); !ok {
				fmt.Fprintln(stderr, gqlLiveUsage)
				return 2
			}
			switch argv[i] {
			case "--dvga-url":
				dvgaURL = argv[i+1]
			case "--identities":
				identitiesFile = argv[i+1]
			case "--owner":
				ownerLabel = argv[i+1]
			case "--as":
				asLabel = argv[i+1]
			}
			i++
		case "--allow-writes":
			allowWrites = true
		case "--dvga-operator-ack":
			dvgaOperatorAck = true
		case "--identities-out":
			if _, ok := value(i); !ok {
				fmt.Fprintln(stderr, gqlLiveUsage)
				return 2
			}
			identitiesOut = argv[i+1]
			i++
		default:
			fmt.Fprintln(stderr, gqlLiveUsage)
			return 2
		}
	}
	if !gqllab.ValidMode(mode) {
		fmt.Fprintln(stderr, "ERROR: unknown mode (vulnerable|defended|partial)")
		return 2
	}
	if dvgaURL != "" {
		if serve || !allowWrites || !dvgaOperatorAck || identitiesFile == "" ||
			ownerLabel == "" || asLabel == "" || markerFile == "" {
			fmt.Fprintln(stderr, "ERROR: --dvga-url needs --identities, --owner, --as, --allow-writes, --dvga-operator-ack and --marker-file (edit/delete legs are writes; the ack attests an authorised, operator-started loopback DVGA with disposable accounts — see docs/graphql-live-lab.md runbook)")
			return 2
		}
		return runDVGAProbe(dvgaURL, identitiesFile, ownerLabel, asLabel, markerFile, asJSON, stdout, stderr)
	}
	if serve {
		if asJSON {
			fmt.Fprintln(stderr, "ERROR: --json does not combine with --serve")
			return 2
		}
		return serveGQLLab(mode, port, markerFile, identitiesOut, stdout, stderr)
	}
	if dvgaOperatorAck {
		fmt.Fprintln(stderr, "ERROR: --dvga-operator-ack needs --dvga-url")
		return 2
	}
	if markerFile != "" || identitiesOut != "" {
		fmt.Fprintln(stderr, "ERROR: --marker-file/--identities-out need --serve")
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
	fmt.Fprintf(stdout, "  %-18s %s class=%s reportable=%v runs=%d cleanup_verified=%v (%d ms)\n",
		rep.Update.Path, rep.Update.Decision.Verdict, gqlClassOrDash(rep.Update.Decision),
		rep.Update.Decision.Reportable, rep.UpdateRuns, rep.CleanupOK, rep.Update.DurationMS)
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

// startGQLLab binds the controlled lab on loopback
// only (127.0.0.1, never 0.0.0.0 — a vulnerable demo
// service must not become a LAN service) and serves in
// the background. Port 0 picks a free port (tests).
func startGQLLab(mode gqllab.Mode, port int) (*gqllab.Server, string, func(), error) {
	srv, err := gqllab.New(mode)
	if err != nil {
		return nil, "", nil, err
	}
	base, shutdown, err := listenGQLLab(srv, port)
	if err != nil {
		return nil, "", nil, err
	}
	return srv, base, shutdown, nil
}

func listenGQLLab(srv *gqllab.Server, port int) (string, func(), error) {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return "", nil, err
	}
	httpSrv := &http.Server{Handler: srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	shutdown := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}
	return "http://" + ln.Addr().String(), shutdown, nil
}

// writeLabFile0600 writes a demo file refusing to
// overwrite: clobbering an operator's marker or
// identities file would silently break their run.
func writeLabFile0600(path, content string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// serveGQLLab runs the lab as a standalone loopback
// service so the operator-facing commands
// (authz-matrix with examples/authz-matrix-graphql-plan.json,
// verify-write, replay) can be exercised against it
// exactly as against a client GraphQL API. The marker
// and fixture identities are written to 0600 files on
// request; only the marker hash prints.
func serveGQLLab(mode gqllab.Mode, port int, markerFile, identitiesOut string, stdout, stderr io.Writer) int {
	// Files first, listen second: a file failure must
	// not leave a live lab (or a marker file for a dead
	// one blocking the rerun via O_EXCL).
	srv, err := gqllab.New(mode)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	// Roll back files we created if a later step
	// fails: a marker file for a dead lab blocks the
	// rerun via O_EXCL with a mismatched marker.
	var created []string
	rollback := func() {
		for _, path := range created {
			_ = os.Remove(path)
		}
	}
	if markerFile != "" {
		if err := writeLabFile0600(markerFile, srv.AliceMarker+"\n"); err != nil {
			fmt.Fprintf(stderr, "ERROR: marker file: %s\n", errNoEcho(err, markerFile))
			return 2
		}
		created = append(created, markerFile)
	}
	if identitiesOut != "" {
		if err := writeLabFile0600(identitiesOut, gqllab.DemoIdentitiesYAML()); err != nil {
			rollback()
			fmt.Fprintf(stderr, "ERROR: identities file: %s\n", errNoEcho(err, identitiesOut))
			return 2
		}
		created = append(created, identitiesOut)
	}
	base, shutdown, err := listenGQLLab(srv, port)
	if err != nil {
		rollback()
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	defer shutdown()
	// Fail fast if the serving banner cannot be
	// written: a lab the operator cannot see the
	// address of must not keep serving blind.
	cw := &checkedWriter{w: stdout}
	stdout = cw
	sum := sha256.Sum256([]byte(srv.AliceMarker))
	fmt.Fprintf(stdout, "GraphQL controlled lab serving (mode=%s) at %s/graphql — loopback only, self-built demo, not a third-party product\n", mode, base)
	fmt.Fprintf(stdout, "  alice document global ID: %s (marker sha256 %s)\n", gqllab.GlobalID("1"), hex.EncodeToString(sum[:]))
	if markerFile != "" {
		fmt.Fprintln(stdout, "  marker file written (mode 0600, path withheld)")
	}
	if identitiesOut != "" {
		fmt.Fprintln(stdout, "  identities file written (mode 0600, fixture tokens, path withheld)")
	}
	fmt.Fprintln(stdout, "  Ctrl-C to stop")
	if cw.err != nil {
		rollback()
		fmt.Fprintf(stderr, "ERROR: output write failed: %v\n", cw.err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	fmt.Fprintln(stdout, "lab stopped")
	return 0
}

// runDVGAProbe runs the DVGA-shaped paste probe against
// an operator-supplied loopback DVGA endpoint. The tool
// never starts DVGA (command injection by design); the
// operator runs it loopback-only. Exit 1 when any path
// is reportable, 0 when none is, 2 on setup failure.
func runDVGAProbe(endpoint, identitiesFile, ownerLabel, asLabel, markerFile string, asJSON bool, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	ids, err := identities.LoadIdentities(identitiesFile)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	byLabel := map[string]dvgaprobe.Identity{}
	for _, id := range ids {
		byLabel[id.Label] = dvgaprobe.Identity{Label: id.Label, Headers: id.AuthHeaders}
	}
	owner, okOwner := byLabel[ownerLabel]
	as, okAs := byLabel[asLabel]
	if !okOwner || !okAs {
		fmt.Fprintf(stderr, "ERROR: identities file lacks owner %q or as %q\n", ownerLabel, asLabel)
		return 2
	}
	marker, err := canaryfile.Read(markerFile)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	// --allow-writes + --dvga-operator-ack are the
	// operator attestations; RequirePreflight makes the
	// probe refuse before traffic if any checklist item
	// (scope, distinct identities, marker) fails.
	results, err := dvgaprobe.Run(ctx, dvgaprobe.Config{
		Endpoint: endpoint, Owner: owner, As: as, Marker: marker,
		RequirePreflight: true,
		Preflight: dvgaprobe.Preflight{
			AuthorisedLab:           true,
			OperatorStartedLoopback: true,
			WritesInScope:           true,
			DisposableAccounts:      true,
			CleanupAccepted:         true,
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	reportable := false
	for _, r := range results {
		if r.Reportable {
			reportable = true
		}
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(results); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else {
		fmt.Fprintf(stdout, "DVGA paste probe (%s, operator-run loopback lab)\n", endpoint)
		for _, r := range results {
			class := "-"
			if r.Verdict == oracle.Confirmed && r.Class != "" {
				class = string(r.Class)
			}
			fmt.Fprintf(stdout, "  %-28s %s class=%s classification=%s cross=%s anon=%s reportable=%v — %s\n",
				r.Path, r.Verdict, class, r.Classification,
				r.CrossAccountVerdict, r.AnonymousVerdict, r.Reportable, r.Reason)
		}
	}
	if reportable {
		return 1
	}
	return 0
}
