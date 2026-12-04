// Command b0la-hunt3r is the B0LA-HUNT3R command-line entry point
// (Go port; mirrors b0la_hunt3r/cli.py).
//
// The Week 1 behaviour is preserved: with no arguments the banner and
// a status summary print; a bare target argument is scope-checked
// and refused with exit 2 when it is out of scope. Subcommands are
// wired as their modules are ported; currently:
//
//	validate-config <file>     check an identities YAML file
//
// The remaining Python subcommands (analyze, coverage, exposure,
// jwt-claims, depgraph, import-har, ids, spec-security) land as
// their modules are ported — see DESIGN.md, "Go migration".
package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/identities"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// version mirrors b0la_hunt3r/__init__.py __version__.
const version = "0.1.0"

// banner is the Kali-style banner, preserved from the Python CLI.
const banner = `
 ____   ___  _        _       _   _ _   _ _   _ _____ _____ ____
| __ ) / _ \| |      / \     | | | | | | | \ | |_   _|___ /|  _ \
|  _ \| | | | |     / _ \    | |_| | | | |  \| | | |   |_ \| |_) |
| |_) | |_| | |___ / ___ \   |  _  | |_| | |\  | | |  ___) |  _ <
|____/ \___/|_____/_/   \_\  |_| |_|\___/|_| \_| |_| |____/|_| \_\
        verification-first BOLA hunter — no finding without proof
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(argv []string, stdout, stderr io.Writer) int {
	if len(argv) > 0 {
		switch argv[0] {
		case "validate-config":
			return cmdValidateConfig(argv[1:], stdout, stderr)
		case "--version", "-version":
			fmt.Fprintf(stdout, "B0LA-HUNT3R %s\n", version)
			return 0
		}
	}
	return legacyMain(argv, stdout, stderr)
}

// legacyMain preserves the Python CLI's original front end: banner,
// status with no target, scope check with a bare target.
func legacyMain(argv []string, stdout, stderr io.Writer) int {
	var target string
	for _, a := range argv {
		if strings.HasPrefix(a, "-") {
			fmt.Fprintf(stderr, "unrecognised argument: %s\n", a)
			return 2
		}
		target = a
	}

	fmt.Fprint(stdout, banner)
	if target == "" {
		fmt.Fprintln(stdout, "Status: Go port in progress — the scope guard, the core")
		fmt.Fprintln(stdout, "models and the identities loader are ported, with tests")
		fmt.Fprintln(stdout, "mirrored from the Python suite. The remaining modules")
		fmt.Fprintln(stdout, "still live in the Python reference implementation")
		fmt.Fprintln(stdout, "(see DESIGN.md, \"Go migration\").")
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout, "Usage:")
		fmt.Fprintln(stdout, "  b0la-hunt3r <target-url>                  scope-check a target")
		fmt.Fprintln(stdout, "  b0la-hunt3r validate-config <file>        check an identities file")
		return 0
	}

	if _, err := scope.DefaultScope().Check(target); err != nil {
		fmt.Fprintf(stderr, "REFUSED: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "Target in scope: %s\n", target)
	fmt.Fprintln(stdout, "Scope check only — the analysis subcommands land in the Go")
	fmt.Fprintln(stdout, "port as their modules are ported (see DESIGN.md).")
	return 0
}

func cmdValidateConfig(argv []string, stdout, stderr io.Writer) int {
	if len(argv) != 1 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r validate-config <file>")
		return 2
	}
	path := argv[0]
	ids, err := identities.LoadIdentities(path)
	if err != nil {
		fmt.Fprintf(stderr, "INVALID CONFIG: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "Config OK: %s\n", path)
	fmt.Fprintf(stdout, "  identities: %d\n", len(ids))
	for _, id := range ids {
		fmt.Fprintf(
			stdout, "  - %s: auth header names [%s], cookie names [%s]\n",
			id.Label, strings.Join(sortedKeys(id.AuthHeaders), ", "), strings.Join(sortedKeys(id.Cookies), ", "),
		)
	}
	fmt.Fprintln(stdout, "  (names only — auth values are never printed)")
	return 0
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return []string{"(none)"}
	}
	return keys
}
