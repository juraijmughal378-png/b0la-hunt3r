package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// cmdMenuArgs is the dispatch entry point: menu takes no
// arguments, so any extra arg is a usage error (exit 2) rather
// than silently ignored.
func cmdMenuArgs(argv []string, stdout, stderr io.Writer) int {
	if len(argv) > 0 {
		fmt.Fprintln(stderr, "usage: b0la-hunt3r menu")
		return 2
	}
	return cmdMenu(stdout, stderr)
}

// cmdMenu is the interactive launcher (CLI 198): it prints the
// [1]-[8] menu, reads one choice from stdin, and routes it. It is
// single-shot (no loop), so EOF on stdin yields an empty choice
// and the invalid-choice exit 1 rather than a hang or a re-prompt.
func cmdMenu(stdout, stderr io.Writer) int {
	return cmdMenuIO(os.Stdin, stdout, stderr)
}

// cmdMenuIO is cmdMenu with stdin injected for tests.
func cmdMenuIO(stdin io.Reader, stdout, stderr io.Writer) int {
	red, cyan, green, yellow, magenta, reset := "\033[31m\033[1m", "\033[36m\033[1m", "\033[32m\033[1m", "\033[33m\033[1m", "\033[35m\033[1m", "\033[0m"
	fmt.Fprintln(stdout, red+"██████╗  ██████╗ ██╗      █████╗       ██╗  ██╗██╗   ██╗███╗   ██╗████████╗██████╗ ██████╗"+reset)
	fmt.Fprintln(stdout, red+"██╔══██╗██╔═████╗██║     ██╔══██╗      ██║  ██║██║   ██║████╗  ██║╚══██╔══╝╚════██╗██╔══██╗"+reset)
	fmt.Fprintln(stdout, red+"██████╔╝██║██╔██║██║     ███████║█████╗███████║██║   ██║██╔██╗ ██║   ██║    █████╔╝██████╔╝"+reset)
	fmt.Fprintln(stdout, red+"██╔══██╗████╔╝██║██║     ██╔══██║╚════╝██╔══██║██║   ██║██║╚██╗██║   ██║    ╚═══██╗██╔══██╗"+reset)
	fmt.Fprintln(stdout, red+"██████╔╝╚██████╔╝███████╗██║  ██║      ██║  ██║╚██████╔╝██║ ╚████║   ██║   ██████╔╝██║  ██║"+reset)
	fmt.Fprintln(stdout, red+"╚═════╝  ╚═════╝ ╚══════╝╚═╝  ╚═╝      ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚═════╝ ╚═╝  ╚═╝"+reset)
	fmt.Fprintln(stdout, cyan+"\n  B0LA-HUNT3R — verification-first BOLA agent"+reset)
	fmt.Fprintln(stdout, green+"  Coded by Juraij Sadaqat (Dr4g0n J)"+reset)
	fmt.Fprintln(stdout, magenta+"  github: https://github.com/juraijmughal378-png/b0la-hunt3r"+reset)
	fmt.Fprintln(stdout, cyan+"  For authorised security assessments only."+reset)
	fmt.Fprintln(stdout, yellow+"\nSelect an option:"+reset)
	fmt.Fprintln(stdout, cyan+"[1] Analyze recordings       [5] Coverage"+reset)
	fmt.Fprintln(stdout, cyan+"[2] Validate config          [6] Exposure"+reset)
	fmt.Fprintln(stdout, cyan+"[3] Replay cross-identity    [7] Signals"+reset)
	fmt.Fprintln(stdout, cyan+"[4] Report                   [8] About"+reset)
	fmt.Fprintln(stdout, cyan+"[0] Exit"+reset)
	fmt.Fprint(stdout, "\nEnter your choice: ")
	r := bufio.NewReader(stdin)
	choice, _ := r.ReadString('\n')
	choice = strings.TrimSpace(choice)
	ask := func(p string) string {
		fmt.Fprint(stdout, p)
		s, _ := r.ReadString('\n')
		return strings.TrimSpace(s)
	}
	switch choice {
	case "1":
		return cmdAnalyze([]string{ask("Export file: ")}, stdout, stderr)
	case "2":
		return cmdValidateConfig([]string{ask("Config file: ")}, stdout, stderr)
	case "3":
		return run([]string{"replay", "--help"}, stdout, stderr)
	case "4":
		// There is no bare "report" subcommand; client-report is
		// the report builder, so its usage is the help to show.
		return run([]string{"client-report", "--help"}, stdout, stderr)
	case "5":
		return run([]string{"coverage", "--help"}, stdout, stderr)
	case "6":
		return run([]string{"exposure", "--help"}, stdout, stderr)
	case "7":
		return run([]string{"signals", "--help"}, stdout, stderr)
	case "8":
		fmt.Fprintln(stdout, "B0LA-HUNT3R — hunt the monsters, become the dragon.")
		return 0
	case "0":
		return 0
	default:
		fmt.Fprintln(stdout, "Invalid choice. Please enter between 1 to 8 (0 to exit).")
		return 1
	}
}
