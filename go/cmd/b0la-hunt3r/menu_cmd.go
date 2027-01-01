package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// menuMaxLine bounds one menu input line. A choice is
// two characters and a file path is far shorter than
// this; the bound exists so a hostile or accidental
// endless line on stdin (a pasted binary, a redirected
// recording) cannot grow memory without limit through
// an unbounded ReadString (wave3 lane D).
const menuMaxLine = 8192

// readMenuLine reads one line, retaining at most
// menuMaxLine bytes and discarding the rest of the
// line, so the next prompt still starts at a line
// boundary. EOF without a newline returns what arrived,
// exactly as the previous ReadString call did.
func readMenuLine(r *bufio.Reader) string {
	line, _ := readMenuLineBounded(r)
	return line
}

// readMenuLineBounded is readMenuLine plus an overflow
// signal: a line whose content (newline excluded) is
// longer than menuMaxLine reports overflow, so callers
// refuse it instead of acting on the retained prefix.
// Without the signal, "16" padded past the cap with a
// garbage suffix trimmed to a valid choice, and a real
// path padded past the cap opened as if the suffix had
// never been typed (lane F 2027-01-01).
func readMenuLineBounded(r *bufio.Reader) (string, bool) {
	var buf []byte
	content := 0
	var last byte
	for {
		chunk, err := r.ReadSlice('\n')
		body := chunk
		if err == nil && len(body) > 0 && body[len(body)-1] == '\n' {
			body = body[:len(body)-1]
		}
		content += len(body)
		if len(body) > 0 {
			last = body[len(body)-1]
		}
		if room := menuMaxLine - len(buf); room > 0 {
			keep := chunk
			if len(keep) > room {
				keep = keep[:room]
			}
			buf = append(buf, keep...)
		}
		if err != bufio.ErrBufferFull {
			// A trailing CR (CRLF line ending) is not
			// content: it must not shrink the usable
			// cap by one versus LF.
			if last == '\r' {
				content--
			}
			return string(buf), content > menuMaxLine
		}
	}
}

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
// [1]-[16] menu, reads one choice from stdin, and routes it. It is
// single-shot (no loop), so EOF on stdin yields an empty choice
// and the invalid-choice exit 1 rather than a hang or a re-prompt.
func cmdMenu(stdout, stderr io.Writer) int {
	return cmdMenuIO(os.Stdin, stdout, stderr)
}

// cmdMenuIO is cmdMenu with stdin injected for tests.
func cmdMenuIO(stdin io.Reader, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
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
	fmt.Fprintln(stdout, cyan+"[9] Permutation plan (permplan)"+reset)
	fmt.Fprintln(stdout, cyan+"[10] Permutation coverage (perm-coverage)"+reset)
	fmt.Fprintln(stdout, cyan+"[11] Permutation diff (perm-diff)"+reset)
	fmt.Fprintln(stdout, cyan+"[12] Permutation trend (perm-trend)"+reset)
	fmt.Fprintln(stdout, cyan+"[13] Telemetry BOLA join (telemetry-bola)"+reset)
	fmt.Fprintln(stdout, cyan+"[14] False-positive triage (fp-triage)"+reset)
	fmt.Fprintln(stdout, cyan+"[15] Normalisation audit (norm-audit)"+reset)
	fmt.Fprintln(stdout, cyan+"[16] Mutation audit (mutation-audit)"+reset)
	fmt.Fprintln(stdout, cyan+"[0] Exit"+reset)
	fmt.Fprint(stdout, yellow+"\nEnter your choice: "+reset)
	r := bufio.NewReader(stdin)
	choiceLine, choiceOverflow := readMenuLineBounded(r)
	choice := strings.TrimSpace(choiceLine)
	if choiceOverflow {
		choice = ""
	}
	askOverflow := false
	ask := func(p string) string {
		if askOverflow {
			// Already refused: do not prompt for more
			// answers the routed command will never use.
			return ""
		}
		fmt.Fprint(stdout, yellow+p+reset)
		line, overflow := readMenuLineBounded(r)
		if overflow {
			askOverflow = true
		}
		return strings.TrimSpace(line)
	}
	// tooLong reports (once per routed command) that a
	// follow-up answer exceeded the line cap and was
	// refused rather than truncated into a path.
	tooLong := func() bool {
		if askOverflow {
			fmt.Fprintln(stderr, "ERROR: input line too long")
			return true
		}
		return false
	}
	switch choice {
	case "1":
		path := ask("Export file: ")
		if tooLong() {
			return 2
		}
		return cmdAnalyze([]string{path}, stdout, stderr)
	case "2":
		path := ask("Config file: ")
		if tooLong() {
			return 2
		}
		return cmdValidateConfig([]string{path}, stdout, stderr)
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
		fmt.Fprintln(stdout, green+"B0LA-HUNT3R — hunt the monsters, become the dragon."+reset)
		return 0
	case "9":
		// permplan (CLI 199) planning only: prompt for the
		// request file, like [1]/[2] prompt for theirs.
		path := ask("Permplan request file: ")
		if tooLong() {
			return 2
		}
		return cmdPermplan([]string{path}, stdout, stderr)
	case "10":
		// perm-coverage (CLI 200) offline accounting:
		// prompt for the plan and executed-record files.
		plan := ask("Plan file (permplan --json output): ")
		executed := ask("Executed record file: ")
		if tooLong() {
			return 2
		}
		return cmdPermCoverage([]string{plan, executed}, stdout, stderr)
	case "11":
		// perm-diff (CLI 201) offline regression gate:
		// prompt for baseline and current coverage reports.
		baseline := ask("Baseline coverage report file: ")
		current := ask("Current coverage report file: ")
		if tooLong() {
			return 2
		}
		return cmdPermDiff([]string{baseline, current}, stdout, stderr)
	case "12":
		// perm-trend (CLI 202): three snapshots in order.
		first := ask("First coverage report file: ")
		second := ask("Second coverage report file: ")
		third := ask("Third coverage report file: ")
		if tooLong() {
			return 2
		}
		return cmdPermTrend([]string{first, second, third}, stdout, stderr)
	case "13":
		// telemetry-bola (CLI 203): passive join file.
		path := ask("Telemetry file (access+auth+ownership JSON): ")
		if tooLong() {
			return 2
		}
		return cmdTelemetryBola([]string{path}, stdout, stderr)
	case "14":
		// fp-triage (CLI 204): recorded cases file.
		path := ask("FP triage cases file: ")
		if tooLong() {
			return 2
		}
		return cmdFPTriage([]string{path}, stdout, stderr)
	case "15":
		// norm-audit (CLI 205): recorded cases file.
		path := ask("Norm audit cases file: ")
		if tooLong() {
			return 2
		}
		return cmdNormAudit([]string{path}, stdout, stderr)
	case "16":
		// mutation-audit (CLI 206): recorded cases file.
		path := ask("Mutation audit cases file: ")
		if tooLong() {
			return 2
		}
		return cmdMutationAudit([]string{path}, stdout, stderr)
	case "0":
		return 0
	default:
		fmt.Fprintln(stdout, red+"Invalid choice. Please enter 1 to 16 (0 to exit)."+reset)
		return 1
	}
}
