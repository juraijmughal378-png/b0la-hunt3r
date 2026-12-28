package xxe

import (
	"regexp"
	"strings"
)

// stylesheetPIRe reads one xml-stylesheet processing
// instruction's href. Only an absolute scheme href counts:
// a relative stylesheet is the ordinary shape, while an
// absolute one makes the processor fetch a document the
// sender chose (review 2026-12-28b).
var stylesheetPIRe = regexp.MustCompile(
	`(?i)^<\?xml-stylesheet[ \t\r\n](?:[^>]*?[ \t\r\n])?href[ \t\r\n]*=[ \t\r\n]*(?:"([a-z][a-z0-9+.-]*://[^"]*)"|'([a-z][a-z0-9+.-]*://[^']*)')`)

func isExternalStylesheetPI(pi string) bool {
	m := stylesheetPIRe.FindStringSubmatch(strings.TrimSpace(pi))
	return m != nil
}
