package negtest

import "strings"

// Honesty labels for generated artefacts (2026-12-24).
//
// The generated headers used to say only "previously
// confirmed finding", which reads as if the generator had
// authenticated the source. It has not: Generate consumes
// operator-supplied descriptors, and the pack adapter
// (internal/packnegtest) converts in-memory packs without
// checking any pack manifest or signature. The same label
// discipline as client-report/SARIF therefore applies here:
// state plainly what was not verified, which findings are
// excluded by design, and who owns seeding/cleanup, on the
// face of every artefact a reviewer or CI log might show.
var honestyNotes = []string{
	"Provenance: cases come from operator-supplied descriptors or converted evidence packs. Generation does not verify any source pack manifest or signature, so source pack authenticity is not verified by this suite; verify packs with verify-pack (and --signature with an out-of-band public key) before trusting a case.",
	"Scope: only confirmed, reportable, non-shared findings belong here. Shared-by-design and public objects are excluded upstream; do not add them, because cross-identity access to those is legitimate and this suite would report it as a failure by design.",
	"Cleanup: this suite does not create, restore or clean up seeded objects. Write cases mutate the seeded object and the DELETE owner leg destroys it; re-seed the owner objects and canary markers before every run.",
}

// writeHonestyComment renders the notes as a comment block
// with the given line prefix ("// " or "# "), wrapped so
// generated headers stay reviewable, followed by a blank
// comment line.
func writeHonestyComment(b *strings.Builder, prefix string) {
	for _, note := range honestyNotes {
		for _, line := range wrapComment(note, 68) {
			b.WriteString(prefix + line + "\n")
		}
	}
	b.WriteString(strings.TrimRight(prefix, " ") + "\n")
}

func wrapComment(text string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && len(line)+1+len(word) > width {
			lines = append(lines, line)
			line = word
			continue
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}
