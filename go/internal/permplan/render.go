package permplan

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// RenderText renders the plan as deterministic plain text:
// the notice first (a plan is not a finding), the
// accounting, then rows in canonical order, untestable
// operations, unknown-privilege identities and skipped
// pairs — every section present even when empty, so an
// absent section can never be mistaken for "nothing was
// skipped". Colour/styling is the CLI's job; this stays
// diffable.
func RenderText(p Plan) string {
	var b strings.Builder
	b.WriteString("B0LA-HUNT3R permutation plan\n")
	b.WriteString(Notice + "\n\n")
	s := p.Summary
	fmt.Fprintf(&b, "operations: %d (%d testable, %d untestable, %d duplicate routes, %d invalid)\n",
		s.Operations, s.TestableOperations, s.Untestable, s.DuplicateRoutes, s.InvalidOperations)
	fmt.Fprintf(&b, "identities: %d (%d unknown privilege)\n", s.Identities, s.UnknownPrivilege)
	fmt.Fprintf(&b, "rows: %d  baselines: %d  skipped pairs: %d  orphan object refs: %d\n",
		s.Rows, s.Baselines, s.SkippedPairs, s.OrphanObjectRefs)
	fmt.Fprintf(&b, "by class: %s\n", renderCounts(s.ByClass))
	fmt.Fprintf(&b, "by relation: %s\n", renderCounts(s.ByRelation))
	fmt.Fprintf(&b, "by tier: %s\n\n", renderCounts(s.ByTier))

	fmt.Fprintf(&b, "ROWS (%d) — planned attempts, not findings\n", len(p.Rows))
	for _, row := range p.Rows {
		fmt.Fprintf(&b, "%s [%s %s] %s %s owner=%s accessed-as=%s relation=%s expectation=%s refs=%s kind=%s",
			clean(row.ID), clean(row.Tier), clean(row.Class), clean(row.Method), clean(row.Path), clean(row.Owner), clean(row.AccessedAs),
			clean(row.Relation), clean(row.Expectation), renderRefs(row.ObjectRefs), clean(row.AuthzMatrixKind))
		if row.RequiresRestore {
			b.WriteString(" restore-required")
		}
		b.WriteString("\n")
		if row.ClassReason != "" {
			fmt.Fprintf(&b, "    class: %s\n", clean(row.ClassReason))
		}
		for _, note := range row.Notes {
			fmt.Fprintf(&b, "    note: %s\n", clean(note))
		}
	}
	if len(p.Rows) == 0 {
		b.WriteString("(none)\n")
	}

	fmt.Fprintf(&b, "\nUNTESTABLE BY SWAP (%d)\n", len(p.Untestable))
	for _, u := range p.Untestable {
		fmt.Fprintf(&b, "%s %s [%s] %s\n", clean(u.Method), clean(u.Path), clean(u.Reason), clean(u.Detail))
	}
	if len(p.Untestable) == 0 {
		b.WriteString("(none)\n")
	}

	fmt.Fprintf(&b, "\nUNKNOWN PRIVILEGE (%d)\n", len(p.UnknownPrivilege))
	for _, label := range p.UnknownPrivilege {
		fmt.Fprintf(&b, "%s — declare a privilege level or role to separate horizontal from vertical surface\n", clean(label))
	}
	if len(p.UnknownPrivilege) == 0 {
		b.WriteString("(none)\n")
	}

	fmt.Fprintf(&b, "\nSKIPPED (%d)\n", len(p.Skipped))
	for _, sk := range p.Skipped {
		where := strings.TrimSpace(clean(sk.Method) + " " + clean(sk.Path))
		who := ""
		if sk.Owner != "" || sk.AccessedAs != "" {
			who = fmt.Sprintf(" owner=%s accessed-as=%s", clean(sk.Owner), clean(sk.AccessedAs))
		}
		fmt.Fprintf(&b, "%s%s [%s] %s\n", where, who, clean(sk.Reason), clean(sk.Detail))
	}
	if len(p.Skipped) == 0 {
		b.WriteString("(none)\n")
	}

	if len(p.OrphanObjectRefs) > 0 {
		fmt.Fprintf(&b, "\nORPHAN OBJECT REFS (%d) — declared for operations the spec does not contain\n", len(p.OrphanObjectRefs))
		for _, ref := range p.OrphanObjectRefs {
			fmt.Fprintf(&b, "%s %s %s:%s [%s]\n", clean(ref.Method), clean(ref.Path), clean(ref.Location), clean(ref.Name), ReasonOrphanRef)
		}
	}
	return b.String()
}

// clean strips terminal control/format characters from a
// rendered field. Plans built by BuildRequest are already
// clean; a hand-built or JSON-unmarshalled Plan must not
// be able to inject escape sequences into a terminal or
// log through RenderText.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return '?'
		}
		return r
	}, s)
}

func renderRefs(refs []Ref) string {
	parts := make([]string, 0, len(refs))
	for _, r := range refs {
		part := clean(r.Location) + ":" + clean(r.Name)
		if r.Inferred {
			part += "(inferred)"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ",")
}

func renderCounts(counts map[string]int) string {
	if len(counts) == 0 {
		return "(none)"
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", clean(k), counts[k]))
	}
	return strings.Join(parts, " ")
}
