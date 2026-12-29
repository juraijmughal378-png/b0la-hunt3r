package xxe

import "testing"

// 2026-12-29 lane BG third pass: an inclusion element
// needs no prefix to be in the XInclude (or XSLT)
// namespace — a default-namespace binding
// (xmlns="http://www.w3.org/2001/XInclude") makes a bare
// <include href=...> that namespace's element, which a
// processor fetches exactly like <xi:include>. Requiring
// a prefix made the default-namespace spelling invisible.
func TestIncludeDefaultNamespace20261229c(t *testing.T) {
	for _, body := range []string{
		`<r><include xmlns="http://www.w3.org/2001/XInclude" href="file:///etc/passwd"/></r>`,
		`<r xmlns="http://www.w3.org/2001/XInclude"><include href="file:///etc/passwd"/></r>`,
		`<stylesheet xmlns="http://www.w3.org/1999/XSL/Transform"><import href="file:///etc/passwd"/></stylesheet>`,
		// Rebinding INTO XInclude in an inner wrapper flags.
		`<r xmlns="urn:other"><s xmlns="http://www.w3.org/2001/XInclude"><include href="file:///etc/passwd"/></s></r>`,
		// The outer binding is back in scope once the
		// rebound wrapper closes.
		`<r xmlns="http://www.w3.org/2001/XInclude"><s xmlns="urn:other"><t/></s><include href="file:///etc/passwd"/></r>`,
	} {
		entries := review28Entries(body)
		if len(entries) != 1 || entries[0].Marker != MarkerXMLExternalInclude ||
			entries[0].Verdict != VerdictExternalEntityServed {
			t.Fatalf("body %q: %+v, want one served include marker", body, entries)
		}
	}
	// Positive controls: a bare include with no binding,
	// or bound to an unrelated vocabulary — including one
	// rebound away from XInclude by an inner wrapper — is
	// that vocabulary's element and stays quiet; the
	// conventional prefixed spelling still flags.
	for _, body := range []string{
		`<r><include href="file:///etc/passwd"/></r>`,
		`<r xmlns="urn:other"><include href="file:///etc/passwd"/></r>`,
		`<r xmlns="http://www.w3.org/2001/XInclude"><s xmlns="urn:other"><include href="file:///etc/passwd"/></s></r>`,
		`<r><include xmlns="http://www.w3.org/2001/XInclude"/></r>`,
	} {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Fatalf("body %q invented include: %+v", body, entries)
		}
	}
	entries := review28Entries(`<r><xi:include href="file:///etc/passwd"/></r>`)
	if len(entries) != 1 || entries[0].Marker != MarkerXMLExternalInclude {
		t.Fatalf("prefixed control: %+v, want one include marker", entries)
	}
}
