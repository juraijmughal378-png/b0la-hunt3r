package xxe

import "testing"

// A namespace prefix means whatever its nearest in-scope
// binding says: an inner wrapper that rebinds q from the
// XInclude namespace to an unrelated vocabulary makes
// <q:include> that vocabulary's element, which fetches
// nothing. The binding search read the whole body, so the
// outer XInclude binding flagged the rebound element.
func TestIncludePrefixReboundInNestedWrapper20261229b(t *testing.T) {
	rebound := `<r xmlns:q="http://www.w3.org/2001/XInclude">` +
		`<s xmlns:q="urn:other"><q:include href="file:///etc/passwd"/></s></r>`
	if entries := review28Entries(rebound); len(entries) != 0 {
		t.Fatalf("rebound prefix invented include: %+v", entries)
	}

	// Positive controls: rebinding INTO XInclude in the
	// wrapper flags; the outer binding is back in scope
	// once the rebound wrapper closes (a sibling after it
	// is XInclude again); the conventional xi prefix and a
	// plain q binding still flag; an unbound prefix stays
	// quiet.
	for _, body := range []string{
		`<r xmlns:q="urn:other"><s xmlns:q="http://www.w3.org/2001/XInclude"><q:include href="file:///etc/passwd"/></s></r>`,
		`<r xmlns:q="http://www.w3.org/2001/XInclude"><s xmlns:q="urn:other"><t/></s><q:include href="file:///etc/passwd"/></r>`,
		`<r><xi:include href="file:///etc/passwd"/></r>`,
		`<r xmlns:q="http://www.w3.org/2001/XInclude"><q:include href="file:///etc/passwd"/></r>`,
	} {
		entries := review28Entries(body)
		if len(entries) != 1 || entries[0].Marker != MarkerXMLExternalInclude ||
			entries[0].Verdict != VerdictExternalEntityServed {
			t.Fatalf("body %q: %+v, want one served include marker", body, entries)
		}
	}
	if entries := review28Entries(
		`<r><t:include href="file:///etc/passwd"/></r>`); len(entries) != 0 {
		t.Fatalf("unbound prefix invented: %+v", entries)
	}
}
