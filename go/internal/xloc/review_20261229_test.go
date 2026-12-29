package xloc

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane T: an identifier carried in an XML
// or multipart/form-data body was invisible — the body
// observer only walked JSON and form pairs — so a
// path/query id conflicting with the XML/multipart
// body id (the same check-vs-use gap, in the carriers
// webhook already reads) produced no conflict.
func TestReview20261229XMLAndMultipartBodyIDs(t *testing.T) {
	for _, body := range []string{
		`<order><user_id>99</user_id></order>`,
		`<?xml version="1.0"?><x:order xmlns:x="urn:x"><x:user_id>99</x:user_id></x:order>`,
		`<order user_id="99"/>`,
		`<order><user_id><![CDATA[99]]></user_id></order>`,
		"--boundary\r\nContent-Disposition: form-data; name=\"user_id\"\r\n\r\n99\r\n--boundary--\r\n",
	} {
		found := FindConflicts([]models.Exchange{
			ex("PUT", "http://lab/api/users/42?user_id=42", body),
		})
		if len(found) != 1 || found[0].Kind != KindCrossLocation ||
			found[0].Parameter != "user" {
			t.Fatalf("body %q: conflicts = %+v, want one cross-location user conflict", body, found)
		}
		if got := found[0].Locations["body"]; len(got) != 1 || got[0] != "99" {
			t.Fatalf("body %q: body values = %v, want [99]", body, got)
		}
	}
	// Positive controls: the same value in the XML /
	// multipart body is no conflict; a sensitive XML
	// field is never collected; and a multipart file
	// part's content is an upload, not a field value.
	for _, body := range []string{
		`<order><user_id>42</user_id></order>`,
		"--boundary\r\nContent-Disposition: form-data; name=\"user_id\"\r\n\r\n42\r\n--boundary--\r\n",
		`<order><session_id>99</session_id></order>`,
		"--boundary\r\nContent-Disposition: form-data; name=\"user_id\"; filename=\"x.txt\"\r\n\r\n99\r\n--boundary--\r\n",
	} {
		found := FindConflicts([]models.Exchange{
			ex("PUT", "http://lab/api/users/42?user_id=42", body),
		})
		if len(found) != 0 {
			t.Fatalf("body %q: conflicts = %+v, want none", body, found)
		}
	}
	// Legitimate case still works: the JSON body
	// spelling of the same conflict is still found.
	found := FindConflicts([]models.Exchange{
		ex("PUT", "http://lab/api/users/42?user_id=42", `{"user_id":99}`),
	})
	if len(found) != 1 || found[0].Kind != KindCrossLocation {
		t.Fatalf("JSON control conflicts = %+v, want one cross-location", found)
	}
}
