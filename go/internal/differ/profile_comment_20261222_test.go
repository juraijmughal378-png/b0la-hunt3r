package differ

import "testing"

// Regression (2026-12-22, found by differcorpus calibration):
// a request_id inside an HTML comment was masked to the
// placeholder "<request-id>", whose '<' made scanTagEnd bail
// out of sortHTMLAttrs, leaving the rest of the document
// verbatim — so an uppercase </BODY> after the comment was
// never lowercased and the pair compared false-different.
func TestHTMLProfileRequestIDCommentDoesNotStopNormalisation(t *testing.T) {
	equal := []struct{ name, a, b string }{
		{"uppercase closing tags after request-id comment",
			`<body><a href="/users/42" class="profile">Alice private profile</a><!-- request_id=req-aaa --></body>`,
			"<BODY>\n  <A CLASS=\"profile\"   HREF=\"/users/42\">Alice private profile</A>\n  <!-- request_id=req-bbb -->\n</BODY>"},
		{"attribute order and case after request-id comment",
			`<body><!-- request_id=req-aaa --><a href="/users/42" class="profile">Alice private profile</a></body>`,
			`<BODY><!-- request_id=req-bbb --><A CLASS="profile" HREF="/users/42">Alice private profile</A></BODY>`},
		{"markup inside comment stays verbatim, tags after it normalise",
			`<body><!-- <DIV>request_id=req-aaa</DIV> --><p>Alice private</p></body>`,
			`<BODY><!-- <DIV>request_id=req-bbb</DIV> --><P>Alice private</P></BODY>`},
	}
	for _, c := range equal {
		if got := DiffAs(ProfileHTML, c.a, c.b); !got.Equal {
			t.Errorf("%s: DiffAs(html) = %+v\n a=%s\n b=%s", c.name, got.Differences,
				NormalizeBodyAs(ProfileHTML, c.a), NormalizeBodyAs(ProfileHTML, c.b))
		}
	}

	different := []struct{ name, a, b string }{
		{"private content after request-id comment still signal",
			`<body><!-- request_id=req-aaa --><p>Alice private balance 1250</p></body>`,
			`<BODY><!-- request_id=req-bbb --><P>Alice private balance 9750</P></BODY>`},
		{"non-masked comment text still signal",
			`<body><!-- build alpha request_id=req-aaa --><p>Alice private</p></body>`,
			`<BODY><!-- build beta request_id=req-bbb --><P>Alice private</P></BODY>`},
		{"absent request-id comment vs present",
			`<body><p>Alice private</p></body>`,
			`<BODY><!-- request_id=req-bbb --><P>Alice private</P></BODY>`},
	}
	for _, c := range different {
		if got := DiffAs(ProfileHTML, c.a, c.b); got.Equal {
			t.Errorf("%s: DiffAs(html) equal, want different\n a=%s\n b=%s", c.name,
				NormalizeBodyAs(ProfileHTML, c.a), NormalizeBodyAs(ProfileHTML, c.b))
		}
	}
}
