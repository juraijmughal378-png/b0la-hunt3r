package domsink

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave14 AK: whitespace/comments between a dot and the
// member name do not turn foo.eval into the global eval,
// while parent/opener/frames are real window receivers.
func TestWave14ReceiverWhitespaceAndFrames(t *testing.T) {
	for _, body := range []string{
		`<script>foo. eval(x);</script>`,
		"<script>foo.\n eval(x);</script>",
		`<script>foo. /*c*/ eval(x);</script>`,
		`<script>foo. document.write(x);</script>`,
		`<script>el.innerHTML = foo. location.hash;</script>`,
	} {
		for _, e := range Analyze([]models.Exchange{page(body)}) {
			if e.Loud {
				t.Fatalf("body %q loud entry = %+v", body, e)
			}
		}
	}
	for _, body := range []string{
		`<script>parent.eval(x);</script>`,
		`<script>opener.eval(x);</script>`,
		`<script>window.parent.eval(x);</script>`,
		`<script>el.innerHTML = parent.location.hash;</script>`,
		`<script>el.innerHTML = frames.location.search;</script>`,
		// ASI-separated global eval after an identifier
		// statement is still the global.
		"<script>foo()\neval(x);</script>",
	} {
		found := false
		for _, e := range Analyze([]models.Exchange{page(body)}) {
			found = found || e.Loud
		}
		if !found {
			t.Fatalf("body %q: want loud entry", body)
		}
	}
}

// Wave14 AK: division after a spaced postfix ++/-- on the
// same line must not be lexed as a regex swallowing a sink;
// a real regex after binary + stays inert.
func TestWave14SpacedPostfixDivision(t *testing.T) {
	for _, body := range []string{
		`<script>var y = x++ / 2; eval(z);</script>`,
		`<script>var y = x-- /*c*/ / 2; eval(z);</script>`,
		`<script>var y = a[0]++ / 2; eval(z);</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictEvalFamily {
			t.Fatalf("body %q entries = %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<script>var r = a + /eval(x)/.source;</script>`,
		`<script>var r = x++ + /eval(x)/.source;</script>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Fatalf("regex body %q entries = %+v", body, entries)
		}
	}
}

// Wave14 AK: tagged-template calls of the eval family and
// web-storage sources are real DOM XSS shapes; legacy JS
// script types execute, object data javascript: runs.
func TestWave14TaggedTemplateStorageAndTypes(t *testing.T) {
	for _, body := range []string{
		"<script>eval`alert(1)`;</script>",
		"<script>Function`return 1`();</script>",
		"<script>setTimeout`tick()`;</script>",
		`<script type="text/x-javascript">eval(x);</script>`,
		`<script type="application/x-ecmascript">eval(x);</script>`,
		`<object data="javascript:evil()"></object>`,
	} {
		found := false
		for _, e := range Analyze([]models.Exchange{page(body)}) {
			found = found || e.Loud
		}
		if !found {
			t.Fatalf("body %q: want loud entry", body)
		}
	}
	for _, body := range []string{
		`<script>el.innerHTML = localStorage.getItem("k");</script>`,
		`<script>el.innerHTML = window.sessionStorage["k"];</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSourceAndSink {
			t.Fatalf("body %q entries = %+v", body, entries)
		}
	}
	// Inert lookalikes stay quiet.
	for _, body := range []string{
		`<div data="javascript:evil()"></div>`,
		`<script>var s = "localStorage"; el.textContent = s;</script>`,
		`<script>foo.localStorage.clear(); el.innerHTML = "x";</script>`,
	} {
		for _, e := range Analyze([]models.Exchange{page(body)}) {
			if e.Loud {
				t.Fatalf("body %q loud entry = %+v", body, e)
			}
		}
	}
}
