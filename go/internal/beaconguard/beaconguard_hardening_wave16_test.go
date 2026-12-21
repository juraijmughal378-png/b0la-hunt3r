package beaconguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 16: destructuring/arrow navigator
// shadows, alias reassignment lifetime, optional-chain
// and .call/.apply alias spellings, percent-encoded
// page hosts, and template line-injection.

func wave16Entries(page, body string) []Entry {
	return Analyze([]models.Exchange{
		wave55Page("alice", page, body),
	})
}

func TestWave16ShadowedNavigatorQuiet(t *testing.T) {
	for _, body := range []string{
		`<script>const {navigator}=foo;navigator.sendBeacon("/x")</script>`,
		`<script>const {x:navigator}=foo;navigator.sendBeacon("/x")</script>`,
		`<script>const [navigator]=[foo];navigator.sendBeacon("/x")</script>`,
		`<script>const f=navigator=>navigator.sendBeacon("/x")</script>`,
		`<script>const f=(navigator)=>navigator.sendBeacon("/x")</script>`,
	} {
		if got := wave16Entries("https://app.example.test/a", body); len(got) != 0 {
			t.Errorf("shadowed navigator counted: %s -> %+v", body, got)
		}
	}
	// Binding the platform object itself is not shadowing,
	// and a renamed key does not shadow the name.
	for _, body := range []string{
		`<script>const {navigator}=window;navigator.sendBeacon("/x")</script>`,
		`<script>const {navigator:n}=foo;navigator.sendBeacon("/x")</script>`,
	} {
		got := wave16Entries("https://app.example.test/a", body)
		if len(got) != 1 || got[0].Verdict != VerdictSameOrigin {
			t.Errorf("real navigator missed: %s -> %+v", body, got)
		}
	}
}

func TestWave16AliasLifetime(t *testing.T) {
	// ||= and ??= keep a truthy/non-nullish alias.
	for _, body := range []string{
		`<script>let sb=navigator.sendBeacon;sb||=evil;sb("/x")</script>`,
		`<script>let sb=navigator.sendBeacon;sb??=evil;sb("/x")</script>`,
		`<script>let sb=navigator.sendBeacon;sb==evil;sb("/x")</script>`,
	} {
		if got := wave16Entries("https://app.example.test/a", body); len(got) != 1 {
			t.Errorf("live alias dropped: %s -> %+v", body, got)
		}
	}
	// &&=, destructuring, update and for-of rebinding kill it.
	for _, body := range []string{
		`<script>let sb=navigator.sendBeacon;sb&&=evil;sb("/x")</script>`,
		`<script>let sb=navigator.sendBeacon;[sb]=[evil];sb("/x")</script>`,
		`<script>let sb=navigator.sendBeacon;sb++;sb("/x")</script>`,
		`<script>let n=navigator;for(n of []){}n.sendBeacon("/x")</script>`,
		`<script>let n=navigator;({x:n}=evil);n.sendBeacon("/x")</script>`,
	} {
		if got := wave16Entries("https://app.example.test/a", body); len(got) != 0 {
			t.Errorf("dead alias counted: %s -> %+v", body, got)
		}
	}
}

func TestWave16AliasSpellings(t *testing.T) {
	for _, body := range []string{
		`<script>const sb=navigator?.sendBeacon;sb("/x")</script>`,
		`<script>const sb=navigator?.['sendBeacon'];sb("/x")</script>`,
		`<script>const {sendBeacon:sb=fb}=navigator;sb("/x")</script>`,
		`<script>const sb=navigator.sendBeacon;sb.call(navigator,"/x")</script>`,
		`<script>const sb=navigator.sendBeacon;sb.apply(navigator,["/x"])</script>`,
		`<script>const n=navigator;n.sendBeacon.call(n,"/x")</script>`,
		`<script>const n=navigator;n['sendBeacon']("/x")</script>`,
		`<script>const n=navigator;n?.['sendBeacon']("/x")</script>`,
	} {
		got := wave16Entries("https://app.example.test/a", body)
		if len(got) != 1 || got[0].Verdict != VerdictSameOrigin || got[0].Hits != 1 {
			t.Errorf("alias spelling missed/double-counted: %s -> %+v", body, got)
		}
	}
}

func TestWave16PercentHostPageAndTemplateInjection(t *testing.T) {
	got := wave16Entries("https://%61pp.example.test/a",
		`<script>navigator.sendBeacon("https://app.example.test/x")</script>`)
	if len(got) != 1 || got[0].Verdict != VerdictSameOrigin ||
		got[0].Template != "/a" {
		t.Errorf("percent-host page: %+v", got)
	}
	for _, page := range []string{
		"https://app.example.test/%0aFAKE/x",
		"https://app.example.test/%e2%80%a8FAKE/x",
	} {
		got := wave16Entries(page,
			`<script>navigator.sendBeacon("/x")</script>`)
		if len(got) != 1 {
			t.Fatalf("page %s: %+v", page, got)
		}
		if strings.ContainsAny(got[0].Template, "\n\u2028") ||
			strings.ContainsAny(got[0].Detail(), "\n\u2028") {
			t.Errorf("line injection: template=%q detail=%q",
				got[0].Template, got[0].Detail())
		}
	}
}
