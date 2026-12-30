package xxe

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 7 2026-12-30 (lane AU): wave 6 judged the
// percent-decoded identity, but the method field only
// judged its raw spelling — a percent-encoded secret
// method printed verbatim, trivially decodable.
func TestWave7PercentEncodedSecretMethodRedacted(t *testing.T) {
	encoded := []string{
		"%73" + "k-" + "live-" + "zz9",   // %73 = s
		"sk%2D" + "live-" + "zz9",        // %2D = -
		"%2573" + "k-" + "live-" + "zz9", // double-encoded s
		"a%40b.test",                     // %40 = @ (email)
		"token%3Dzz9",                    // %3D = = (credential pair)
	}
	for _, method := range encoded {
		entries := Analyze([]models.Exchange{
			ex("alice", method, "https://api.example.test/import", 200, xmlExternalSystem),
		})
		if len(entries) != 1 {
			t.Fatalf("method %q: entries = %+v, want one", method, entries)
		}
		joined := entries[0].Method + " " + entries[0].Detail()
		if strings.Contains(strings.ToUpper(joined), "ZZ9") || strings.Contains(joined, "%40") ||
			strings.Contains(joined, "%3D") {
			t.Errorf("method %q leaked encoded value: %q", method, joined)
		}
	}
	// Positive controls: ordinary methods still print.
	for _, method := range []string{"POST", "GET"} {
		entries := Analyze([]models.Exchange{
			ex("alice", method, "https://api.example.test/import", 200, xmlExternalSystem),
		})
		if len(entries) != 1 || entries[0].Method != method {
			t.Errorf("control method %q: %+v", method, entries)
		}
	}
}

// Wave 7 2026-12-30 (lane AU): wave 6 read the href of an
// inclusion element, but a SYSTEM/PUBLIC literal was
// never read — an empty or fragment-only system
// identifier names the current document, so no external
// document is fetched and it is not an external marker.
func TestWave7EmptyOrFragmentSystemNotExternal(t *testing.T) {
	for _, body := range []string{
		`<!DOCTYPE r [<!ENTITY x SYSTEM "">]><r/>`,
		`<!DOCTYPE r [<!ENTITY x SYSTEM "   ">]><r/>`,
		`<!DOCTYPE r [<!ENTITY x SYSTEM "#frag">]><r/>`,
		`<!DOCTYPE r [<!ENTITY x SYSTEM ' #frag '>]><r/>`,
		`<!DOCTYPE r [<!ENTITY % x SYSTEM "">]><r/>`,
		`<!DOCTYPE r [<!ENTITY x SYSTEM "" NDATA gif>]><r/>`,
		`<!DOCTYPE r [<!ENTITY x PUBLIC "-//X//DTD//EN" "">]><r/>`,
		`<!DOCTYPE r [<!ENTITY x PUBLIC "-//X//DTD//EN" "#frag">]><r/>`,
		`<!DOCTYPE r SYSTEM ""><r/>`,
		`<!DOCTYPE r SYSTEM "#frag"><r/>`,
		`<!DOCTYPE r PUBLIC "-//X//DTD//EN" ""><r/>`,
		`<!DOCTYPE r PUBLIC "-//X//DTD//EN" "#frag"><r/>`,
	} {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Errorf("body %q invented external marker: %+v", body, entries)
		}
	}
	// Positive controls: a real document reference —
	// absolute, relative, query-bearing, a percent-encoded
	// '#' (path data, not a fragment delimiter), a PUBLIC
	// with an empty public identifier but a real system
	// identifier, and a real declaration after an empty
	// one — still flags.
	for _, body := range []string{
		`<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r/>`,
		`<!DOCTYPE r [<!ENTITY x SYSTEM "other.xml">]><r/>`,
		`<!DOCTYPE r [<!ENTITY x SYSTEM "?q=1">]><r/>`,
		`<!DOCTYPE r [<!ENTITY x SYSTEM "%23frag">]><r/>`,
		`<!DOCTYPE r [<!ENTITY x SYSTEM "other.xml#frag">]><r/>`,
		`<!DOCTYPE r [<!ENTITY x PUBLIC "" "other.xml">]><r/>`,
		`<!DOCTYPE r SYSTEM "other.dtd"><r/>`,
		`<!DOCTYPE r [<!ENTITY a SYSTEM ""><!ENTITY b SYSTEM "other.xml">]><r/>`,
	} {
		entries := review28Entries(body)
		if len(entries) != 1 {
			t.Errorf("body %q: %+v, want one external marker", body, entries)
		}
	}
}
