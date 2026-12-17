package nfcguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 35: inert-content false positives,
// receiver-tracking precision (order, reassignment,
// property paths, ndef-name lookalikes), constructor
// alias, bracket-concat/optional-bracket spellings.

func wave35Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave35FalsePositives(t *testing.T) {
	bodies := []string{
		`<textarea><script>new NDEFReader()</script></textarea>`,
		`<template><button onclick="ndef.scan()"></template>`,
		`<noscript><script>ndef.write(x)</script></noscript>`,
		`</div onclick="new NDEFReader()">`,
		`<div onbanana="new NDEFReader()"></div>`,
		`<script>function f(){return /new NDEFReader()/}</script>`,
		// ndef letters inside another word are not
		// an ndef-named receiver.
		`<script>undefined.write(x); indefinitely.scan()</script>`,
		`<script>NDEFReader.scan()</script>`,
		// Receiver precision.
		`<script>const R=foo.NDEFReader; new R()</script>`,
		`<script>new R(); const R=NDEFReader;</script>`,
	}
	// The construction counts as reader; the scan on an
	// untracked/reassigned receiver must not.
	for _, body := range []string{
		`<script>r.scan(); const r=new NDEFReader()</script>`,
		`<script>let r=new NDEFReader(); r=makeScanner(); r.scan()</script>`,
	} {
		if got := wave35Verdicts(body, "https://app.example.test/x"); got[VerdictScan] != 0 {
			t.Errorf("untracked scan counted %q: %v", body, got)
		}
	}
	for _, body := range bodies {
		if got := wave35Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave35Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave35TruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>new window?.['NDEFReader']()</script>`, VerdictReader},
		{`<script>new window['NDEF'+'Reader']()</script>`, VerdictReader},
		{`<script onload="new NDEFReader()"></script>`, VerdictReader},
		{`<button onclick="new &#78;DEFReader()">x</button>`, VerdictReader},
		{`<script>const R=NDEFReader; const r=new R(); r.scan()</script>`, VerdictScan},
		{`<script>const R=window.NDEFReader; new R().write(x)</script>`, VerdictWrite},
		{`<script>obj.reader=new NDEFReader(); obj.reader.scan()</script>`, VerdictScan},
		{`<script>const r=new NDEFReader(); const s=r; s.write(x)</script>`, VerdictWrite},
		{`<script>const r=new NDEFReader(); r['sc'+'an']()</script>`, VerdictScan},
		{`<script>myNdef.scan(); tag_ndef.write(x)</script>`, VerdictScan},
		{`<script>new NDEFReader({}).scan()</script>`, VerdictScan},
		{`<script>const r=new NDEFReader(); r.scan.call(r)</script>`, VerdictScan},
	}
	for _, c := range cases {
		if got := wave35Verdicts(c.body, "https://app.example.test/x"); got[c.verdict] == 0 {
			t.Errorf("missed %q: want %s in %v", c.body, c.verdict, got)
		}
	}
	// obj.reader construction counts reader once, scan
	// once; the lookalike receivers add nothing.
	got := wave35Verdicts(
		`<script>obj.reader=new NDEFReader(); obj.reader.scan(); other.reader.scan()</script>`,
		"https://app.example.test/x")
	if got[VerdictReader] != 1 || got[VerdictScan] != 1 {
		t.Errorf("hits = %v, want 1 reader + 1 scan", got)
	}
}

func TestWave35LoopbackAndInsecureAlias(t *testing.T) {
	body := `<script>const R=NDEFReader; new R()</script>`
	for _, u := range []string{
		"http://0177.0.0.1/x", "http://0x7f.1/x", "http://%6cocalhost/x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 {
			t.Errorf("want quiet entry for %s", u)
		}
		for _, e := range got {
			if e.Loud {
				t.Errorf("loopback marked loud for %s: %+v", u, e)
			}
		}
	}
	got := Analyze([]models.Exchange{ex("http://app.example.test/x", body)})
	if len(got) != 1 || !got[0].Loud || got[0].Verdict != VerdictInsecureContext {
		t.Errorf("insecure alias = %+v", got)
	}
}

func TestWave35SecretAndAggregation(t *testing.T) {
	const secret = "s3cr3t-tag-id-xyz"
	got := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " g et ", Status: 200,
			URL:          "https://app.example.test/items/123",
			ResponseBody: `<script>ndef.write({records:['` + secret + `']})</script>`},
		{IdentityLabel: "alice\nFAKE", Method: "GET", Status: 201,
			URL:          "https://app.example.test/items/456",
			ResponseBody: `<script>ndef.write(x)</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || got[0].Method != "GET" {
		t.Fatalf("aggregation = %+v", got)
	}
	if strings.Contains(got[0].Detail(), secret) ||
		strings.Contains(got[0].Detail(), "\nFAKE") {
		t.Errorf("detail leaks: %q", got[0].Detail())
	}
}

func TestWave35BoundariesDeterminism(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Errorf("nil: %+v", got)
	}
	for _, body := range []string{"", "<", "<script", "\xff\xfe<><"} {
		_ = Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
	}
	body := `<script>new NDEFReader()</script>`
	huge := strings.Repeat("a", maxBodyScan) + body
	if got := Analyze([]models.Exchange{ex("https://app.example.test/x", huge)}); len(got) != 0 {
		t.Errorf("past bound flagged: %+v", got)
	}
	a := Analyze([]models.Exchange{
		ex("https://app.example.test/b", body),
		ex("https://app.example.test/a", body),
	})
	b := Analyze([]models.Exchange{
		ex("https://app.example.test/a", body),
		ex("https://app.example.test/b", body),
	})
	if len(a) != len(b) || a[0].Template != b[0].Template ||
		a[1].Template != b[1].Template {
		t.Errorf("reorder changed output: %+v vs %+v", a, b)
	}
}
