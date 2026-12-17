package report

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Hardening wave 53: signal fields come from recorded
// traffic and calibration rows from the operator, so
// every dynamic string is hostile until scrubbed. Raw
// canary markers, secrets and tokens must never reach
// either report format — including encoded spellings and
// credentials riding in URLs — and neither format may
// let a field forge structure (headings, loud markers,
// table rows, live markup). Output stays deterministic,
// bounded and panic-free on empty/malformed/huge input.

const wave53Hex = "0123456789abcdef0123456789abcdef"

func wave53Both(t *testing.T, found []signals.Signal, cal []Calibration) (string, string) {
	t.Helper()
	md := Markdown(found, Meta{ExchangesScanned: 7, SpecIncluded: true})
	htmlOut := HTMLWithCalibration(found, Meta{ExchangesScanned: 7, SpecIncluded: true}, cal)
	return md, htmlOut
}

func wave53AssertAbsent(t *testing.T, name, md, htmlOut string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if strings.Contains(md, secret) {
			t.Errorf("%s: secret %q present in Markdown", name, secret)
		}
		if strings.Contains(htmlOut, secret) {
			t.Errorf("%s: secret %q present in HTML", name, secret)
		}
	}
}

func TestWave53SecretsNeverRendered(t *testing.T) {
	marker := "b0la-canary-" + wave53Hex
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123"
	cases := []struct {
		name    string
		payload string // placed in every field in turn
		secrets []string
	}{
		{"raw canary", "saw " + marker + " in body", []string{marker, wave53Hex}},
		{"uppercase canary", "B0LA-CANARY-" + strings.ToUpper(wave53Hex), []string{strings.ToUpper(wave53Hex)}},
		{"percent canary", "b0la%2Dcanary%2D" + wave53Hex, []string{wave53Hex}},
		{"double percent canary", "b0la%252Dcanary%252D" + wave53Hex, []string{wave53Hex}},
		{"quadruple percent canary", "b0la%2525252Dcanary%2525252D" + wave53Hex, []string{wave53Hex}},
		{"entity canary", "b0la&#45;canary&#x2d;" + wave53Hex, []string{wave53Hex}},
		{"fullwidth canary", "b0la－canary－" + wave53Hex, []string{wave53Hex}},
		{"zero width canary", "b0la-canary-01234567\u200b89abcdef0123456789abcdef", []string{"89abcdef0123456789abcdef"}},
		{"bearer", "Authorization: Bearer abcdef1234567890token", []string{"abcdef1234567890token"}},
		{"basic auth", "Authorization: Basic dXNlcjpwYXNzd29yZA==", []string{"dXNlcjpwYXNzd29yZA"}},
		{"jwt", "cookie value " + jwt, []string{jwt, "signaturepart123"}},
		{"labelled equals", "api_key=supersecretvalue42", []string{"supersecretvalue42"}},
		{"labelled colon quoted", `password: "hunter2hunter2"`, []string{"hunter2hunter2"}},
		{"labelled json", `{"access_token":"jsonsecretvalue9"}`, []string{"jsonsecretvalue9"}},
		{"labelled percent", "api_key%3Dpercentsecret77", []string{"percentsecret77"}},
		{"labelled entity", "api_key&#x3d;entitysecret88", []string{"entitysecret88"}},
		{"labelled space", "password correcthorsebattery9", []string{"correcthorsebattery9"}},
		{"known prefixes", "sk-livekeymaterial123456 ghp_githubtokenmaterial12 AKIAIOSFODNN7EXAMPLE", []string{"livekeymaterial123456", "githubtokenmaterial12", "AKIAIOSFODNN7EXAMPLE"}},
		{"bare hex token", "digest " + wave53Hex + " seen", []string{wave53Hex}},
		{"email", "owner alice.private@example.test responded", []string{"alice.private@example.test"}},
		{"pem", "-----BEGIN PRIVATE KEY----- MIIBVgIBADANBgkqhkiG9w0BAQ -----END PRIVATE KEY-----", []string{"MIIBVgIBADANBgkqhkiG9w0BAQ"}},
		{"query params", "redirect ?code=oauthcodevalue55&state=xyz", []string{"oauthcodevalue55"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			found := []signals.Signal{{
				Module: tc.payload, Verdict: tc.payload,
				Subject: tc.payload, Detail: tc.payload, Loud: true,
			}}
			cal := []Calibration{{
				Label: tc.payload, Precision: tc.payload,
				Recall: tc.payload, F1: tc.payload, TP: 1,
			}}
			md, htmlOut := wave53Both(t, found, cal)
			wave53AssertAbsent(t, tc.name, md, htmlOut, tc.secrets...)
			if !strings.Contains(md, "Signals: 1 (1 loud)") ||
				!strings.Contains(htmlOut, "Signals: <strong>1</strong>") {
				t.Errorf("%s: signal dropped instead of scrubbed", tc.name)
			}
		})
	}

	// URLs with userinfo/query/fragment, as subject and in prose.
	found := []signals.Signal{
		{Module: "adminpath", Verdict: "privileged_route_open",
			Subject: "GET https://alice:s3cr3tpass@api.example.test/v1/users?token=tokvalue123#frag",
			Detail:  "see https://bob:hunter2pass@api.example.test/x?api_key=detailsecret9 end",
			Loud:    true},
		{Module: "adminpath", Verdict: "privileged_route_open",
			Subject: "POST /reset/" + wave53Hex + "?code=codevalue99&next=/home",
			Detail:  "protocol-relative //carol:protopass@api.example.test/y?session=sessvalue77",
			Loud:    false},
	}
	md, htmlOut := wave53Both(t, found, nil)
	wave53AssertAbsent(t, "urls", md, htmlOut,
		"s3cr3tpass", "tokvalue123", "hunter2pass", "detailsecret9",
		wave53Hex, "codevalue99", "protopass", "sessvalue77", "alice:", "bob:", "carol:")
	for _, want := range []string{"api.example.test/v1/users", "/reset/"} {
		if !strings.Contains(md, want) || !strings.Contains(htmlOut, want) {
			t.Errorf("redacted route %q missing (md has it: %v, html has it: %v)",
				want, strings.Contains(md, want), strings.Contains(htmlOut, want))
		}
	}
}

func TestWave53InjectionNeutralised(t *testing.T) {
	found := []signals.Signal{{
		Module:  "adminpath\n| forged | 99 |",
		Verdict: "privileged **[loud]** <script>alert(1)</script>",
		Subject: "/admin/users\n\n# Forged heading\n\n**[loud]** [click](javascript:alert(1))",
		Detail: "observed [loud] <img src=x onerror=\"alert(1)\"> " +
			"![x](https://evil.example/x.png) see https://evil.example/landing " +
			"\x1b[31mred\x00 \u202eevil\u2028# Forged two",
		Loud: true,
	}}
	cal := []Calibration{{Label: `<svg onload=alert(1)>`, Precision: "0.5", Recall: "0.5", F1: "0.5"}}
	md, htmlOut := wave53Both(t, found, cal)

	if got := strings.Count(md, "**[loud]**"); got != 1 {
		t.Errorf("Markdown loud markers = %d, want 1:\n%s", got, md)
	}
	if got := strings.Count(htmlOut, "[loud]"); got != 1 {
		t.Errorf("HTML loud markers = %d, want 1:\n%s", got, htmlOut)
	}
	if got := strings.Count(md, "\n### "); got != 1 {
		t.Errorf("Markdown signal headings = %d, want 1:\n%s", got, md)
	}
	for _, banned := range []string{
		"\n# Forged", "\n| forged |", "[click](javascript:", "![x](",
		"<script>", "<img", "https://evil.example/landing",
		"\x1b", "\x00", "\u202e", "\u2028",
	} {
		if strings.Contains(md, banned) {
			t.Errorf("Markdown contains injection %q:\n%s", banned, md)
		}
	}
	for _, banned := range []string{
		"<script>", "<img", "<svg", `onerror="`, `onload=alert(1)>`,
		"\x1b", "\x00", "\u202e", "\u2028",
	} {
		if strings.Contains(htmlOut, banned) {
			t.Errorf("HTML contains injection %q:\n%s", banned, htmlOut)
		}
	}
	if !utf8.ValidString(md) || !utf8.ValidString(htmlOut) {
		t.Error("output is not valid UTF-8")
	}

	// Identity/method padding and newline padding are
	// normalised, not rendered as structure.
	padded := []signals.Signal{{
		Module: "  adminpath \r\n", Verdict: "\t privileged_route_open \n",
		Subject: "  GET   /admin/users  ", Detail: "  served   both\nidentities  ",
		Loud: true,
	}}
	md, htmlOut = wave53Both(t, padded, nil)
	for _, want := range []string{
		"| adminpath | 1 |",
		"### `GET /admin/users` — privileged_route_open **[loud]**",
		"- Observed: served both identities",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("padded Markdown missing %q:\n%s", want, md)
		}
	}
	if !strings.Contains(htmlOut, "<tr><td>adminpath</td><td>1</td></tr>") {
		t.Errorf("padded HTML module row wrong:\n%s", htmlOut)
	}
}

func TestWave53DeterministicAndOrderStable(t *testing.T) {
	modules := []string{"zeta", "alpha", "adminpath", "bulk", "alpha", "zeta", "safetypolicy"}
	var found []signals.Signal
	for i := 0; i < 70; i++ {
		found = append(found, signals.Signal{
			Module:  modules[i%len(modules)],
			Verdict: "verdict_" + modules[i%len(modules)],
			Subject: "/route/" + strings.Repeat("x", i%5) + "/" + string(rune('a'+i%26)),
			Detail:  "observed shape", Loud: i%3 == 0,
		})
	}
	cal := []Calibration{
		{Label: "second", Precision: "0.500", Recall: "0.500", F1: "0.500", TP: 1},
		{Label: "first", Precision: "1.000", Recall: "1.000", F1: "1.000", TP: 2},
	}
	orig := append([]signals.Signal(nil), found...)
	origCal := append([]Calibration(nil), cal...)

	md0, html0 := wave53Both(t, found, cal)
	for i := 0; i < 50; i++ {
		md, htmlOut := wave53Both(t, found, cal)
		if md != md0 || htmlOut != html0 {
			t.Fatalf("iteration %d: output not byte-identical", i)
		}
	}
	if !reflect.DeepEqual(found, orig) || !reflect.DeepEqual(cal, origCal) {
		t.Error("rendering mutated its inputs")
	}
	for _, out := range []string{md0, html0} {
		// Search only the summary table ("bulk" also
		// appears in the spec-inventories line above it).
		table := out[strings.Index(out, "Module"):]
		prev := -1
		for _, m := range []string{"adminpath", "alpha", "bulk", "safetypolicy", "zeta"} {
			idx := strings.Index(table, m)
			if idx <= prev {
				t.Errorf("module %q out of sorted order in summary", m)
			}
			prev = idx
		}
	}
	if strings.Index(html0, "second") > strings.Index(html0, "first") {
		t.Error("calibration order not preserved")
	}
}

func TestWave53EmptyNilMalformedBoundaries(t *testing.T) {
	for _, found := range [][]signals.Signal{nil, {}} {
		md, htmlOut := wave53Both(t, found, nil)
		if !strings.Contains(md, "Signals: 0 (0 loud)") ||
			!strings.Contains(htmlOut, "Signals: <strong>0</strong>") {
			t.Error("empty report counts wrong")
		}
	}
	md := Markdown(nil, Meta{ExchangesScanned: -5})
	htmlOut := HTMLWithCalibration(nil, Meta{ExchangesScanned: -5},
		[]Calibration{{Label: "lab", TP: -1, FP: -2, FN: -3, TN: -4}})
	if strings.Contains(md, "-5") || strings.Contains(htmlOut, "-5") ||
		strings.Contains(htmlOut, "<td>-") {
		t.Errorf("negative counts rendered:\n%s\n%s", md, htmlOut)
	}
	if out := Markdown(nil, Meta{ExchangesScanned: math.MaxInt}); !strings.Contains(out, "9223372036854775807") {
		t.Errorf("MaxInt exchanges not rendered:\n%s", out)
	}
	md, htmlOut = wave53Both(t, []signals.Signal{{}}, []Calibration{{}})
	for _, want := range []string{"(no subject)", "(no module)", "(no verdict)", "(no detail)"} {
		if !strings.Contains(md, want) || !strings.Contains(htmlOut, want) {
			t.Errorf("placeholder %q missing", want)
		}
	}
	if !strings.Contains(htmlOut, "(no label)") || !strings.Contains(htmlOut, "<td>—</td>") {
		t.Errorf("calibration placeholders missing:\n%s", htmlOut)
	}
	bad := []signals.Signal{{
		Module: "mod\xff\xfe", Verdict: "v\x80", Subject: "/x\xff",
		Detail: "bad \xc3\x28 bytes", Loud: true,
	}}
	md, htmlOut = wave53Both(t, bad, nil)
	if !utf8.ValidString(md) || !utf8.ValidString(htmlOut) {
		t.Error("invalid UTF-8 input produced invalid output")
	}
	atCap := strings.Repeat("g", maxFieldRunes) // non-hex, not token-shaped
	overCap := strings.Repeat("g", maxFieldRunes+1)
	md, _ = wave53Both(t, []signals.Signal{
		{Module: "m", Verdict: "v", Subject: "/s", Detail: atCap},
	}, nil)
	if !strings.Contains(md, atCap) || strings.Contains(md, "[truncated]") {
		t.Error("field exactly at cap must render whole")
	}
	md, _ = wave53Both(t, []signals.Signal{
		{Module: "m", Verdict: "v", Subject: "/s", Detail: overCap},
	}, nil)
	if strings.Contains(md, overCap) || !strings.Contains(md, `\[truncated\]`) {
		t.Error("field over cap must be truncated with marker")
	}
}

func TestWave53HugeInputsBounded(t *testing.T) {
	hugeField := strings.Repeat("x", 1<<20)
	secret := "b0la-canary-" + wave53Hex
	found := make([]signals.Signal, 0, maxSignalsRendered+5000)
	for i := 0; i < maxSignalsRendered+5000; i++ {
		found = append(found, signals.Signal{
			Module: "adminpath", Verdict: "privileged_route_open",
			Subject: "/admin/users", Detail: "observed", Loud: i%2 == 0,
		})
	}
	found[0].Subject = hugeField
	found[0].Detail = hugeField + " " + secret
	found[1].Module = hugeField

	md, htmlOut := wave53Both(t, found, nil)
	if !strings.Contains(md, fmt.Sprintf("Signals: %d (%d loud)",
		maxSignalsRendered+5000, (maxSignalsRendered+5000)/2)) {
		t.Error("Markdown huge-input count not honest about full input")
	}
	if !strings.Contains(md, "more signal") || !strings.Contains(htmlOut, "more signal") {
		t.Error("truncation note missing for capped signal list")
	}
	wave53AssertAbsent(t, "huge", md, htmlOut, secret, wave53Hex)
	if len(md) > 2_000_000 || len(htmlOut) > 2_000_000 {
		t.Errorf("output unbounded: md %d bytes, html %d bytes", len(md), len(htmlOut))
	}
	if got := strings.Count(md, "\n### "); got != maxSignalsRendered {
		t.Errorf("rendered signal headings = %d, want cap %d", got, maxSignalsRendered)
	}

	exact := append([]signals.Signal(nil), found[:maxSignalsRendered]...)
	exact[0].Subject, exact[0].Detail, exact[1].Module = "/a", "observed", "adminpath"
	md, _ = wave53Both(t, exact, nil)
	if strings.Contains(md, "more signal") {
		t.Error("truncation note present at exactly the cap")
	}

	var many []signals.Signal
	for i := 0; i < 5000; i++ {
		many = append(many, signals.Signal{
			Module: fmt.Sprintf("module%04d", i), Verdict: "v",
			Subject: "/s", Detail: "d",
		})
	}
	md, htmlOut = wave53Both(t, many, nil)
	if !strings.Contains(md, "more modules") || !strings.Contains(htmlOut, "more modules") {
		t.Error("module table truncation note missing")
	}
	if len(md) > 2_000_000 || len(htmlOut) > 2_000_000 {
		t.Errorf("many-module output unbounded: md %d, html %d", len(md), len(htmlOut))
	}

	cal := make([]Calibration, 5000)
	for i := range cal {
		cal[i] = Calibration{Label: hugeField, Precision: "0.500", Recall: "0.500", F1: "0.500"}
	}
	_, htmlOut = wave53Both(t, nil, cal)
	if !strings.Contains(htmlOut, "more calibration") {
		t.Error("calibration truncation note missing")
	}
	if len(htmlOut) > 2_000_000 {
		t.Errorf("calibration output unbounded: %d bytes", len(htmlOut))
	}
}
