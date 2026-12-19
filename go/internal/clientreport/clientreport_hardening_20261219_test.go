package clientreport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Adversarial hardening review, 2026-12-19: confirmed-only
// counting, marker/secret leakage, HTML/Markdown escaping,
// duplicate packs, class labelling (delete/GraphQL) and
// indeterminate handling. Every secret below is a fake
// fixture value, never a real credential.

func TestHardeningSeverityPaddingCountsAndSorts(t *testing.T) {
	low := bolaPack()
	low.Finding.Severity = " Low "
	high := bflaPack() // critical, function_level
	high.Finding.Severity = " Critical "
	r, err := Build(Input{Packs: []proofcontract.Pack{low, high}})
	if err != nil {
		t.Fatal(err)
	}
	if r.BySeverity["low"] != 1 || r.BySeverity["high"] != 0 || r.BySeverity["critical"] != 1 {
		t.Fatalf("BySeverity=%v, want low=1 critical=1 (padded/cased severity must still count)", r.BySeverity)
	}
	sum := 0
	for _, n := range r.BySeverity {
		sum += n
	}
	if sum != len(r.Findings) {
		t.Fatalf("severity buckets sum=%d findings=%d", sum, len(r.Findings))
	}
	// Padded " Low " must not sort with critical rank 0.
	if r.Findings[0].Pack.Finding.Title != high.Finding.Title {
		t.Fatalf("first finding=%q, want the critical one first", r.Findings[0].Pack.Finding.Title)
	}
	md := Markdown(r)
	if !strings.Contains(md, "| low | 1 |") || !strings.Contains(md, "- Severity: low\n") {
		t.Fatalf("markdown severity table/line wrong:\n%s", md)
	}
	if html := HTML(r); !strings.Contains(html, "<li>Severity: low</li>") {
		t.Fatalf("html severity line not normalised:\n%s", html)
	}
}

func TestHardeningIndeterminateMatrixBucketsSum(t *testing.T) {
	rows := []matrixreport.Row{
		{Name: "a", Method: "GET", Verdict: "INDETERMINATE", CleanupVerified: true},
		{Name: "b", Method: "GET", Verdict: "ERROR", CleanupVerified: true},
		{Name: "c", Method: "GET", Verdict: "CONFIRMED", CleanupVerified: true}, // not reportable/candidate
		{Name: "d", Method: "GET", Verdict: "INCONCLUSIVE", CleanupVerified: true},
		{Name: "e", Method: "GET", Verdict: "not-confirmed", CleanupVerified: true},
		{Name: "f", Method: "GET", Verdict: "CONFIRMED", Candidate: true, CleanupVerified: true},
		{Name: "g", Method: "GET", Verdict: "", CleanupVerified: true},
	}
	r, err := Build(Input{Matrix: rows})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 0 {
		t.Fatalf("matrix rows became findings: %d", len(r.Findings))
	}
	// Buckets must account for every row: indeterminate /
	// unknown / unclassified rows must not silently vanish
	// from the summary counts.
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		if !strings.Contains(out, "7 check(s) run") ||
			!strings.Contains(out, "1 inconclusive, 1 not confirmed, 4 other (indeterminate/unclassified)") {
			t.Errorf("%s matrix summary does not account for all rows:\n%s", name, out)
		}
		if name == "markdown" && !strings.Contains(out, "- Owner identity: -\n") {
			t.Errorf("empty scope dash over-escaped:\n%s", out)
		}
		if !strings.Contains(out, "No confirmed findings") {
			t.Errorf("%s claims findings from indeterminate rows", name)
		}
	}
}

func TestHardeningExcludedPacksDedupedAndNeverCounted(t *testing.T) {
	inc := bolaPack()
	inc.Oracle.Verdict = proofcontract.VerdictInconclusive
	ref := bolaPack()
	ref.Canary.MarkerSHA256 = hashC
	ref.Finding.Title = "BOLA: bob accessed alice's other object"
	ref.Oracle.Verdict = proofcontract.VerdictRefused
	r, err := Build(Input{Packs: []proofcontract.Pack{inc, inc, inc, ref}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 0 || len(r.Excluded) != 2 || r.Duplicates != 2 {
		t.Fatalf("findings=%d excluded=%d dup=%d, want 0/2/2 (duplicate triage packs counted once)",
			len(r.Findings), len(r.Excluded), r.Duplicates)
	}
	if md := Markdown(r); !strings.Contains(md, "2 non-confirmed pack(s)") ||
		!strings.Contains(md, "No confirmed findings") {
		t.Fatalf("triage count inflated or findings claimed:\n%s", md)
	}
}

func TestHardeningDuplicateEvasionAndSeverityUpgrade(t *testing.T) {
	base := bolaPack()
	for i := range base.Exchanges {
		base.Exchanges[i].URL = "https://example.com/api/vehicle/123"
	}
	base.Safety.ScopeHosts = []string{"example.com"}

	// Same proof, re-exported with case/space/default-port
	// cosmetics: still the same finding, counted once.
	evade := base
	evade.Finding.Title = "  bola:  bob   accessed alice's private object "
	evade.Identities.AccessedAs = "BOB"
	evade.Exchanges = append([]proofcontract.Exchange(nil), base.Exchanges...)
	for i := range evade.Exchanges {
		evade.Exchanges[i].URL = "https://EXAMPLE.com:443/api/vehicle/123?x=1"
		if evade.Exchanges[i].Role != proofcontract.RoleOwnerBaseline {
			evade.Exchanges[i].Identity = "BOB"
		}
	}
	r, err := Build(Input{Packs: []proofcontract.Pack{base, evade}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.Duplicates != 1 {
		t.Fatalf("cosmetic duplicate double-counted: findings=%d dup=%d", len(r.Findings), r.Duplicates)
	}

	// A duplicate carrying a higher severity must not be
	// silently downgraded by whichever copy arrived first.
	low := base
	low.Finding.Severity = "low"
	crit := base
	crit.Finding.Severity = "critical"
	r, err = Build(Input{Packs: []proofcontract.Pack{low, crit}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.BySeverity["critical"] != 1 || r.BySeverity["low"] != 0 {
		t.Fatalf("duplicate severity downgrade: findings=%d sev=%v", len(r.Findings), r.BySeverity)
	}
}

func TestHardeningSecretLeakageVariants(t *testing.T) {
	const markerUpper = "B0LA-CANARY-0123456789ABCDEF0123456789ABCDEF"
	basic := "dXNlcjpwYXNzd29yZA==" // fake user:password fixture
	gh := "gh" + "p_" + "FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE1234"
	sk := "sk" + "-" + "FAKEFAKEFAKEFAKEFAKEFAKE1234"
	akia := "AK" + "IA" + "FAKEFAKEFAKEFAKE"
	slack := "xox" + "b-" + "123456789012-FAKEFAKEFAKE"
	secrets := []string{
		markerUpper, basic, "cookievalue-one", "cookievalue-two",
		"jsonpasswordvalue", "clientsecretvalue", "awssecretvalue",
		"urlpasswordvalue", "sessionqueryvalue", "authqueryvalue",
		"sigqueryvalue", gh, sk, akia, slack,
	}
	p := bolaPack()
	p.Oracle.Detail = "Authorization: Basic " + basic + "\n" +
		"Cookie: session=cookievalue-one; theme=cookievalue-two\n" +
		`{"password": "jsonpasswordvalue", "client_secret": "clientsecretvalue"}` + "\n" +
		"aws_secret_access_key=awssecretvalue marker " + markerUpper + "\n" +
		"see https://alice:urlpasswordvalue@127.0.0.1:8888/x?session=sessionqueryvalue&auth=authqueryvalue&sig=sigqueryvalue\n" +
		"keys " + gh + " " + sk + " " + akia + " " + slack
	rows := []matrixreport.Row{{Name: "check", Method: "GET", Verdict: "INCONCLUSIVE",
		CleanupVerified: true, Detail: "Authorization: Basic " + basic}}
	r, err := Build(Input{Packs: []proofcontract.Pack{p}, Matrix: rows})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		for _, secret := range secrets {
			if strings.Contains(out, secret) {
				t.Errorf("%s leaked %q", name, secret)
			}
		}
		if !strings.Contains(out, hashA) {
			t.Errorf("%s lost the proof hash", name)
		}
	}
}

func TestHardeningMarkerInOWASPAndCWEScrubbedNotRejected(t *testing.T) {
	const marker = "b0la-canary-0123456789abcdef0123456789abcdef"
	p := bolaPack()
	p.Finding.OWASP = "API1:2023 " + marker
	p.Finding.CWE = "CWE-639 " + marker
	r, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err != nil {
		t.Fatalf("marker in OWASP/CWE rejected instead of scrubbed like title: %v", err)
	}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		if strings.Contains(out, marker) {
			t.Errorf("%s leaked raw marker from OWASP/CWE", name)
		}
	}
}

func TestHardeningErrorDoesNotLeakSecrets(t *testing.T) {
	p := bolaPack()
	p.Finding.Severity = "Bearer errorsecretvalue123"
	p.Oracle.Verdict = "token=errorsecretvalue456"
	_, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err == nil {
		t.Fatal("invalid pack accepted")
	}
	for _, secret := range []string{"errorsecretvalue123", "errorsecretvalue456"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("build error leaked %q: %v", secret, err)
		}
	}
}

func TestHardeningMarkdownInjection(t *testing.T) {
	p := bolaPack()
	p.Finding.Title = "BOLA: bob accessed alice's private object <img src=x onerror=alert(1)> [click](https://evil.example) ![tracker](https://evil.example/pixel)"
	p.Remediation = "# Fake heading\n## Fake finding\n[x](https://evil.example) `code` <script>alert(2)</script>"
	rows := []matrixreport.Row{{Name: "check|one", Method: "GET", Verdict: "INCONCLUSIVE",
		CleanupVerified: true, Detail: `a \| b <b>bold</b>`}}
	r, err := Build(Input{Title: "Report <script>alert(3)</script>", Packs: []proofcontract.Pack{p}, Matrix: rows})
	if err != nil {
		t.Fatal(err)
	}
	md := Markdown(r)
	for _, bad := range []string{
		"<img", "<script>", "[click](", "![tracker](", "[x](",
		"\n# Fake heading", "\n## Fake finding", "<b>bold</b>",
	} {
		if strings.Contains(md, bad) {
			t.Errorf("markdown injection not escaped: found %q\n%s", bad, md)
		}
	}
	if !strings.Contains(md, "&lt;img") || !strings.Contains(md, `\[click\]`) ||
		!strings.Contains(md, `a \\\| b`) {
		t.Errorf("markdown escaped forms missing:\n%s", md)
	}
	html := HTML(r)
	for _, bad := range []string{"<img", "<script>alert", "onerror=alert(1)>"} {
		if strings.Contains(html, bad) {
			t.Errorf("html injection not escaped: found %q", bad)
		}
	}
	if !strings.Contains(html, "&lt;img") {
		t.Errorf("html escaped title missing")
	}
}

func TestHardeningRetestIdentityEscapingBothFormats(t *testing.T) {
	p := bolaPack()
	p.Identities.Owner = "alice<b>|x"
	p.Exchanges[0].Identity = "alice<b>|x"
	r, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err != nil {
		t.Fatal(err)
	}
	if md := Markdown(r); !strings.Contains(md, `alice&lt;b&gt;\|x`) {
		t.Fatalf("markdown identity not escaped:\n%s", md)
	}
	html := HTML(r)
	if !strings.Contains(html, "alice&lt;b&gt;|x") || strings.Contains(html, "&amp;lt;") ||
		strings.Contains(html, `\|`) {
		t.Fatalf("html retest identity double-escaped or pipe-escaped:\n%s", html)
	}
}

func TestHardeningControlAndBidiStripped(t *testing.T) {
	p := bolaPack()
	p.Oracle.Detail = "clean\x1b[31m red\u202e spoof\u200b detail"
	r, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		if strings.ContainsAny(out, "\x1b\u202e\u200b") {
			t.Errorf("%s carries ANSI/bidi/zero-width controls", name)
		}
	}
}

func TestHardeningClassLabellingDeleteAndGraphQL(t *testing.T) {
	mk := func(title, owasp, method, url string) proofcontract.Pack {
		p := fixturePack(title, "high", owasp, "CWE-639", hashA)
		for i := range p.Exchanges {
			p.Exchanges[i].Method = method
			p.Exchanges[i].URL = url
		}
		p.Safety.Methods = []string{method}
		p.Safety.WritesExcluded = method == "GET"
		return p
	}
	cases := []struct {
		name string
		pack proofcontract.Pack
		want string
	}{
		{"delete method, generic title",
			mk("BOLA: bob accessed alice's private object", "API1:2023", "DELETE",
				"http://127.0.0.1:8888/api/vehicle/123"), "object_delete"},
		{"graphql read via POST is not a write",
			mk("BOLA: bob accessed alice's private object via GraphQL", "API1:2023", "POST",
				"http://127.0.0.1:8888/graphql"), "object_read"},
		{"graphql delete verb via POST",
			mk("BOLA: bob deleted alice's private object via GraphQL", "API1:2023", "POST",
				"http://127.0.0.1:8888/graphql"), "object_delete"},
		{"read of a deleted-named object is not a delete",
			mk("BOLA: bob accessed alice's deleted private object", "API1:2023", "GET",
				"http://127.0.0.1:8888/api/vehicle/123"), "object_read"},
		{"bfla delete stays function level",
			mk("BFLA: bob (low-privilege) achieved a privileged function reserved for admin",
				"API5:2023", "DELETE", "http://127.0.0.1:8888/admin/vehicle/123"), "function_level"},
		{"padded lowercase owasp api5",
			mk("Something else entirely", " api5:2023 ", "GET",
				"http://127.0.0.1:8888/admin"), "function_level"},
		{"padded bfla title",
			mk("  BFLA: bob achieved a privileged function", "API5:2023", "GET",
				"http://127.0.0.1:8888/admin"), "function_level"},
	}
	for _, c := range cases {
		if got := deriveClass(c.pack); got != c.want {
			t.Errorf("%s: class=%s want %s", c.name, got, c.want)
		}
		r, err := Build(Input{Packs: []proofcontract.Pack{c.pack}})
		if err != nil {
			t.Errorf("%s: build: %v", c.name, err)
			continue
		}
		if len(r.Findings) != 1 || r.Findings[0].Class != c.want || r.ByClass[c.want] != 1 {
			t.Errorf("%s: findings=%d class=%v byClass=%v", c.name, len(r.Findings),
				r.Findings, r.ByClass)
		}
	}
}

func TestHardeningConfirmedOnlyAgainstMatrixReportable(t *testing.T) {
	rows := []matrixreport.Row{
		{Name: "rep1", Method: "GET", Verdict: "CONFIRMED", Reportable: true, CleanupVerified: true},
		{Name: "rep2", Method: "DELETE", Verdict: "CONFIRMED", Reportable: true, CleanupVerified: true},
		{Name: "cand", Method: "GET", Verdict: "CONFIRMED", Candidate: true, CleanupVerified: true},
	}
	r, err := Build(Input{Packs: []proofcontract.Pack{bolaPack()}, Matrix: rows})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 {
		t.Fatalf("findings=%d, want exactly the 1 confirmed pack", len(r.Findings))
	}
	md := Markdown(r)
	if !strings.Contains(md, "**1 confirmed finding(s).**") ||
		!strings.Contains(md, "**Gap flagged:** 2 reportable matrix row(s) but 1 confirmed pack(s)") {
		t.Fatalf("confirmed-only counting / gap flag wrong:\n%s", md)
	}
}
