package evidence

// Hardening wave 16 (2026-12-16): adversarial FP/TP,
// boundary, unicode and huge-input cases. Every
// behaviour change was confirmed failing first.

import (
	"strings"
	"testing"
)

// Credentials and the raw marker riding in recorded URLs
// (userinfo, token query, fragment) must not reach any
// artefact — the pack attests redaction — and hostile
// labels/reasons must not forge Markdown structure or
// break out of the replay script.
func TestHardeningArtefactRedactionAndInjection(t *testing.T) {
	in, marker := confirmedInput(t)
	dirty := strings.Replace(in.First.Exchange.URL, "http://", "http://alice:s3cr3t-pw@", 1) +
		"?access_token=tok-123&view=full#session=abc&m=" + marker
	in.Baseline.URL = dirty
	in.First.Exchange.URL = dirty
	in.Second.Exchange.URL = dirty
	in.Decision.Reason = "leaked " + marker + "\n## Forged heading | cell |"
	in.Decision.OwnerLabel = "alice\n- forged: yes"
	in.Baseline.IdentityLabel = in.Decision.OwnerLabel
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	sarif, err := pack.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	artefacts := map[string]string{
		"json": string(pack.ContractJSON), "md": pack.Markdown,
		"html": pack.HTML, "script": pack.ReplayScript, "sarif": string(sarif),
	}
	for name, a := range artefacts {
		for _, secret := range []string{marker, "s3cr3t-pw", "tok-123", "session=abc"} {
			if strings.Contains(a, secret) {
				t.Errorf("%s leaks %q", name, secret)
			}
		}
	}
	if strings.Contains(pack.Markdown, "\n## Forged heading") ||
		strings.Contains(pack.Markdown, "\n- forged: yes") {
		t.Errorf("markdown structure forged:\n%s", pack.Markdown)
	}
}

// A hostile recorded method is data, not shell: the
// replay script must quote it. WritesExcluded is derived
// from the exchanges, not trusted from the caller, and a
// decision without a second reproduction cannot claim one.
func TestHardeningScriptMethodAndAttestations(t *testing.T) {
	in, _ := confirmedInput(t)
	in.First.Exchange.Method = "GET; touch /tmp/pwned #"
	in.Second.Exchange.Method = in.First.Exchange.Method
	in.Baseline.Method = in.First.Exchange.Method
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pack.ReplayScript, "-X GET;") {
		t.Errorf("method injected into replay script:\n%s", pack.ReplayScript)
	}

	in2, _ := confirmedInput(t)
	in2.First.Exchange.Method = "DELETE"
	in2.Second.Exchange.Method = "DELETE"
	in2.Baseline.Method = "DELETE"
	in2.WritesUsed = false // caller lies / forgets
	pack2, err := Build(in2)
	if err != nil {
		t.Fatal(err)
	}
	if pack2.Contract.Safety.WritesExcluded {
		t.Error("DELETE pack attests writes_excluded")
	}

	in3, _ := confirmedInput(t)
	in3.Decision.Reproductions = 1
	if _, err := Build(in3); err == nil {
		t.Error("single-reproduction decision produced a pack claiming two runs")
	}
}

// SARIF: a BFLA pack is not labelled BOLA, and a
// credential/fragment-carrying URL is still scrubbed.
// (Review 2026-12-26: SARIF requires the whole proof
// contract, so the BFLA mutation is made consistently —
// title, OWASP and CWE together, accessed and
// reproduction legs in scope — instead of relabelling
// one field of a BOLA pack.)
func TestHardeningSARIF(t *testing.T) {
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	pack.Contract.Finding.Title = "BFLA: bob achieved an admin function"
	pack.Contract.Finding.OWASP = "API5:2023"
	pack.Contract.Finding.CWE = "CWE-863"
	host := pack.Contract.Safety.ScopeHosts[0]
	for i := range pack.Contract.Exchanges {
		if pack.Contract.Exchanges[i].Role == "accessed" ||
			pack.Contract.Exchanges[i].Role == "reproduction" {
			pack.Contract.Exchanges[i].URL = "http://" + host + "/admin?sig=REDACTED"
		}
	}
	raw, err := pack.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"BOLA-`) {
		t.Errorf("BFLA SARIF rule labelled BOLA:\n%s", raw)
	}
	for _, secret := range []string{"abc123", "tok-9"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("SARIF leaks %q", secret)
		}
	}
	// A live credential in the accessed URL is refused,
	// not scrubbed-and-exported.
	for i := range pack.Contract.Exchanges {
		if pack.Contract.Exchanges[i].Role == "accessed" {
			pack.Contract.Exchanges[i].URL = "http://" + host + "/admin?sig=abc123"
		}
	}
	if _, err := pack.SARIF(); err == nil {
		t.Error("credential-URL pack exported SARIF")
	}
}
