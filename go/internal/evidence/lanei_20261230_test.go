package evidence

// Lane I 2026-12-30: secret-leakage probe of the
// artefact scrubber. Exact credential names the URL
// scrubber already treats as credential parameters
// (auth, csrf, sid, pwd, bearer, access_key,
// mfa_code) rode verbatim through scrubCredentialText
// in free text and JSON snippets, and an X-Auth header
// was not a credential header to the scrubber — so a
// trace or oracle reason quoting them shipped the
// live value in every artefact. The proofcontract
// free-text scan had the mirror-image gaps (see its
// lanei_20261230_test.go).
//
// All credential values below are runtime-constructed
// fakes, never static secret-shaped literals.

import (
	"strings"
	"testing"
)

func laneIFake() string {
	return strings.Join([]string{"fake", "value", "0123456789"}, "-")
}

func TestLaneI20261230ScrubExactCredentialNames(t *testing.T) {
	fake := laneIFake()
	for name, text := range map[string]string{
		"auth assign":       "saw auth=" + fake + " end",
		"csrf assign":       "saw csrf=" + fake + " end",
		"xsrf assign":       "saw xsrf=" + fake + " end",
		"sid assign":        "saw sid=" + fake + " end",
		"pwd assign":        "saw pwd=" + fake + " end",
		"bearer assign":     "saw bearer=" + fake + " end",
		"access_key assign": "saw access_key=" + fake + " end",
		"mfa_code assign":   "saw mfa_code=" + fake + " end",
		"verification_code": "saw verification_code=" + fake + " end",
		"phpsessid assign":  "saw phpsessid=" + fake + " end",
		"json auth":         `saw {"auth":"` + fake + `"} end`,
		"json csrf":         `saw {"csrf":"` + fake + `"} end`,
		"json sid":          `saw {"sid":"` + fake + `"} end`,
		"xml auth":          "saw <auth>" + fake + "</auth> end",
		"x-auth header":     "X-Auth: " + fake,
		"auth header":       "Auth: " + fake,
		"disguised auth":    "saw auth%3D" + fake + " end",
	} {
		got := scrubCredentialText(text)
		if strings.Contains(got, fake) {
			t.Errorf("%s: scrubber left the credential in %q", name, got)
		}
	}
	// Positive controls: metadata compounds and
	// ordinary assignments stay readable.
	for name, text := range map[string]string{
		"author assign":   "saw author=alice-example-writer end",
		"auth type":       "saw auth_type=bearer-token-scheme end",
		"access key id":   "saw access_key_id=example-identifier-1 end",
		"csrf enabled":    "saw csrf_enabled=true-everywhere end",
		"ordinary assign": "saw view=full-detail-page end",
	} {
		if got := scrubCredentialText(text); got != text {
			t.Errorf("%s: scrubber rewrote ordinary text %q -> %q", name, text, got)
		}
	}
}

func TestLaneI20261230BuildDoesNotShipExactNameSecrets(t *testing.T) {
	fake := laneIFake()
	in, _ := confirmedInput(t)
	in.Decision.Reason = "cross-identity replay carried auth=" + fake +
		" and csrf=" + fake
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	for name, artefact := range map[string]string{
		"json": string(pack.ContractJSON), "md": pack.Markdown,
		"html": pack.HTML, "script": pack.ReplayScript,
	} {
		if strings.Contains(artefact, fake) {
			t.Errorf("credential leaked into %s artefact", name)
		}
	}
}
