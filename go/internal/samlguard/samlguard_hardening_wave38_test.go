package samlguard

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func utf16Bytes(s string, bigEndian bool) string {
	var b []byte
	if bigEndian {
		b = append(b, 0xfe, 0xff)
	} else {
		b = append(b, 0xff, 0xfe)
	}
	for _, u := range utf16.Encode([]rune(s)) {
		if bigEndian {
			b = append(b, byte(u>>8), byte(u))
		} else {
			b = append(b, byte(u), byte(u>>8))
		}
	}
	return string(b)
}

func acs38(body string) []Entry {
	return Analyze([]models.Exchange{{
		Method: "POST", URL: "https://sp.example.com/acs", Status: 200,
		RequestBody: body,
	}})
}

// Wave38 (reviewer second pass): UTF-16 XML is a legal XML
// encoding; counting elements in the raw bytes found none
// and a UTF-16 unsigned assertion was silently absent.
func TestWave38UTF16Assertion(t *testing.T) {
	unsigned := `<Response><Assertion ID="1"/></Response>`
	for _, be := range []bool{false, true} {
		body := "SAMLResponse=" + base64.StdEncoding.EncodeToString(
			[]byte(utf16Bytes(unsigned, be)))
		if v := verdictsW10(acs38(body)); !v[VerdictUnsignedAssertionShape] {
			t.Errorf("utf16 be=%v unsigned missed: %+v", be, acs38(body))
		}
	}
	// UTF-16 metadata body counts too.
	entries := Analyze([]models.Exchange{{
		Method: "GET", URL: "https://idp.example.com/federation", Status: 200,
		ResponseBody: utf16Bytes(`<EntityDescriptor entityID="x"/>`, false),
	}})
	if v := verdictsW10(entries); !v[VerdictMetadataServed] {
		t.Errorf("utf16 metadata missed: %+v", entries)
	}
}

// Wave38: raw unencoded XML is judged as markup, and a
// decoded-but-binary (deflated) payload is inventoried
// quiet instead of silently absent. Plain text and
// unrelated XML keep their pinned no-entry behaviour.
func TestWave38RawAndBinaryShapes(t *testing.T) {
	if v := verdictsW10(acs38(
		"SAMLResponse=<Response><Assertion ID=\"1\"/></Response>")); !v[VerdictUnsignedAssertionShape] {
		t.Errorf("raw XML unsigned not loud: %+v", acs38("SAMLResponse=<Response><Assertion/></Response>"))
	}
	deflated := base64.StdEncoding.EncodeToString(
		[]byte("\x78\x9c\x63\x60\x60\x60\x02\x00\x00\x05\x00\x01"))
	entries := acs38("SAMLResponse=" + deflated)
	if len(entries) != 1 || entries[0].Verdict != VerdictUndecodable || entries[0].Loud {
		t.Errorf("deflated payload: %+v", entries)
	}
	for _, plain := range []string{"Assertion Signature SignedInfo",
		`<Response><Status/></Response>`} {
		if entries := acs38("SAMLResponse=" + b64w10(plain)); len(entries) != 0 {
			t.Errorf("pinned no-entry shape %q: %+v", plain, entries)
		}
	}
}

// Wave38: Auth0 samlp and Keycloak descriptor metadata
// paths count; padded, zero-width and array-spelled
// parameter names are still inventoried.
func TestWave38MetadataPathsAndParamNames(t *testing.T) {
	for _, u := range []string{
		"https://tenant.example.com/samlp/metadata/abc123",
		"https://idp.example.com/realms/x/protocol/saml/descriptor",
	} {
		entries := Analyze([]models.Exchange{{
			Method: "GET", URL: u, Status: 200, ResponseBody: `<html/>`,
		}})
		if v := verdictsW10(entries); !v[VerdictMetadataServed] {
			t.Errorf("%s: metadata missed", u)
		}
	}
	unsigned := b64w10(`<Response><Assertion ID="1"/></Response>`)
	for _, name := range []string{" SAMLResponse ", "SAML\u200bResponse", "SAMLResponse[]"} {
		if v := verdictsW10(acs38(name + "=" + unsigned)); !v[VerdictUnsignedAssertionShape] {
			t.Errorf("param name %q missed", name)
		}
	}
}

// Wave38: RelayState to a non-default port on the same
// host is a different origin; the default port folds.
// Dangerous schemes and double-encoded targets are judged.
func TestWave38RelayStateOriginAndSchemes(t *testing.T) {
	relay := func(v string) []Entry {
		return Analyze([]models.Exchange{{
			Method: "POST", URL: "https://sp.example.com/acs", Status: 200,
			RequestBody: "RelayState=" + v,
		}})
	}
	entries := relay("https://sp.example.com:8443/home")
	if v := verdictsW10(entries); !v[VerdictRelayStateExternal] ||
		!strings.Contains(strings.Join(entries[0].Hosts, ","), "8443") {
		t.Errorf("diff-port relay not external: %+v", entries)
	}
	if v := verdictsW10(relay("https://sp.example.com:443/home")); v[VerdictRelayStateExternal] {
		t.Errorf("default-port relay flagged external")
	}
	for _, v := range []string{"javascript:alert(1)", "data:text/html,x",
		"%2f%2fevil.example.com/x", "https%3a%2f%2fevil.example.com/x"} {
		if got := verdictsW10(relay(v)); !got[VerdictRelayStateExternal] {
			t.Errorf("relay %q missed", v)
		}
	}
	// A same-host relative path with an encoded URL inside
	// it is still same-host.
	if v := verdictsW10(relay("/cb%3Fu%3Dhttps%3A%2F%2Fevil.example.com")); v[VerdictRelayStateExternal] {
		t.Errorf("same-host encoded-param relay flagged")
	}
}

// Wave38: SAML over http to the unspecified address is
// local dev traffic, like loopback.
func TestWave38UnspecifiedAddressLocal(t *testing.T) {
	unsigned := b64w10(`<Response><Assertion ID="1"/></Response>`)
	entries := Analyze([]models.Exchange{{
		Method: "POST", URL: "http://0.0.0.0/acs", Status: 200,
		RequestBody: "SAMLResponse=" + unsigned,
	}})
	v := verdictsW10(entries)
	if v[VerdictPlaintextHTTP] || !v[VerdictUnsignedAssertionShape] {
		t.Errorf("0.0.0.0 plaintext handling: %+v", entries)
	}
}
