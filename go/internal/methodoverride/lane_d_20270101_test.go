package methodoverride

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane D 2027-01-01: adversarial hardening of verb and
// content-type mutation shapes. Each test pairs the
// missed/false shape with a positive control that must
// keep its current verdict.

func laneDEx(method, url string, headers []models.HeaderRecord, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: "alice", Method: method, Status: 200,
		URL: url, RequestHeaders: headers, RequestBody: body,
	}
}

func laneDHeader(name, value string) []models.HeaderRecord {
	return []models.HeaderRecord{{Name: name, Present: true, Value: value}}
}

// Rack's MethodOverride allows LINK and UNLINK alongside
// PUT/PATCH/DELETE, and PURGE is the cache-eviction verb
// sibling inventories already treat as mutating. A tunnel
// naming one of them was invisible: isVerb rejected the
// value, so no entry at all was emitted (false-clean).
func TestLaneDLinkUnlinkPurgeTunnelsAreMutating(t *testing.T) {
	for _, verb := range []string{"LINK", "UNLINK", "PURGE"} {
		entries := Analyze([]models.Exchange{
			laneDEx("GET", "https://api.example.test/orders/42?_method="+verb, nil, ""),
		})
		by := verdicts(entries)
		e, ok := by[VerdictMutatingTunnel]
		if !ok || !e.Loud || len(e.Targets) != 1 || e.Targets[0] != verb {
			t.Errorf("_method=%s: entries = %+v, want loud mutating tunnel", verb, entries)
		}
		// Same verb riding an override header on POST.
		entries = Analyze([]models.Exchange{
			laneDEx("POST", "https://api.example.test/orders/42",
				laneDHeader("x-http-method-override", verb), ""),
		})
		if e, ok := verdicts(entries)[VerdictMutatingTunnel]; !ok || !e.Loud {
			t.Errorf("header %s: entries = %+v, want loud mutating tunnel", verb, entries)
		}
	}
	// Positive control: an unknown verb stays unflagged.
	entries := Analyze([]models.Exchange{
		laneDEx("GET", "https://api.example.test/orders/42?_method=BANANA", nil, ""),
	})
	if len(entries) != 0 {
		t.Fatalf("unknown verb flagged: %+v", entries)
	}
}

// Some servers/proxies normalise dots in header names to
// hyphens (the replay engine already gates the dot
// spelling as the same header). X.Http.Method.Override
// was invisible to both the presence and the target read.
func TestLaneDDotSpelledOverrideHeader(t *testing.T) {
	// Presence on a safe verb is loud.
	entries := Analyze([]models.Exchange{
		laneDEx("GET", "https://api.example.test/orders/42",
			laneDHeader("X.Http.Method.Override", ""), ""),
	})
	if e, ok := verdicts(entries)[VerdictHeaderOnSafe]; !ok || !e.Loud {
		t.Fatalf("dot-spelled header on GET: %+v", entries)
	}
	// A recorded mutating value on POST is the tunnel.
	entries = Analyze([]models.Exchange{
		laneDEx("POST", "https://api.example.test/orders/42",
			laneDHeader("x.http.method.override", "DELETE"), ""),
	})
	e, ok := verdicts(entries)[VerdictMutatingTunnel]
	if !ok || !e.Loud {
		t.Fatalf("dot-spelled header DELETE on POST: %+v", entries)
	}
	if d := e.Detail(); !strings.Contains(d, "x-http-method-override") ||
		strings.Contains(d, "through _method") {
		t.Fatalf("detail misnames the carrier: %q", d)
	}
	// Positive control: a dot-spelled unrelated header is
	// not an override carrier.
	entries = Analyze([]models.Exchange{
		laneDEx("GET", "https://api.example.test/orders/42",
			laneDHeader("x.request.id", "DELETE"), ""),
	})
	if len(entries) != 0 {
		t.Fatalf("unrelated dot header flagged: %+v", entries)
	}
}

// Duplicate override headers folded into one recorded
// value ("GET, DELETE") are how proxies/recorders present
// copies; stacks disagree on first-vs-last, so a mutating
// verb in any comma part counts. The whole-value read
// rejected the folded value as a non-verb (false-clean).
func TestLaneDCommaFoldedOverrideHeaderValue(t *testing.T) {
	for _, value := range []string{"GET, DELETE", "DELETE, GET", "get,delete"} {
		entries := Analyze([]models.Exchange{
			laneDEx("POST", "https://api.example.test/orders/42",
				laneDHeader("x-http-method-override", value), ""),
		})
		if e, ok := verdicts(entries)[VerdictMutatingTunnel]; !ok || !e.Loud {
			t.Errorf("folded value %q: %+v, want loud mutating tunnel", value, entries)
		}
	}
}

// The mirror image: when every recorded override-header
// copy carries a known safe verb, the target is known and
// safe, so the loud header-on-safe shape must not fire
// (false-loud). Any unrecorded or non-verb copy keeps the
// loud verdict, because its target is still unknown.
func TestLaneDKnownSafeHeaderTargetNotLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		laneDEx("GET", "https://api.example.test/search",
			laneDHeader("x-http-method-override", "GET"), ""),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictHeaderOnSafe]; ok && e.Loud {
		t.Fatalf("known-safe header target judged loud: %+v", entries)
	}
	e, ok := by[VerdictSafeTunnel]
	if !ok || e.Loud || len(e.Targets) != 1 || e.Targets[0] != "GET" {
		t.Fatalf("known-safe header target: %+v, want quiet safe tunnel", entries)
	}
	if d := e.Detail(); strings.Contains(d, "through _method") {
		t.Fatalf("detail misnames the carrier: %q", d)
	}
	// Folded all-safe copies are likewise known-safe.
	entries = Analyze([]models.Exchange{
		laneDEx("GET", "https://api.example.test/search",
			laneDHeader("x-http-method-override", "GET, HEAD"), ""),
	})
	if e, ok := verdicts(entries)[VerdictHeaderOnSafe]; ok && e.Loud {
		t.Fatalf("folded all-safe header judged loud: %+v", entries)
	}
	// Positive controls: one unrecorded copy, or a
	// non-verb value, keeps the loud presence verdict.
	entries = Analyze([]models.Exchange{
		laneDEx("GET", "https://api.example.test/search",
			[]models.HeaderRecord{
				{Name: "x-http-method-override", Present: true, Value: "GET"},
				{Name: "x-method-override", Present: true},
			}, ""),
	})
	if e, ok := verdicts(entries)[VerdictHeaderOnSafe]; !ok || !e.Loud {
		t.Fatalf("safe + unrecorded copies must stay loud: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		laneDEx("GET", "https://api.example.test/search",
			laneDHeader("x-http-method-override", "BANANA"), ""),
	})
	if e, ok := verdicts(entries)[VerdictHeaderOnSafe]; !ok || !e.Loud {
		t.Fatalf("non-verb header value must stay loud: %+v", entries)
	}
}

// A multipart file part spelled with the RFC 5987/2231
// filename* (or filename*0*) parameter is still a file
// upload, not a _method field; the plain filename= check
// missed it and invented a loud tunnel (false-loud).
// Conversely filename= text inside a quoted parameter
// value is not a filename parameter at all.
func TestLaneDMultipartFilenameStarNotAField(t *testing.T) {
	ct := laneDHeader("content-type", "multipart/form-data; boundary=b")
	for _, disp := range []string{
		`form-data; name="_method"; filename*=UTF-8''x.txt`,
		`form-data; name="_method"; filename*0*=UTF-8''x.txt`,
		`form-data; name="_method"; filename="x.txt"`,
	} {
		body := "--b\r\nContent-Disposition: " + disp + "\r\n\r\nDELETE\r\n--b--\r\n"
		entries := Analyze([]models.Exchange{
			laneDEx("POST", "https://api.example.test/orders/42", ct, body),
		})
		if len(entries) != 0 {
			t.Errorf("file part %q flagged: %+v", disp, entries)
		}
	}
	// Positive controls: a plain field is the tunnel, and
	// quoted filename= text in another parameter does not
	// turn the field into a file part.
	for _, disp := range []string{
		`form-data; name="_method"`,
		`form-data; name="_method"; note="filename=x.txt"`,
	} {
		body := "--b\r\nContent-Disposition: " + disp + "\r\n\r\nDELETE\r\n--b--\r\n"
		entries := Analyze([]models.Exchange{
			laneDEx("POST", "https://api.example.test/orders/42", ct, body),
		})
		if e, ok := verdicts(entries)[VerdictMutatingTunnel]; !ok || !e.Loud {
			t.Errorf("field %q: %+v, want loud mutating tunnel", disp, entries)
		}
	}
}

// Duplicate Content-Type records (or one comma-folded
// record) are judged by stacks first-vs-last, exactly as
// duplicate override headers already are here and
// duplicate response types are in contenttypeguard.
// Routing the body by only the first recorded type hid a
// JSON _method field behind a leading text/plain copy
// (false-clean).
func TestLaneDDuplicateContentTypeRouting(t *testing.T) {
	jsonBody := `{"_method":"DELETE","note":"y"}`
	formBody := "_method=DELETE&note=y"
	cases := []struct {
		name    string
		headers []models.HeaderRecord
		body    string
	}{
		{"text then json", []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/plain"},
			{Name: "content-type", Present: true, Value: "application/json"},
		}, jsonBody},
		{"json then form, form body", []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "application/json"},
			{Name: "content-type", Present: true, Value: "application/x-www-form-urlencoded"},
		}, formBody},
		{"comma-folded", laneDHeader("content-type",
			"text/plain, application/json"), jsonBody},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			laneDEx("POST", "https://api.example.test/orders/42", tc.headers, tc.body),
		})
		if e, ok := verdicts(entries)[VerdictMutatingTunnel]; !ok || !e.Loud {
			t.Errorf("%s: %+v, want loud mutating tunnel", tc.name, entries)
		}
	}
	// Positive control: a single text/plain type still
	// routes the JSON-shaped body to no carrier.
	entries := Analyze([]models.Exchange{
		laneDEx("POST", "https://api.example.test/orders/42",
			laneDHeader("content-type", "text/plain"), jsonBody),
	})
	if len(entries) != 0 {
		t.Fatalf("single text/plain JSON body flagged: %+v", entries)
	}
	// A comma inside a quoted parameter is not a folded
	// second type.
	entries = Analyze([]models.Exchange{
		laneDEx("POST", "https://api.example.test/orders/42",
			laneDHeader("content-type", `text/plain; note=", application/json"`),
			jsonBody),
	})
	if len(entries) != 0 {
		t.Fatalf("quoted comma invented a second type: %+v", entries)
	}
}

// PHP converts dots and spaces in request parameter
// names to underscores before the framework sees them,
// so .method and method.override are the _method /
// method_override carriers to a PHP stack (the array
// spelling was already read for the same stacks). JSON
// keys are not converted, and neither are Java matrix
// parameters, so those spellings stay non-carriers.
func TestLaneDPHPDotSpaceCarrierNames(t *testing.T) {
	for _, url := range []string{
		"https://api.example.test/orders/42?.method=DELETE",
		"https://api.example.test/orders/42?method.override=DELETE",
		"https://api.example.test/orders/42?method+override=DELETE",
	} {
		entries := Analyze([]models.Exchange{
			laneDEx("GET", url, nil, ""),
		})
		if e, ok := verdicts(entries)[VerdictMutatingTunnel]; !ok || !e.Loud {
			t.Errorf("%s: %+v, want loud mutating tunnel", url, entries)
		}
	}
	// Form body, same conversion.
	entries := Analyze([]models.Exchange{
		laneDEx("POST", "https://api.example.test/orders/42",
			laneDHeader("content-type", "application/x-www-form-urlencoded"),
			".method=DELETE&note=y"),
	})
	if e, ok := verdicts(entries)[VerdictMutatingTunnel]; !ok || !e.Loud {
		t.Fatalf("form .method: %+v, want loud mutating tunnel", entries)
	}
	// Positive controls: a trailing dot converts to a
	// trailing underscore (not the carrier), a JSON key
	// keeps its dot, and a matrix parameter is not PHP.
	for _, ex := range []models.Exchange{
		laneDEx("GET", "https://api.example.test/orders/42?_method.=DELETE", nil, ""),
		laneDEx("POST", "https://api.example.test/orders/42",
			laneDHeader("content-type", "application/json"),
			`{"method.override":"DELETE"}`),
		laneDEx("GET", "https://api.example.test/orders/42;.method=DELETE", nil, ""),
	} {
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Errorf("non-carrier spelling flagged: %s %+v", ex.URL, entries)
		}
	}
}

// An XML parser decodes character references in element
// text, so <_method>&#68;ELETE</_method> is the DELETE
// carrier; the letter-only capture missed it. Nested
// markup inside the element is not a verb value.
func TestLaneDXMLEntitySpelledVerb(t *testing.T) {
	ct := laneDHeader("content-type", "application/xml")
	for _, body := range []string{
		`<root><_method>DELETE</_method></root>`,
		`<root><_method>&#68;ELETE</_method></root>`,
		`<root><_method>&#x44;ELETE</_method></root>`,
		`<root><_method><![CDATA[DELETE]]></_method></root>`,
		`<root><_method note="a>b">DELETE</_method ></root>`,
	} {
		entries := Analyze([]models.Exchange{
			laneDEx("POST", "https://api.example.test/orders/42", ct, body),
		})
		if e, ok := verdicts(entries)[VerdictMutatingTunnel]; !ok || !e.Loud {
			t.Errorf("%s: %+v, want loud mutating tunnel", body, entries)
		}
	}
	for _, body := range []string{
		`<root><_method>DELETE<b/></_method></root>`,
		`<root><_method>&#66;ANANA</_method></root>`,
		// Mismatched open/close names are malformed XML
		// a parser rejects, not a carrier.
		`<root><_method>DELETE</method_override></root>`,
	} {
		entries := Analyze([]models.Exchange{
			laneDEx("POST", "https://api.example.test/orders/42", ct, body),
		})
		if len(entries) != 0 {
			t.Errorf("non-verb XML flagged: %s %+v", body, entries)
		}
	}
}

// The array spelling already read in query/form pairs
// (_method[]=DELETE) is the same field in a multipart
// part; the disposition regex only knew the bare name.
func TestLaneDMultipartArrayFieldName(t *testing.T) {
	ct := laneDHeader("content-type", "multipart/form-data; boundary=b")
	for _, disp := range []string{
		`form-data; name="_method[]"`,
		`form-data; name="_method[0]"`,
	} {
		body := "--b\r\nContent-Disposition: " + disp + "\r\n\r\nDELETE\r\n--b--\r\n"
		entries := Analyze([]models.Exchange{
			laneDEx("POST", "https://api.example.test/orders/42", ct, body),
		})
		if e, ok := verdicts(entries)[VerdictMutatingTunnel]; !ok || !e.Loud {
			t.Errorf("field %q: %+v, want loud mutating tunnel", disp, entries)
		}
	}
	// Positive control: an array-named file part is still
	// a file part.
	body := "--b\r\nContent-Disposition: form-data; name=\"_method[]\"; " +
		"filename=\"x.txt\"\r\n\r\nDELETE\r\n--b--\r\n"
	entries := Analyze([]models.Exchange{
		laneDEx("POST", "https://api.example.test/orders/42", ct, body),
	})
	if len(entries) != 0 {
		t.Fatalf("array file part flagged: %+v", entries)
	}
}

// The carrier-name list the query/form/JSON reads judge
// (_method, method_override, http_method_override, …)
// was only _method in the multipart and XML shapes, and
// the PHP dot spellings were missing there too — the
// same tunnel in those bodies was invisible.
func TestLaneDMultipartAndXMLCarrierNames(t *testing.T) {
	ct := laneDHeader("content-type", "multipart/form-data; boundary=b")
	for _, name := range []string{
		"_method", "method_override", "method.override",
		".method", "http_method_override",
		"http-method", "x-forwarded-method",
	} {
		body := "--b\r\nContent-Disposition: form-data; name=\"" +
			name + "\"\r\n\r\nDELETE\r\n--b--\r\n"
		entries := Analyze([]models.Exchange{
			laneDEx("POST", "https://api.example.test/orders/42", ct, body),
		})
		if e, ok := verdicts(entries)[VerdictMutatingTunnel]; !ok || !e.Loud {
			t.Errorf("multipart field %q: %+v, want loud mutating tunnel", name, entries)
		}
	}
	xmlCT := laneDHeader("content-type", "application/xml")
	for _, body := range []string{
		`<root><method_override>DELETE</method_override></root>`,
		`<root><http_method_override>DELETE</http_method_override></root>`,
		`<root><_method_override>DELETE</_method_override></root>`,
		`<root><http-method>DELETE</http-method></root>`,
		`<root><x-forwarded-method>DELETE</x-forwarded-method></root>`,
	} {
		entries := Analyze([]models.Exchange{
			laneDEx("POST", "https://api.example.test/orders/42", xmlCT, body),
		})
		if e, ok := verdicts(entries)[VerdictMutatingTunnel]; !ok || !e.Loud {
			t.Errorf("%s: %+v, want loud mutating tunnel", body, entries)
		}
	}
	// Positive controls: a bare method element/field is
	// not a carrier, and a file part under a carrier
	// name is still a file part.
	entries := Analyze([]models.Exchange{
		laneDEx("POST", "https://api.example.test/orders/42", xmlCT,
			`<root><method>DELETE</method></root>`),
	})
	if len(entries) != 0 {
		t.Fatalf("bare method element flagged: %+v", entries)
	}
	body := "--b\r\nContent-Disposition: form-data; name=\"method.override\"; " +
		"filename=\"x.txt\"\r\n\r\nDELETE\r\n--b--\r\n"
	entries = Analyze([]models.Exchange{
		laneDEx("POST", "https://api.example.test/orders/42", ct, body),
	})
	if len(entries) != 0 {
		t.Fatalf("carrier-named file part flagged: %+v", entries)
	}
}

// planlint already judges http-method as a tunnel
// parameter, and Http-Method / X-Forwarded-Method are
// override header carriers here; the same names as
// query/JSON parameters were not carriers in this
// inventory.
func TestLaneDHttpMethodParamCarriers(t *testing.T) {
	for _, url := range []string{
		"https://api.example.test/orders/42?http-method=DELETE",
		"https://api.example.test/orders/42?x-forwarded-method=DELETE",
	} {
		entries := Analyze([]models.Exchange{
			laneDEx("GET", url, nil, ""),
		})
		if e, ok := verdicts(entries)[VerdictMutatingTunnel]; !ok || !e.Loud {
			t.Errorf("%s: %+v, want loud mutating tunnel", url, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		laneDEx("POST", "https://api.example.test/orders/42",
			laneDHeader("content-type", "application/json"),
			`{"http-method":"DELETE"}`),
	})
	if e, ok := verdicts(entries)[VerdictMutatingTunnel]; !ok || !e.Loud {
		t.Fatalf("JSON http-method: %+v, want loud mutating tunnel", entries)
	}
}

// A literal Http-Method-Override header must be reported
// under its own name, not folded to the CGI-prefix
// reading (method-override) of the same spelling.
func TestLaneDCarrierNameNotFoldedToCGIReading(t *testing.T) {
	entries := Analyze([]models.Exchange{
		laneDEx("GET", "https://api.example.test/orders/42",
			laneDHeader("Http-Method-Override", ""), ""),
	})
	e, ok := verdicts(entries)[VerdictHeaderOnSafe]
	if !ok || len(e.Carriers) != 1 || e.Carriers[0] != "http-method-override" {
		t.Fatalf("carriers = %+v, want [http-method-override]", entries)
	}
}

// QUERY is a safe, read-judged verb (RFC 10008) that
// sibling packages already treat as safe; a mutating
// tunnel through it rode past the inventory because the
// outer-verb list stopped at GET/HEAD/OPTIONS/POST.
func TestLaneDQueryOuterVerbTunnel(t *testing.T) {
	entries := Analyze([]models.Exchange{
		laneDEx("QUERY", "https://api.example.test/orders/42?_method=DELETE", nil, ""),
		laneDEx("QUERY", "https://api.example.test/orders/43?_method=POST", nil, ""),
		laneDEx("QUERY", "https://api.example.test/orders/44",
			laneDHeader("x-http-method-override", ""), ""),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictMutatingTunnel]; !ok || !e.Loud || e.Hits != 2 {
		t.Fatalf("QUERY mutating tunnels: %+v", entries)
	}
	if e, ok := by[VerdictHeaderOnSafe]; !ok || !e.Loud {
		t.Fatalf("QUERY override header: %+v, want loud header-on-safe", entries)
	}
}
