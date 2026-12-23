package methodoverride

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AA adversarial review (2026-12-23).

func laneAAEx(method, url, body, contentType string, status int) models.Exchange {
	e := h19Ex("alice", method, url, body, status)
	if contentType != "" {
		e.RequestHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: contentType},
		}
	}
	return e
}

// The recorded content-type decides which body carrier
// is real: a form-shaped body sent as text/plain or
// JSON, and a JSON body sent as form-urlencoded, carry
// no _method field the framework read. Matching
// content-types and shape inference without one still
// count, and the query carrier is unaffected.
func TestLaneAAContentTypeRouting(t *testing.T) {
	u := "https://api.example.test/orders/42"
	quiet := []models.Exchange{
		laneAAEx("POST", u, "_method=DELETE", "text/plain", 200),
		laneAAEx("POST", u, "_method=DELETE", "application/json", 200),
		laneAAEx("POST", u, `{"_method":"DELETE"}`, "application/x-www-form-urlencoded", 200),
		laneAAEx("POST", u, "_method=DELETE", "multipart/form-data; boundary=b", 200),
		laneAAEx("POST", u, "<order><_method>DELETE</_method></order>", "application/json", 200),
	}
	if entries := Analyze(quiet); len(entries) != 0 {
		t.Fatalf("content-type-mismatched bodies flagged: %+v", entries)
	}
	loud := []models.Exchange{
		laneAAEx("POST", "https://api.example.test/a/1", "_method=DELETE",
			"application/x-www-form-urlencoded; charset=utf-8", 200),
		laneAAEx("POST", "https://api.example.test/b/1", `{"_method":"DELETE"}`,
			"application/vnd.api+json", 200),
		laneAAEx("POST", "https://api.example.test/c/1",
			"--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--b--\r\n",
			"multipart/form-data; boundary=b", 200),
		laneAAEx("POST", "https://api.example.test/d/1",
			"<order><_method>DELETE</_method></order>", "application/xml", 200),
		// No recorded content-type: shape inference stands.
		laneAAEx("POST", "https://api.example.test/e/1", "_method=DELETE", "", 200),
		// Query carrier rides regardless of body type.
		laneAAEx("GET", "https://api.example.test/f/1?_method=DELETE", "hello", "text/plain", 200),
	}
	entries := Analyze(loud)
	if len(entries) != len(loud) {
		t.Fatalf("entries=%+v, want %d loud tunnels", entries, len(loud))
	}
	for _, e := range entries {
		if e.Verdict != VerdictMutatingTunnel || !e.Loud {
			t.Errorf("entry not loud mutating tunnel: %+v", e)
		}
	}
}

// A malformed JSON body is one the framework's parser
// rejected: partial scans must not invent a carrier.
// Duplicate keys in a well-formed object still all read.
func TestLaneAAMalformedJSONNotACarrier(t *testing.T) {
	u := "https://api.example.test/orders/42"
	for _, body := range []string{
		`{"_method":"DELETE"`,
		`{"_method":"DELETE",}`,
		`{"_method":"DELETE"} GARBAGE`,
		`{"_method":"DELETE"} {"x":1}`,
	} {
		if entries := Analyze([]models.Exchange{
			laneAAEx("POST", u, body, "", 200),
		}); len(entries) != 0 {
			t.Errorf("malformed JSON %q flagged: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		laneAAEx("POST", u, `{"_method":"GET","_method":"DELETE"}`, "", 200),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMutatingTunnel {
		t.Fatalf("duplicate-key JSON = %+v, want loud tunnel", entries)
	}
}

// A multipart file part named _method is an upload, not
// a form field; a bare-token field name still counts.
func TestLaneAAMultipartFilePartNotAField(t *testing.T) {
	u := "https://api.example.test/orders/42"
	file := "--b\r\nContent-Disposition: form-data; name=\"_method\"; filename=\"x.txt\"\r\n" +
		"Content-Type: text/plain\r\n\r\nDELETE\r\n--b--\r\n"
	if entries := Analyze([]models.Exchange{
		laneAAEx("POST", u, file, "", 200),
	}); len(entries) != 0 {
		t.Fatalf("file part flagged as _method field: %+v", entries)
	}
	bare := "--b\r\nContent-Disposition: form-data; name=_method\r\n\r\nDELETE\r\n--b--\r\n"
	entries := Analyze([]models.Exchange{laneAAEx("POST", u, bare, "", 200)})
	if len(entries) != 1 || entries[0].Verdict != VerdictMutatingTunnel {
		t.Fatalf("bare-token multipart field = %+v, want loud tunnel", entries)
	}
	// name=_method2 is a different field.
	other := "--b\r\nContent-Disposition: form-data; name=_method2\r\n\r\nDELETE\r\n--b--\r\n"
	if entries := Analyze([]models.Exchange{
		laneAAEx("POST", u, other, "", 200),
	}); len(entries) != 0 {
		t.Fatalf("name=_method2 flagged: %+v", entries)
	}
}

// Dot segments normalise so one route aggregates, and a
// "?" inside the fragment of a malformed URL is not a
// query carrier.
func TestLaneAADotSegmentsAndFragmentQuery(t *testing.T) {
	entries := Analyze([]models.Exchange{
		h19Ex("alice", "GET", "https://api.example.test/api/../orders/42?_method=DELETE", "", 200),
		h19Ex("alice", "GET", "https://api.example.test/orders/43?_method=DELETE", "", 200),
	})
	if len(entries) != 1 || entries[0].Template != "/orders/{id}" || entries[0].Hits != 2 {
		t.Fatalf("dot-segment route split: %+v", entries)
	}
	if entries := Analyze([]models.Exchange{
		h19Ex("alice", "GET", "https://api.example.test/orders/%zz#frag?_method=DELETE", "", 200),
	}); len(entries) != 0 {
		t.Fatalf("fragment _method flagged: %+v", entries)
	}
}

// An unknown verdict must not render as a refusal.
func TestLaneAAUnknownVerdictDetail(t *testing.T) {
	e := Entry{Template: "/orders/{id}", Method: "GET", Verdict: "bogus",
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if strings.Contains(e.Detail(), "refused") {
		t.Fatalf("unknown verdict misreported as refused: %q", e.Detail())
	}
}
