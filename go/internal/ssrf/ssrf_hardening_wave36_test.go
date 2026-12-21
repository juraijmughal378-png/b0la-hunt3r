package ssrf

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 36 (reviewer second pass): XML/plain/top-level
// bodies, unicode and underscore hosts, intranet suffixes,
// method forging, percent-encoded endpoint hosts, backslash
// endpoint paths, space-spelled and compound param names.

func TestWave36XMLAndNamelessBodies(t *testing.T) {
	for name, body := range map[string]string{
		"xml element":   `<req><url>http://169.254.169.254/latest/</url></req>`,
		"xml attribute": `<req endpoint="http://169.254.169.254/latest/"/>`,
		"xml cdata":     `<req><callback><![CDATA[http://169.254.169.254/x]]></callback></req>`,
		"xml namespace": `<x:req xmlns:x="urn:t"><x:url>http://169.254.169.254/</x:url></x:req>`,
		"json array":    `["http://169.254.169.254/"]`,
		"json string":   `"http://169.254.169.254/"`,
		"plain url":     `http://169.254.169.254/latest/`,
	} {
		entries := Analyze([]models.Exchange{
			exchange("alice", "POST", "https://app.example.com/import", 200, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictMetadataEndpointReferenced {
			t.Errorf("%s missed: %+v", name, entries)
		}
	}
	// Prose, non-URL XML and namespace declarations stay
	// ignored.
	for _, body := range []string{
		"see the docs for details",
		`<req><name>alice</name><count>3</count></req>`,
		`<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><name>alice</name></soap:Body></soap:Envelope>`,
	} {
		if entries := Analyze([]models.Exchange{
			exchange("alice", "POST", "https://app.example.com/import", 200, body),
		}); len(entries) != 0 {
			t.Errorf("body %q minted entries: %+v", body, entries)
		}
	}
}

func TestWave36UnicodeUnderscoreAndIntranetHosts(t *testing.T) {
	for value, want := range map[string]string{
		"http://münchen.example/":       VerdictURLParamServed,
		"http://_internal.example.com/": VerdictURLParamServed,
		"http://printer.lan/":           VerdictInternalHostReferenced,
		"http://db.corp/":               VerdictInternalHostReferenced,
		"http://db.intranet/":           VerdictInternalHostReferenced,
		"http://db.service.consul/":     VerdictInternalHostReferenced,
		"http://printer.lan.example/":   VerdictURLParamServed,
		"http://notcorp.example/":       VerdictURLParamServed,
		"http://-bad.example/":          "",
		"http://bad-.example/":          "",
	} {
		if got := hardeningVerdict(t, value, 200); got != want {
			t.Errorf("%s verdict = %q, want %q", value, got, want)
		}
	}
}

func TestWave36MethodNotForged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("alice", "GET POST", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "G ET", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET,POST", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
	})
	// GET (twice, grouped) and G; never GETPOST.
	if len(entries) != 2 {
		t.Fatalf("method forging: %+v", entries)
	}
	for _, e := range entries {
		if e.Method == "GETPOST" {
			t.Fatalf("forged method: %+v", entries)
		}
	}
}

func TestWave36PercentHostEndpointAndBackslashPath(t *testing.T) {
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange("alice", "POST", "https://%61pp.example.com/import", 200,
			`{"url":"http://169.254.169.254/"}`),
	}))
	if entry.Endpoint != "https://app.example.com/import" ||
		entry.Verdict != VerdictMetadataEndpointReferenced {
		t.Fatalf("percent-host endpoint dropped/mangled: %+v", entry)
	}
	entries := Analyze([]models.Exchange{
		exchange("alice", "GET", `https://app.example.com/files\42?url=http://127.0.0.1/`, 200, ""),
		exchange("alice", "GET", "https://app.example.com/files/42?url=http://127.0.0.1/", 200, ""),
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		entries[0].Endpoint != "https://app.example.com/files/{id}" {
		t.Fatalf("backslash path not grouped: %+v", entries)
	}
}

func TestWave36SpaceAndCompoundParamNames(t *testing.T) {
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/import", 200,
			`{"image url":"127.0.0.1"}`),
	}))
	if entry.Param != "image_url" || entry.Verdict != VerdictInternalHostReferenced {
		t.Fatalf("space param name: %+v", entry)
	}
	for _, body := range []string{
		`{"urlValue":"127.0.0.1"}`,
		`{"callbackAddress":"127.0.0.1"}`,
		`{"targetAddress":"10.0.0.5"}`,
	} {
		if entries := Analyze([]models.Exchange{
			exchange("alice", "POST", "https://app.example.com/import", 200, body),
		}); len(entries) != 1 || entries[0].Verdict != VerdictInternalHostReferenced {
			t.Errorf("%s missed: %+v", body, entries)
		}
	}
}
