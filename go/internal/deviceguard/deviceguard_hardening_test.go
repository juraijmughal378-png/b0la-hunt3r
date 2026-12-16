package deviceguard

import (
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardAnalyze(url, body string) []Entry {
	return Analyze([]models.Exchange{page(url, body)})
}

// Quoted/commented/prose code and lookalike identifiers
// never run; a bare member reference is not a request.
func TestHardeningQuotedAndCommentedCodeInert(t *testing.T) {
	bodies := []string{
		`<!-- <script>navigator.bluetooth.requestDevice({})</script> -->`,
		`<script>// navigator.usb.requestDevice({})
var s = "navigator.geolocation.getCurrentPosition(f)";</script>`,
		`<p>navigator.bluetooth.requestDevice({})</p>`,
		`<script type="application/json">navigator.bluetooth.requestDevice({})</script>`,
		`<script>$navigator.bluetooth.requestDevice({}); navigator.bluetooth.requestDeviceX({});</script>`,
		`<script>var f = navigator.bluetooth.requestDevice;</script>`,
	}
	for _, body := range bodies {
		if entries := hardAnalyze("http://app.example.test/x", body); len(entries) != 0 {
			t.Fatalf("%q: entries = %+v, want none", body, entries)
		}
	}
}

// Bracket access, optional chaining, escaped identifiers,
// watchPosition (the other geolocation position read) and
// inline handlers are the same powerful-API calls.
func TestHardeningBracketOptionalEscapedForms(t *testing.T) {
	body := `<script>` +
		`navigator['bluetooth']['requestDevice']({});` +
		`navigator.geolocation?.watchPosition(f);` +
		`navigator.geo\u006cocation.getCurrentPosition(f);` +
		`navigator?.mediaDevices.getUserMedia({video:true});` +
		`</script><button onclick="navigator.usb.requestDevice({})">u</button>`
	entries := hardAnalyze("https://app.example.test/x", body)
	if len(entries) != 1 || entries[0].Verdict != VerdictPowerfulAPI || entries[0].Hits != 5 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "bluetooth:requestDevice,geolocation:getCurrentPosition," +
		"geolocation:watchPosition,mediaDevices:getUserMedia,usb:requestDevice"
	if got := strings.Join(entries[0].Shapes, ","); got != want {
		t.Fatalf("shapes = %s, want %s", got, want)
	}
}

// Browsers treat the whole 127/8 range, *.localhost and a
// trailing-dot localhost as secure contexts over http;
// lookalike hosts stay loud.
func TestHardeningLoopbackMatrix(t *testing.T) {
	quiet := []string{
		"http://127.0.0.2/x", "http://127.63.0.9/x",
		"http://localhost./x", "http://app.localhost./x",
		"http://[0:0:0:0:0:0:0:1]/x",
	}
	for _, u := range quiet {
		entries := hardAnalyze(u, `<script>navigator.bluetooth.requestDevice({})</script>`)
		if len(entries) != 1 || entries[0].Loud {
			t.Fatalf("%s entries = %+v, want quiet", u, entries)
		}
	}
	loud := []string{
		"http://128.0.0.1/x", "http://localhost.example.test/x",
		"http://notlocalhost/x", "http://127.0.0.1.example.test/x",
	}
	for _, u := range loud {
		entries := hardAnalyze(u, `<script>navigator.bluetooth.requestDevice({})</script>`)
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("%s entries = %+v, want loud", u, entries)
		}
	}
}

// NBSP separates JS tokens; case is significant; huge
// bodies aggregate exact hits.
func TestHardeningUnicodeBoundaryHuge(t *testing.T) {
	body := "<script>navigator\u00a0.\u00a0serial\u00a0.\u00a0requestPort();</script>"
	entries := hardAnalyze("https://app.example.test/x", body)
	if len(entries) != 1 || entries[0].Hits != 1 {
		t.Fatalf("nbsp entries = %+v", entries)
	}
	if entries := hardAnalyze("https://app.example.test/x",
		`<script>Navigator.Bluetooth.RequestDevice({});</script>`); len(entries) != 0 {
		t.Fatalf("case entries = %+v", entries)
	}
	huge := "<script>" + strings.Repeat("var x=1;", 20000) +
		strings.Repeat("navigator.hid.requestDevice({});", 40) + "</script>"
	entries = hardAnalyze("http://app.example.test/x", huge)
	if len(entries) != 1 || entries[0].Hits != 40 || !entries[0].Loud {
		t.Fatalf("huge entries = %+v", entries)
	}
}

// Template interpolations are real code; regex/division
// do not swallow calls; unterminated constructs end.
func TestHardeningLexerEdges(t *testing.T) {
	body := "<script>" +
		"var s = `${navigator.bluetooth.requestDevice({})}`;" +
		`var r = /a\/b[c/]d/; var q = x / 2;` +
		"navigator.usb.requestDevice?.({});" +
		`navigator.hid['request\u0044evice']({});` +
		"</script>"
	entries := hardAnalyze("https://app.example.test/x", body)
	if len(entries) != 1 || entries[0].Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, body := range []string{
		`<script>/* unterminated navigator.bluetooth.requestDevice({})`,
		"<script>var t = `unterminated ${navigator.bluetooth.requestDevice({})",
		`<!-- unterminated <script>navigator.bluetooth.requestDevice({})</script>`,
	} {
		_ = hardAnalyze("https://app.example.test/x", body)
	}
	entries = hardAnalyze("https://app.example.test/x",
		`<script type="text/javascript;version=1">navigator.serial.requestPort()</script>`)
	if len(entries) != 1 || entries[0].Hits != 1 {
		t.Fatalf("typed script entries = %+v", entries)
	}
}

// Escape soup in literals and concurrent Analyze calls:
// the lexer decodes every escape form without inventing
// calls, and shared regex state is race-free.
func TestHardeningEscapeSoupAndConcurrent(t *testing.T) {
	body := `<script>var a='x\ny\tz\rw\bv\fu\0s';` +
		"var b='line\\\ncontinuation';" +
		`var c="\x41Bé"; var d='it\'s';` +
		"navigator.bluetooth.requestDevice({});</script>"
	entries := hardAnalyze("https://app.example.test/x", body)
	if len(entries) != 1 || entries[0].Verdict != VerdictPowerfulAPI {
		t.Fatalf("escape soup entries = %+v", entries)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = hardAnalyze("https://app.example.test/x", body)
			}
		}()
	}
	wg.Wait()
}
