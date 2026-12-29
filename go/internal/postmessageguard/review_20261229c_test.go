package postmessageguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass: a listener inside an iframe
// srcdoc document runs in that nested same-origin
// document (unless sandboxed without allow-scripts,
// first duplicate sandbox attribute wins); srcdoc on
// other elements and a script after a frameset run
// nothing.
func TestReview20261229cSrcdocListener(t *testing.T) {
	inner := `<script>window.addEventListener('message',e=>act(e.data))</script>`
	for _, body := range []string{
		`<iframe srcdoc="` + inner + `"></iframe>`,
		`<iframe sandbox="allow-scripts" srcdoc="` + inner + `"></iframe>`,
		`<iframe sandbox="allow-scripts" sandbox="" srcdoc="` + inner + `"></iframe>`,
		`<iframe srcdoc="<iframe srcdoc='<script>window.addEventListener(&quot;message&quot;,e=>act(e.data))</script>'></iframe>"></iframe>`,
		`<iframe srcdoc="<body onmessage='act(event.data)'>"></iframe>`,
		`<frameset>` + inner + `</frameset>`,
		inner,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if e, ok := verdicts(entries)[VerdictListenerNoOriginCheck]; !ok || !e.Loud {
			t.Errorf("live listener %q: %+v", body, entries)
		}
	}
	for _, body := range []string{
		`<iframe sandbox srcdoc="` + inner + `"></iframe>`,
		`<iframe sandbox="" sandbox="allow-scripts" srcdoc="` + inner + `"></iframe>`,
		`<div srcdoc="` + inner + `"></div>`,
		`<frameset></frameset>` + inner,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Errorf("inert %q judged: %+v", body, entries)
		}
	}
}
