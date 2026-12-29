package mediaguard

import (
	"html"
	"testing"
)

// 2026-12-29 third pass (named frames, deeper): media
// in a srcdoc nested past the old depth bound, and
// media in a declarative shadow root (a nested tree a
// browser renders like a frame document, including a
// srcdoc inside it and it inside a srcdoc), loads like
// top-level media. A plain template, an invalid
// shadowrootmode, a shadow template with no valid host,
// and same-origin https in deep srcdoc stay quiet.
func TestReview20261229cLive(t *testing.T) {
	if got := review20261229Verdicts(`<video src="http://media.example.test/v.mp4"></video>`); got[VerdictHTTPMediaSource] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	deep := `<video src="http://media.example.test/v.mp4"></video>`
	for i := 0; i < 6; i++ {
		deep = `<iframe name="f" srcdoc="` + html.EscapeString(deep) + `"></iframe>`
	}
	if got := review20261229Verdicts(deep); got[VerdictHTTPMediaSource] != 1 {
		t.Errorf("deep srcdoc missed: %v", got)
	}
	for name, body := range map[string]string{
		"shadow open":        `<div><template shadowrootmode="open"><video src="http://media.example.test/v.mp4"></video></template></div>`,
		"shadow closed":      `<section><template shadowrootmode="closed"><audio src="http://media.example.test/a.mp3"></audio></template></section>`,
		"shadow custom host": `<my-player><template shadowrootmode="open"><video src="http://media.example.test/v.mp4"></video></template></my-player>`,
		"srcdoc in shadow":   `<div><template shadowrootmode="open"><iframe name="f" srcdoc="<video src='http://media.example.test/v.mp4'></video>"></iframe></template></div>`,
		"shadow in srcdoc":   `<iframe name="f" srcdoc="<div><template shadowrootmode='open'><video src='http://media.example.test/v.mp4'></video></template></div>"></iframe>`,
		"nested shadow":      `<div><template shadowrootmode="open"><span><template shadowrootmode="open"><video src="http://media.example.test/v.mp4"></video></template></span></template></div>`,
	} {
		if got := review20261229Verdicts(body); got[VerdictHTTPMediaSource] != 1 {
			t.Errorf("%s missed: %v", name, got)
		}
	}
	if got := review20261229Verdicts(`<div><template shadowrootmode="open"><video src="http://media.example.test/v.mp4"></video></template></div><div><template shadowrootmode="open"><video src="http://media.example.test/v.mp4"></video></template></div>`); got[VerdictHTTPMediaSource] != 2 {
		t.Errorf("sibling shadow hosts missed: %v", got)
	}
	if got := review20261229Verdicts(`<div><template shadowrootmode="open"><video autoplay src="/v.mp4"></video></template></div>`); got[VerdictAutoplayWithSound] != 1 {
		t.Errorf("shadow autoplay missed: %v", got)
	}
}

func TestReview20261229cInert(t *testing.T) {
	deep := `<video src="https://app.example.test/v.mp4"></video>`
	for i := 0; i < 6; i++ {
		deep = `<iframe name="f" srcdoc="` + html.EscapeString(deep) + `"></iframe>`
	}
	for name, body := range map[string]string{
		"deep https srcdoc":   deep,
		"plain template":      `<div><template><video src="http://media.example.test/v.mp4"></video></template></div>`,
		"bad shadow mode":     `<div><template shadowrootmode="banana"><video src="http://media.example.test/v.mp4"></video></template></div>`,
		"shadow no host":      `<template shadowrootmode="open"><video src="http://media.example.test/v.mp4"></video></template>`,
		"shadow invalid host": `<video><template shadowrootmode="open"><source src="http://media.example.test/v.mp4"></template></video>`,
		"template in shadow":  `<div><template shadowrootmode="open"><template><video src="http://media.example.test/v.mp4"></video></template></template></div>`,
		"second shadow root":  `<div><template shadowrootmode="open"><p>x</p></template><template shadowrootmode="open"><video src="http://media.example.test/v.mp4"></video></template></div>`,
	} {
		if got := review20261229Verdicts(body); len(got) != 0 {
			t.Errorf("%s control flagged: %v", name, got)
		}
	}
}
