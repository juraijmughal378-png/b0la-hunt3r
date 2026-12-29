package mediaguard

import "testing"

// 2026-12-29 second pass (named frames): media in an
// iframe srcdoc nested document loads like top-level
// media, including the entity-escaped spelling and a
// srcdoc inside a srcdoc. Template/comment/foreign
// srcdoc, an external iframe src, and same-origin https
// srcdoc media stay quiet.
func TestReview20261229bSrcdocLive(t *testing.T) {
	if got := review20261229Verdicts(`<video src="http://media.example.test/v.mp4"></video>`); got[VerdictHTTPMediaSource] != 1 {
		t.Fatalf("positive control: %v", got)
	}
	for name, body := range map[string]string{
		"named srcdoc":  `<iframe name="foo" srcdoc="<video src='http://media.example.test/v.mp4'></video>"></iframe>`,
		"entity srcdoc": `<iframe srcdoc="&lt;video src=&quot;http://media.example.test/v.mp4&quot;&gt;&lt;/video&gt;"></iframe>`,
		"nested srcdoc": `<iframe srcdoc="<iframe srcdoc='<video src=http://media.example.test/v.mp4></video>'></iframe>"></iframe>`,
		"srcdoc audio":  `<iframe srcdoc="<audio src='http://media.example.test/a.mp3'></audio>"></iframe>`,
	} {
		if got := review20261229Verdicts(body); got[VerdictHTTPMediaSource] != 1 {
			t.Errorf("%s missed: %v", name, got)
		}
	}
	if got := review20261229Verdicts(`<iframe srcdoc="<track src='http://media.example.test/c.vtt'>"></iframe>`); got[VerdictHTTPTrack] != 1 {
		t.Errorf("srcdoc track missed: %v", got)
	}
	if got := review20261229Verdicts(`<iframe srcdoc="<video autoplay src='/v.mp4'></video>"></iframe>`); got[VerdictAutoplayWithSound] != 1 {
		t.Errorf("srcdoc autoplay missed: %v", got)
	}
}

func TestReview20261229bSrcdocInert(t *testing.T) {
	for name, body := range map[string]string{
		"template srcdoc": `<template><iframe srcdoc="<video src='http://media.example.test/v.mp4'></video>"></iframe></template>`,
		"comment srcdoc":  `<!-- <iframe srcdoc="<video src='http://media.example.test/v.mp4'></video>"></iframe> -->`,
		"svg srcdoc":      `<svg><iframe srcdoc="<video src='http://media.example.test/v.mp4'></video>"></iframe></svg>`,
		"external src":    `<iframe name="foo" src="http://media.example.test/v.mp4"></iframe>`,
		"https srcdoc":    `<iframe srcdoc="<video src='https://app.example.test/v.mp4'></video>"></iframe>`,
		"text srcdoc":     `<iframe srcdoc="<p>hello</p>"></iframe>`,
	} {
		if got := review20261229Verdicts(body); len(got) != 0 {
			t.Errorf("%s control flagged: %v", name, got)
		}
	}
}
