package speculationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const review20261228Rules = `<script type="speculationrules">` +
	`{"prerender":[{"urls":["https://evil.example.test/"]}]}</script>`

// Review 2026-12-28: a CDATA section inside foreign
// (svg/math) content is character data — markup spelled
// inside it (a fake </svg>, a breakout <div>) must not pop
// the scanner out of foreign content and turn the SVG
// script after it into a judged HTML speculation-rules
// script.
func TestReview20261228ForeignCDATADoesNotBreakOut(t *testing.T) {
	body := `<svg><![CDATA[</svg><div>]]>` + review20261228Rules + `</svg>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", body),
	})
	if len(entries) != 0 {
		t.Fatalf("CDATA breakout fabricated entries: %+v", entries)
	}
}

// Positive controls: the same rules script after the real
// </svg> is judged loud, and a CDATA spelling in HTML
// content stays a bogus comment that does not swallow the
// script after it.
func TestReview20261228ForeignCDATAControls(t *testing.T) {
	after := `<svg><![CDATA[</svg>]]></svg>` + review20261228Rules
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/home", after),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginPrerender ||
		!entries[0].Loud {
		t.Fatalf("script after </svg> not judged: %+v", entries)
	}

	htmlCDATA := `<![CDATA[x]]>` + review20261228Rules
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/home", htmlCDATA),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginPrerender {
		t.Fatalf("HTML-content CDATA swallowed script: %+v", entries)
	}
}
