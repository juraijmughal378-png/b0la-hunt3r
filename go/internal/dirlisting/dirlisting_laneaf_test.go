package dirlisting

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AF (2026-12-23): inert nested content inside a
// heading/link, literal title RCDATA, file-link shape,
// identity-label redaction.

func laneAFEx(body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/files/", Status: 200,
		ResponseBody: body,
	}
}

func TestLaneAFInertNestedHeadingText(t *testing.T) {
	for name, body := range map[string]string{
		"h1 script":   `<h1><script>Index of /files</script></h1>`,
		"h1 style":    `<h1><style>Index of /files</style></h1>`,
		"h1 textarea": `<h1><textarea>Index of /files</textarea></h1>`,
		"h1 template": `<h1><template>Index of /files</template></h1>`,
		"h1 comment":  `<h1><!--x>Index of /files</h1>`,
		"h2 script":   `<h2><script>Index of /files</script></h2>`,
		"title tags":  `<title><b>Index of /files</title>`,
		"a template":  `<a href="../"><template>Parent Directory</template></a><a href="a">a</a><a href="b">b</a>`,
		"a script":    `<a href="../"><script>Parent Directory</script></a><a href="a">a</a><a href="b">b</a>`,
	} {
		if entries := Analyze([]models.Exchange{laneAFEx(body)}); len(entries) != 0 {
			t.Errorf("%s: inert text flagged: %+v", name, entries)
		}
	}
	// Real nested markup still reads as the heading/link.
	for name, body := range map[string]string{
		"h1 span": `<h1><span>Index of</span> /files</h1>`,
		"a span":  `<a href="../"><span>Parent Directory</span></a><a href="a">a</a><a href="b">b</a>`,
		"title":   `<title>Index of /files</title>`,
	} {
		if entries := Analyze([]models.Exchange{laneAFEx(body)}); len(entries) != 1 {
			t.Errorf("%s: real heading missed: %+v", name, entries)
		}
	}
}

func TestLaneAFParentNeedsDistinctFileLinks(t *testing.T) {
	for name, body := range map[string]string{
		"fragment+js": `<a href="../">Parent Directory</a><a href="#top">top</a><a href="javascript:x()">x</a>`,
		"duplicates":  `<a href="../">Parent Directory</a><a href="../">up</a><a href="../">up again</a>`,
		"one file":    `<a href="../">Parent Directory</a><a href="a.zip">a.zip</a><a href="#top">top</a>`,
		"same file":   `<a href="../">Parent Directory</a><a href="a.zip">a.zip</a><a href="a.zip">a.zip</a>`,
	} {
		if entries := Analyze([]models.Exchange{laneAFEx(body)}); len(entries) != 0 {
			t.Errorf("%s: navigation flagged as listing: %+v", name, entries)
		}
	}
	body := `<a href="../">Parent Directory</a><a href="a.zip">a.zip</a><a href="b.zip">b.zip</a>`
	entries := Analyze([]models.Exchange{laneAFEx(body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictParentLink {
		t.Fatalf("distinct file links missed: %+v", entries)
	}
}

func TestLaneAFIdentityLabelRedaction(t *testing.T) {
	secret := "s" + "k-live-EXAMPLESECRETVALUE0123456789"
	for _, label := range []string{secret, "victim@example.test", strings.Repeat("b", 500)} {
		ex := laneAFEx(`<title>Index of /files</title>`)
		ex.IdentityLabel = label
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 {
			t.Fatalf("label %q: %+v", label, entries)
		}
		joined := strings.Join(entries[0].Identities, ",")
		if strings.Contains(joined, secret) || strings.Contains(entries[0].Detail(), secret) ||
			strings.Contains(joined, "victim@example.test") {
			t.Fatalf("identity leaked: %v", entries[0].Identities)
		}
		for _, id := range entries[0].Identities {
			if len([]rune(id)) > 140 {
				t.Fatalf("identity unbounded: %d runes", len([]rune(id)))
			}
		}
	}
}
