package chainleak

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Q2 2026-12-29: an identifier inside an XML comment or
// processing instruction was never disclosed — a parser
// discards both — so it must not manufacture a served
// chained-disclosure entry when another identity later
// uses that value. The same shapes as real markup still
// disclose (positive controls), including CDATA text.
func TestQ2XMLCommentAndPINotDisclosure(t *testing.T) {
	run := func(resp string) []Entry {
		return Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: "http://lab/orders", Status: 200, ResponseBody: resp},
			{IdentityLabel: "bob", Method: "GET", URL: "http://lab/orders/123456", Status: 200, ResponseBody: "{}"},
		})
	}
	for name, resp := range map[string]string{
		"comment element":   `<orders><!-- <order_id>123456</order_id> --></orders>`,
		"comment attribute": `<orders><!-- <order order_id="123456"/> --></orders>`,
		"unterminated":      `<orders><!-- <order_id>123456</order_id></orders>`,
		"processing instr":  `<orders><?pi <order_id>123456</order_id> ?></orders>`,
	} {
		if entries := run(resp); len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none (comment/PI is not disclosure)", name, entries)
		}
	}
	for name, resp := range map[string]string{
		"real element": `<orders><!-- note --><order_id>123456</order_id></orders>`,
		"cdata":        `<orders><order_id><![CDATA[123456]]></order_id></orders>`,
		"real attr":    `<orders><order order_id="123456"/></orders>`,
	} {
		entries := run(resp)
		if len(entries) != 1 || entries[0].Verdict != VerdictServed {
			t.Errorf("%s: entries = %+v, want one served chain", name, entries)
		}
	}
}
