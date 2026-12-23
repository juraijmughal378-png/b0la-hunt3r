package signals

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 4–6 inventories must never echo planted secrets
// from URLs or bodies into the roll-up.
func TestWave456NeverLeaksPlantedToken(t *testing.T) {
	token := strings.Join([]string{"PLAN", "TEDS", "ECRE", "T123", "45"}, "")
	body := `<script>navigator.usb.requestDevice({});` +
		`navigator.geolocation.getCurrentPosition(f);` +
		`navigator.requestMIDIAccess({sysex:true});` +
		`var t='` + token + `'</script>`
	exchanges := []models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:          "http://app.example.test/x?token=" + token,
		ResponseBody: body,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"},
		},
	}}
	for _, s := range Collect(exchanges, nil) {
		if strings.Contains(s.Detail, token) ||
			strings.Contains(s.Subject, token) ||
			strings.Contains(s.Verdict, token) {
			t.Errorf("planted token leaked in %+v", s)
		}
	}
}
