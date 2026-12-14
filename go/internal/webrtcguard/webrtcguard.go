// Package webrtcguard inventories WebRTC shapes in
// recorded HTML/JS bodies: RTCPeerConnection use,
// iceServers STUN/TURN entries, TURN credentials
// embedded in client script, and cleartext (http/ws)
// signalling URLs.
//
// Why it matters: a TURN credential shipped in
// JavaScript is a credential every visitor owns — TURN
// relays are bandwidth, and stolen relay credentials
// are abused to proxy traffic at the owner's expense.
// Cleartext signalling exposes the session setup (SDP,
// ICE candidates with local addresses) to the network
// and lets an attacker rewrite it. STUN servers and
// peer connections themselves are normal WebRTC
// plumbing, inventoried quietly so the surface — and
// which third parties see connection metadata — is
// visible.
//
// Verdicts:
//   - webrtcguard_turn_credentials (loud): a turn:/turns:
//     entry with a credential field beside it in the
//     same script window.
//   - webrtcguard_cleartext_signaling (loud): an http://
//     or ws:// URL whose path or nearby context is
//     signalling-shaped.
//   - webrtcguard_stun_server (quiet): a stun: entry,
//     recorded as same/cross-origin by host category.
//   - webrtcguard_turn_server (quiet): a turn:/turns:
//     entry with no credential field beside it.
//   - webrtcguard_peer_connection (quiet):
//     RTCPeerConnection construction.
//
// Shape categories only: server hosts, usernames,
// credential values and signalling URLs are never
// recorded. Signals, not findings: TURN credentials may
// be short-lived and scoped by design, and the
// credential field beside a TURN entry may belong to a
// neighbouring object — a human confirms.
package webrtcguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictTURNCredentials    = "webrtcguard_turn_credentials"
	VerdictCleartextSignaling = "webrtcguard_cleartext_signaling"
	VerdictSTUNServer         = "webrtcguard_stun_server"
	VerdictTURNServer         = "webrtcguard_turn_server"
	VerdictPeerConnection     = "webrtcguard_peer_connection"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated webrtcguard signal. Shapes carries
// category shapes only — never values, hosts or URLs.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Shapes     []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictTURNCredentials:
		return fmt.Sprintf("%s %s embeds TURN relay credentials in client script (%s) — every visitor owns them and relay bandwidth can be abused at the owner's expense; signal only: they may be short-lived and scoped; fix if confirmed: issue ephemeral TURN credentials per session from the server; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCleartextSignaling:
		return fmt.Sprintf("%s %s uses a cleartext signalling URL (%s) — session setup and ICE candidates are exposed and rewritable in transit; signal only: it may be a local/dev endpoint; fix if confirmed: signal over https/wss; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSTUNServer:
		return fmt.Sprintf("%s %s configures a STUN server (%s) — the operator sees connection metadata; inventoried beside the TURN shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictTURNServer:
		return fmt.Sprintf("%s %s configures a TURN relay (%s) with no credential field beside it in the same script window; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s constructs an RTCPeerConnection (%s) — WebRTC surface inventoried beside its ICE/signalling shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories WebRTC shapes in served HTML/JS responses, loud first, then
// method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		lower := strings.ToLower(body)
		if !(strings.Contains(lower, "rtcpeerconnection") || strings.Contains(lower, "stun:") ||
			strings.Contains(lower, "turn:") || strings.Contains(lower, "turns:") ||
			strings.Contains(lower, "signal")) {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
			method := strings.ToUpper(strings.TrimSpace(ex.Method))
			key := strings.Join([]string{method, template, verdict}, "\x00")
			g, ok := groups[key]
			if !ok {
				g = &agg{
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
					shapes:     map[string]bool{},
				}
				groups[key] = g
			}
			g.entry.Hits++
			g.identities[ex.IdentityLabel] = true
			g.statuses[ex.Status] = true
			if shape != "" {
				g.shapes[shape] = true
			}
		}
		scan(body, page, add)
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

var (
	peerConnectionRe = regexp.MustCompile(`\bRTCPeerConnection\s*\(`)
	iceServerRe      = regexp.MustCompile(`(?i)\b(stun|turns|turn):([A-Za-z0-9.\-]+)(?::[0-9]+)?`)
	credentialRe     = regexp.MustCompile(`(?i)\bcredentials?\s*:`)
	cleartextURLRe   = regexp.MustCompile("(?i)[\"'`](http|ws)://([^\"'`\\s]{1,300})[\"'`]")
)

// maxCredentialWindow bounds the script window around a
// TURN entry inspected for a credential field.
const maxCredentialWindow = 256

// scan inventories one body. add records one hit.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	for range peerConnectionRe.FindAllString(body, -1) {
		add(VerdictPeerConnection, false, "rtc:peer-connection")
	}
	for _, m := range iceServerRe.FindAllStringSubmatchIndex(body, -1) {
		kind := strings.ToLower(body[m[2]:m[3]])
		host := body[m[4]:m[5]]
		if kind == "stun" {
			shape := "stun:cross-origin"
			if strings.EqualFold(host, page.Hostname()) {
				shape = "stun:same-origin"
			}
			add(VerdictSTUNServer, false, shape)
			continue
		}
		start := m[0] - maxCredentialWindow
		if start < 0 {
			start = 0
		}
		end := m[1] + maxCredentialWindow
		if end > len(body) {
			end = len(body)
		}
		if credentialRe.MatchString(body[start:end]) {
			add(VerdictTURNCredentials, true, kind+":with-credentials")
		} else {
			add(VerdictTURNServer, false, kind+":no-credentials")
		}
	}
	for _, m := range cleartextURLRe.FindAllStringSubmatchIndex(body, -1) {
		scheme := strings.ToLower(body[m[2]:m[3]])
		rest := strings.ToLower(body[m[4]:m[5]])
		if signalingShaped(rest) || signalingContext(body, m[0]) {
			add(VerdictCleartextSignaling, true, "signaling:"+scheme+"-url")
		}
	}
}

// signalingShaped reports whether the URL remainder
// (host/path, classification only) looks like a
// signalling endpoint.
func signalingShaped(rest string) bool {
	for _, hint := range []string{"signal", "socket", "rtc", "peer"} {
		if strings.Contains(rest, hint) {
			return true
		}
	}
	return false
}

// signalingContext reports whether the script just
// before a cleartext URL names it as signalling.
func signalingContext(body string, at int) bool {
	start := at - maxCredentialWindow
	if start < 0 {
		start = 0
	}
	context := body[start:at]
	if i := strings.LastIndex(context, ";"); i >= 0 {
		context = context[i+1:]
	}
	context = strings.ToLower(context)
	for _, hint := range []string{"signal", "socket", "websocket",
		"peerconnection"} {
		if strings.Contains(context, hint) {
			return true
		}
	}
	return false
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isIDShaped(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
