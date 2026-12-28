// Package signals is the unified signal roll-up over every
// recordings-side inventory module: the integration build
// of 2026-12-08, chosen by the assistant when the user
// delegated the steering ("okai wo karo jo tom chata ho").
//
// B0LA-HUNT3R now carries a shelf of single-axis inventory
// modules — actionlevel, versiondrift, adminpath, fieldvis,
// tenantid, redirect, enumeration, errorleak, methodmix,
// existoracle, grants, secondpath, xloc, plus the
// spec-side shadow and bulk. Each answers one question well
// and prints its own report. An operator triaging a target
// should not have to run fifteen commands and merge the
// output by eye: this package runs them all over the same
// recordings and rolls the non-quiet verdicts into one
// list, loudest first.
//
// A signal is loud when its verdict is the module's
// strongest shape — the one that most deserves a Week 3
// probe: a cross-identity write that succeeded, a
// privileged route with no refusal, an external redirect
// followed by a 3xx, a grant outliving revocation. Lesser
// verdicts (inconclusive, client-supplied, spread) are
// included but ranked below. Quiet verdicts — refused,
// uniform, generic, checked — are omitted: the roll-up is
// a triage list, not a transcript. Each module's own
// command still prints its full inventory.
//
// Signals are signals, not findings — the standing rule of
// every module rolled up here. The roll-up adds no new
// evidence and confirms nothing; it orders the questions
// the Week 3 replay engine and Week 4 oracle will answer.
// Detail lines are each module's own, carried verbatim
// apart from control/format characters (see
// cleanSignalField), which no module may smuggle into a
// line-oriented roll-up.
//
// Guardrails: pure and offline, recorded exchanges (and an
// optional parsed spec for shadow/bulk) only, no network
// I/O, inputs never mutated.
package signals

import (
	"fmt"
	"html"
	"net/url"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/actionlevel"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/adminpath"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/amplify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/apicost"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/apikeyleak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/audioguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/autocompleteguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/basetag"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/batteryguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/beaconguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bizflow"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bluetoothguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/broadcastguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bulk"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cachedeception"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cachepoison"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cachestorageguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/captchaguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/chainleak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/charsetguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/clipboardguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/contactsguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/contenttypeguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cookieprefix"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/corspreflight"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/credentialguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cspguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cspreportguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/csrfguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/csvguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/debugpath"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/deserial"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/deviceguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/dirlisting"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/displaymediaguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/documentdomain"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/domsink"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/downloadguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/enumeration"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/errorleak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/eventhandler"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/eventsourceguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/existoracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/fetchguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/fieldvis"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/filepickerguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/fontguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/formtransport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/frameguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/gamepadguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/geolocationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/grants"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/grpcguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/headerpolicy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/hidguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/historyguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/hostinject"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/hpp"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/idleguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/iframesandbox"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/importmapguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/indexeddbguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/injectmark"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/isolationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jslib"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonpguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jwtalg"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/keyboardguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/locationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/locksguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/loginform"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/loginthrottle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mediaguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mediarecorderguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/metarefresh"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/methodmix"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/methodoverride"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/midiguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mixedcontent"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/motionguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/nfcguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/notificationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oauth"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/opfsguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/otpguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pageable"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/paramtype"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/passwordpolicy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pathnorm"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/paymentguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/piileak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pingguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pipguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pointerlockguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/postmessageguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/presentationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/protocolhandlerguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/protopollution"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pushguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/raceguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ratelimit"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/rebind"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recovery"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/redirect"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/referrerleak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/relguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/safetypolicy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/samlguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/screenguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/searchfilter"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/secondpath"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sensitivefile"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sensorguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/serialguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/serviceworker"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sessionfix"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/shadow"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/shareguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signedurl"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/smuggleguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/soapguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/speculationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/speechguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sri"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ssrf"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/storageguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/styleguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/svgguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/syncguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/targetblank"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/tenantid"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/trusttypesguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/upload"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/usbguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/versiondrift"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/vibrateguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/wakelockguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webauthnguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webcodecsguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webgpuguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webhook"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webmanifest"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webnnguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webrtcguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/websocket"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webtransportguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/windowopenguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/workerguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/workflow"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/xhrguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/xloc"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/xxe"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/zombieapi"
)

// Signal is one non-quiet verdict from one inventory
// module, normalised for triage.
type Signal struct {
	Module  string
	Verdict string
	Subject string
	Detail  string
	Loud    bool
}

// Collect runs every recordings-side inventory over the
// exchanges and rolls up the non-quiet verdicts, loud
// first, then module, subject, verdict and detail. Exact
// duplicates are collapsed (see the dedupe at the end of
// Collect). When spec is non-nil,
// the spec-side shadow and bulk inventories join the
// roll-up.
func Collect(exchanges []models.Exchange, spec map[string]any) []Signal {
	// Each module roll-up below is registered as an
	// independent task (2026-12-23 stress fix): Collect
	// fans 153 pure, read-only Analyze scans over the
	// same exchanges, and running them sequentially cost
	// ~13s per 10,000 exchanges isolated on this VM class
	// (32.9s under full-suite parallel load, over the 30s
	// stress bound). No single module dominates (top
	// cumulative ~4% in profile) — the cost is breadth, so
	// the tasks run on a bounded worker pool. Each task
	// appends only to its own slot and slots are joined in
	// registration order, so the pre-sort sequence — and
	// therefore the sorted, deduped result — is identical
	// to the sequential roll-up. Small inputs stay
	// sequential to avoid goroutine overhead.
	type addFunc func(module, verdict, subject, detail string, loud bool)
	var tasks []func(add addFunc)
	task := func(fn func(add addFunc)) { tasks = append(tasks, fn) }
	task(func(add addFunc) {
		for _, f := range actionlevel.Analyze(exchanges) {
			switch f.Verdict {
			case actionlevel.VerdictCrossWriteSucceeded:
				add("actionlevel", f.Verdict, f.Template, f.Detail(), true)
			case actionlevel.VerdictCrossWriteInconclusive:
				add("actionlevel", f.Verdict, f.Template, f.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, f := range versiondrift.Analyze(exchanges) {
			if f.Verdict == versiondrift.VerdictAsymmetry {
				add("versiondrift", f.Verdict, f.Template, f.Detail(), true)
			}
		}
	})
	task(func(add addFunc) {
		for _, r := range adminpath.Analyze(exchanges) {
			switch r.Verdict {
			case adminpath.VerdictOpen:
				add("adminpath", r.Verdict, r.Template, r.Detail(), true)
			case adminpath.VerdictInconclusive:
				add("adminpath", r.Verdict, r.Template, r.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, t := range fieldvis.Analyze(exchanges) {
			switch t.Verdict {
			case fieldvis.VerdictSensitive:
				add("fieldvis", t.Verdict, t.Method+" "+t.Template, t.Detail(), true)
			case fieldvis.VerdictDiffers:
				add("fieldvis", t.Verdict, t.Method+" "+t.Template, t.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range tenantid.Analyze(exchanges) {
			switch e.Verdict {
			case tenantid.VerdictVaries:
				add("tenantid", e.Verdict, e.Template+" "+e.Field, e.Detail(), true)
			case tenantid.VerdictClientSupplied:
				add("tenantid", e.Verdict, e.Template+" "+e.Field, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range redirect.Analyze(exchanges) {
			switch e.Verdict {
			case redirect.VerdictExternalObserved:
				add("redirect", e.Verdict, e.Template+" "+e.Param, e.Detail(), true)
			case redirect.VerdictExternalSent:
				add("redirect", e.Verdict, e.Template+" "+e.Param, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range enumeration.Analyze(exchanges) {
			switch e.Verdict {
			case enumeration.VerdictWalk:
				add("enumeration", e.Verdict, e.Identity+" "+e.Family, e.Detail(), true)
			case enumeration.VerdictSpread:
				add("enumeration", e.Verdict, e.Identity+" "+e.Family, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range errorleak.Analyze(exchanges) {
			if e.Verdict == errorleak.VerdictLeak {
				add("errorleak", e.Verdict, e.Template, e.Detail(), true)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range methodmix.Analyze(exchanges) {
			switch e.Verdict {
			case methodmix.VerdictAsymmetry:
				add("methodmix", e.Verdict, e.Template, e.Detail(), true)
			case methodmix.VerdictOpen:
				add("methodmix", e.Verdict, e.Template, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range chainleak.Analyze(exchanges) {
			switch e.Verdict {
			case chainleak.VerdictServed:
				add("chainleak", e.Verdict, e.Template, e.Detail(), true)
			case chainleak.VerdictInconclusive:
				add("chainleak", e.Verdict, e.Template, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range workflow.Analyze(exchanges) {
			switch e.Verdict {
			case workflow.VerdictCrossServed:
				add("workflow", e.Verdict, e.Template, e.Detail(), true)
			case workflow.VerdictServed:
				add("workflow", e.Verdict, e.Template, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range rebind.Analyze(exchanges) {
			switch e.Verdict {
			case rebind.VerdictCrossServed:
				add("rebind", e.Verdict, e.Method+" "+e.Template+" "+e.Field, e.Detail(), true)
			case rebind.VerdictCrossInconclusive, rebind.VerdictUnknownServed:
				add("rebind", e.Verdict, e.Method+" "+e.Template+" "+e.Field, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, a := range existoracle.Analyze(exchanges) {
			if a.Verdict == existoracle.VerdictStatusSplit || a.Verdict == existoracle.VerdictBodySplit {
				add("existoracle", a.Verdict, a.Method+" "+a.Template, a.Detail(), true)
			}
		}
	})
	task(func(add addFunc) {
		for _, g := range grants.Analyze(exchanges) {
			switch g.Verdict {
			case grants.VerdictOutlivesRevocation:
				add("grants", g.Verdict, g.Endpoint, g.Detail(), true)
			case grants.VerdictUnvalidated:
				add("grants", g.Verdict, g.Endpoint, g.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, f := range secondpath.Analyze(exchanges) {
			if f.Verdict == secondpath.VerdictUnchecked {
				add("secondpath", f.Verdict, f.Primary, f.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range graphql.Analyze(exchanges) {
			switch e.Verdict {
			case graphql.VerdictGlobalIDCrossServed, graphql.VerdictCrossIDServed, graphql.VerdictIntrospectionServed:
				add("graphql", e.Verdict, e.Operation+" "+e.RootField, e.Detail(), true)
			case graphql.VerdictTypeConfusion, graphql.VerdictNodeGlobalIDServed,
				graphql.VerdictGlobalIDServed, graphql.VerdictSensitiveServed, graphql.VerdictMutationMulti:
				add("graphql", e.Verdict, e.Operation+" "+e.RootField, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range safetypolicy.Analyze(exchanges, nil) {
			switch e.Verdict {
			case safetypolicy.VerdictCredentialCrossHost, safetypolicy.VerdictCredentialHeader,
				safetypolicy.VerdictSecretInURL,
				safetypolicy.VerdictRedirectLeavesScope, safetypolicy.VerdictDestructiveWrite:
				add("safetypolicy", e.Verdict, e.Subject, e.Detail(), true)
			case safetypolicy.VerdictScopeEscape, safetypolicy.VerdictUnsafeWrite:
				add("safetypolicy", e.Verdict, e.Subject, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range websocket.Analyze(exchanges) {
			switch e.Verdict {
			case websocket.VerdictPlaintextWS, websocket.VerdictTokenInURL:
				add("websocket", e.Verdict, e.Endpoint, e.Detail(), true)
			case websocket.VerdictCrossIdentityServed:
				add("websocket", e.Verdict, e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range recovery.Analyze(exchanges) {
			switch e.Verdict {
			case recovery.VerdictResetTokenInResponse, recovery.VerdictResetTokenInURL,
				recovery.VerdictEnumerationSplit:
				add("recovery", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			case recovery.VerdictServedCrossIdentity:
				add("recovery", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range upload.Analyze(exchanges) {
			switch e.Verdict {
			case upload.VerdictExecutableUploadServed, upload.VerdictTraversalFilenameServed:
				add("upload", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			case upload.VerdictSVGUploadServed:
				add("upload", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range loginthrottle.Analyze(exchanges) {
			if e.Verdict == loginthrottle.VerdictNoThrottleObserved {
				add("loginthrottle", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range ssrf.Analyze(exchanges) {
			switch e.Verdict {
			case ssrf.VerdictMetadataEndpointReferenced, ssrf.VerdictInternalHostReferenced:
				add("ssrf", e.Verdict, e.Method+" "+e.Endpoint+" "+e.Param, e.Detail(), true)
			case ssrf.VerdictURLParamServed:
				add("ssrf", e.Verdict, e.Method+" "+e.Endpoint+" "+e.Param, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range debugpath.Analyze(exchanges) {
			if e.Verdict == debugpath.VerdictServed {
				add("debugpath", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range xxe.Analyze(exchanges) {
			if e.Verdict == xxe.VerdictExternalEntityServed {
				add("xxe", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range deserial.Analyze(exchanges) {
			if e.Verdict == deserial.VerdictDeserializationMarkerServed {
				add("deserial", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range apikeyleak.Analyze(exchanges) {
			switch e.Verdict {
			case apikeyleak.VerdictCrossIdentityServed, apikeyleak.VerdictPublicExposure,
				apikeyleak.VerdictErrorResponse, apikeyleak.VerdictURLServed:
				add("apikeyleak", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			case apikeyleak.VerdictResponseBody:
				add("apikeyleak", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range corspreflight.Analyze(exchanges) {
			switch e.Verdict {
			case corspreflight.VerdictOriginParamReflected:
				add("corspreflight", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			case corspreflight.VerdictPreflightServedMultiIdentity:
				add("corspreflight", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range sensitivefile.Analyze(exchanges) {
			if e.Verdict == sensitivefile.VerdictServed {
				add("sensitivefile", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range cachedeception.Analyze(exchanges) {
			switch e.Verdict {
			case cachedeception.VerdictPrivateWithStaticSuffixServed:
				add("cachedeception", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			case cachedeception.VerdictStaticSuffixServed:
				add("cachedeception", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range oauth.Analyze(exchanges) {
			switch e.Verdict {
			case oauth.VerdictImplicitFlowServed, oauth.VerdictExternalRedirectURIServed:
				add("oauth", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			case oauth.VerdictPKCEMissingServed:
				add("oauth", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range jwtalg.Analyze(exchanges) {
			switch e.Verdict {
			case jwtalg.VerdictAlgNoneServed, jwtalg.VerdictKidInjectionShapedServed:
				add("jwtalg", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range hostinject.Analyze(exchanges) {
			switch e.Verdict {
			case hostinject.VerdictHostParamServed, hostinject.VerdictUserinfoURLServed:
				add("hostinject", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range protopollution.Analyze(exchanges) {
			if e.Verdict == protopollution.VerdictProtoKeyServed {
				add("protopollution", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range apicost.Analyze(exchanges) {
			switch e.Verdict {
			case apicost.VerdictLargePageServed, apicost.VerdictUnpaginatedListServed,
				apicost.VerdictExpensiveGraphQLServe:
				add("apicost", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			case apicost.VerdictLargeResponseServed, apicost.VerdictRepeatedExpensive:
				add("apicost", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range webhook.Analyze(exchanges) {
			switch e.Verdict {
			case webhook.VerdictMetadataCallback, webhook.VerdictInternalCallback:
				add("webhook", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			case webhook.VerdictCrossIdentityServed, webhook.VerdictUnsignedLookingServe:
				add("webhook", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range signedurl.Analyze(exchanges) {
			switch e.Verdict {
			case signedurl.VerdictLongLived:
				add("signedurl", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			case signedurl.VerdictNoExpiry, signedurl.VerdictExtended:
				add("signedurl", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range zombieapi.Analyze(exchanges) {
			switch e.Verdict {
			case zombieapi.VerdictDeprecatedServed, zombieapi.VerdictOldVersionServed:
				add("zombieapi", e.Verdict, strings.Join(e.Methods, ",")+" "+e.Template, e.Detail(), true)
			case zombieapi.VerdictNonProdHost:
				add("zombieapi", e.Verdict, strings.Join(e.Methods, ",")+" "+e.Template, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range bizflow.Analyze(exchanges) {
			// Host is part of the subject (2026-12-23):
			// bizflow groups per host, and same-template
			// entries from two hosts must not dedupe
			// into one signal here.
			subject := e.Method + " " + e.Flow + " " + e.Template
			if e.Host != "" {
				subject += " @" + e.Host
			}
			switch e.Verdict {
			case bizflow.VerdictClientPriced, bizflow.VerdictNegativeQty, bizflow.VerdictStepSkip:
				add("bizflow", e.Verdict, subject, e.Detail(), true)
			case bizflow.VerdictRepeatedUse:
				add("bizflow", e.Verdict, subject, e.Detail(), bizflow.IsOneTime(e.Flow))
			case bizflow.VerdictDistributedUse:
				add("bizflow", e.Verdict, subject, e.Detail(), bizflow.IsOneTime(e.Flow))
			case bizflow.VerdictSensitiveFlow:
				add("bizflow", e.Verdict, subject, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range pageable.Analyze(exchanges) {
			switch e.Verdict {
			case pageable.VerdictLargePage, pageable.VerdictDeepOffset, pageable.VerdictLargeBody:
				add("pageable", e.Verdict, e.Method+" "+e.Template, e.Detail(), true)
			case pageable.VerdictListUnpaged:
				add("pageable", e.Verdict, e.Method+" "+e.Template, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range piileak.Analyze(exchanges) {
			add("piileak", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range searchfilter.Analyze(exchanges) {
			switch e.Verdict {
			case searchfilter.VerdictDeepFilter, searchfilter.VerdictWildcard:
				add("searchfilter", e.Verdict, e.Method+" "+e.Template, e.Detail(), true)
			case searchfilter.VerdictEndpoint, searchfilter.VerdictSort:
				add("searchfilter", e.Verdict, e.Method+" "+e.Template, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range headerpolicy.Analyze(exchanges) {
			switch e.Verdict {
			case headerpolicy.VerdictPrivatePublicCache, headerpolicy.VerdictPrivateSharedCache,
				headerpolicy.VerdictCORSWildcardCreds, headerpolicy.VerdictCORSNullOriginCreds,
				headerpolicy.VerdictSessionCookieNoSecure,
				headerpolicy.VerdictSessionCookieNoHTTPOnly,
				headerpolicy.VerdictSessionCookieNoneNoSec:
				add("headerpolicy", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
			default:
				// Credentialed external CORS, hardening posture
				// and SameSite shape: real, but ranked below.
				add("headerpolicy", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
			}
		}
	})
	task(func(add addFunc) {
		for _, e := range raceguard.Analyze(exchanges) {
			if e.Verdict == raceguard.VerdictRefusedOnly {
				continue // guard evidence, not triage
			}
			add("raceguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range amplify.Analyze(exchanges) {
			add("amplify", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range pathnorm.Analyze(exchanges) {
			if e.Verdict == pathnorm.VerdictVariantRefused {
				continue // edge normalising correctly
			}
			add("pathnorm", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range csrfguard.Analyze(exchanges) {
			if !e.Loud {
				// Defence observed is good news and
				// unjudgeable (headers not captured) would
				// flood triage on headerless recordings;
				// both stay in the module's own command.
				continue
			}
			add("csrfguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range cachepoison.Analyze(exchanges) {
			add("cachepoison", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range hpp.Analyze(exchanges) {
			if e.Verdict == hpp.VerdictRefusedOnly {
				continue // validation working
			}
			add("hpp", e.Verdict, e.Method+" "+e.Template+" "+e.Param, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range grpcguard.Analyze(exchanges) {
			add("grpcguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range soapguard.Analyze(exchanges) {
			add("soapguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range ratelimit.Analyze(exchanges) {
			switch e.Verdict {
			case ratelimit.VerdictNoEvidenceManyHits, ratelimit.Verdict429WithoutRetryAfter:
				add("ratelimit", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
			}
			// Headers/throttle observed is the defence working
			// and unjudgeable would flood triage on headerless
			// recordings; both stay in the module's own command,
			// like csrfguard/sessionfix good news.
		}
	})
	task(func(add addFunc) {
		for _, e := range sessionfix.Analyze(exchanges) {
			if !e.Loud {
				continue // rotation/token/clearing good news and
				// unjudgeable stay in the module's own command
			}
			add("sessionfix", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range injectmark.Analyze(exchanges) {
			if e.Verdict == injectmark.VerdictProbeRefused {
				continue // validation working
			}
			add("injectmark", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range methodoverride.Analyze(exchanges) {
			if !e.Loud {
				continue // POST tunnelling / safe / refused shapes
				// stay in the module's own command
			}
			add("methodoverride", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range paramtype.Analyze(exchanges) {
			if !e.Loud {
				continue // single-family structure and refused
				// shapes stay in the module's own command
			}
			add("paramtype", e.Verdict, e.Method+" "+e.Template+" "+e.Param, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range sri.Analyze(exchanges) {
			if !e.Loud {
				continue // style/passive/integrity-observed shapes
				// stay in the module's own command
			}
			add("sri", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range loginform.Analyze(exchanges) {
			if !e.Loud {
				continue // autocomplete / clean-form inventory
				// stays in the module's own command
			}
			add("loginform", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range frameguard.Analyze(exchanges) {
			if !e.Loud {
				continue // sandboxed / same-origin inventory
				// stays in the module's own command
			}
			add("frameguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range referrerleak.Analyze(exchanges) {
			if !e.Loud {
				continue // sensitive-URL / unsafe-policy inventory
				// stays in the module's own command
			}
			add("referrerleak", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range cookieprefix.Analyze(exchanges) {
			if !e.Loud {
				continue // kept-contract / unjudgeable inventory
				// stays in the module's own command
			}
			add("cookieprefix", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range smuggleguard.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("smuggleguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range cspguard.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("cspguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range isolationguard.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("isolationguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range captchaguard.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("captchaguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range jsonpguard.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("jsonpguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range domsink.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("domsink", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range postmessageguard.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("postmessageguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range jslib.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("jslib", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range dirlisting.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("dirlisting", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range samlguard.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("samlguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range otpguard.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("otpguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range csvguard.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("csvguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range passwordpolicy.Analyze(exchanges) {
			if !e.Loud {
				continue // quiet inventory stays in the
				// module's own command
			}
			add("passwordpolicy", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range cspreportguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("cspreportguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range trusttypesguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("trusttypesguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range documentdomain.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("documentdomain", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range windowopenguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("windowopenguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range locationguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("locationguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range fetchguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("fetchguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range xhrguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("xhrguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range beaconguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("beaconguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range eventsourceguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("eventsourceguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range historyguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("historyguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range notificationguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("notificationguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range paymentguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("paymentguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range credentialguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("credentialguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range usbguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("usbguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range serialguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("serialguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range filepickerguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("filepickerguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range wakelockguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("wakelockguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range shareguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("shareguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range batteryguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("batteryguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range idleguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("idleguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range contactsguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("contactsguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range presentationguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("presentationguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range pipguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("pipguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range screenguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("screenguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range pointerlockguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("pointerlockguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range protocolhandlerguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("protocolhandlerguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range midiguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("midiguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range hidguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("hidguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range nfcguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("nfcguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range sensorguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("sensorguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range speechguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("speechguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range gamepadguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("gamepadguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range audioguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("audioguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range vibrateguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("vibrateguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range keyboardguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("keyboardguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range locksguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("locksguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range broadcastguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("broadcastguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range pushguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("pushguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range syncguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("syncguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range webtransportguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("webtransportguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range webcodecsguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("webcodecsguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range webgpuguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("webgpuguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range webnnguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("webnnguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range bluetoothguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("bluetoothguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range geolocationguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("geolocationguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range motionguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("motionguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range indexeddbguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("indexeddbguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range cachestorageguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("cachestorageguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range opfsguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("opfsguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range mediarecorderguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("mediarecorderguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range displaymediaguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("displaymediaguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range webauthnguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("webauthnguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range workerguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("workerguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range svgguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("svgguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range eventhandler.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("eventhandler", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range styleguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("styleguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range importmapguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("importmapguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range speculationguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("speculationguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range relguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("relguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range fontguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("fontguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range mediaguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("mediaguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range storageguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("storageguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range deviceguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("deviceguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range clipboardguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("clipboardguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range webrtcguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("webrtcguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range mixedcontent.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("mixedcontent", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range formtransport.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("formtransport", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range targetblank.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("targetblank", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range iframesandbox.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("iframesandbox", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range metarefresh.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("metarefresh", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range basetag.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("basetag", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range serviceworker.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("serviceworker", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range webmanifest.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("webmanifest", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range autocompleteguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("autocompleteguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range downloadguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("downloadguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range contenttypeguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("contenttypeguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range charsetguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("charsetguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, e := range pingguard.Analyze(exchanges) {
			if !e.Loud {
				continue
			}
			add("pingguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
		}
	})
	task(func(add addFunc) {
		for _, c := range xloc.FindConflicts(exchanges) {
			add("xloc", c.Kind, c.Method+" "+c.URL, c.Detail(), true)
		}
	})
	task(func(add addFunc) {
		if spec != nil {
			report := shadow.Analyze(spec, exchanges)
			for _, r := range report.Shadow {
				switch r.Verdict {
				case shadow.VerdictShadowOpen:
					add("shadow", r.Verdict, r.Method+" "+r.Template, r.Detail(), true)
				case shadow.VerdictShadowInconclusive:
					add("shadow", r.Verdict, r.Method+" "+r.Template, r.Detail(), false)
				}
			}
			for _, b := range bulk.Analyze(spec, exchanges) {
				subject := b.Operation.Method + " " + b.Operation.Path
				if b.AuthVerdict == bulk.AuthWeaker {
					add("bulk", b.AuthVerdict, subject, b.Detail(), true)
				} else if b.Visibility == bulk.VisibilityUnverifiable {
					add("bulk", b.Visibility, subject, b.Detail(), false)
				}
			}
		}
	})

	slots := make([][]Signal, len(tasks))
	run := func(i int) {
		// Panic isolation (review 2026-12-27): one
		// module panicking on a hostile recording
		// shape drops its slot, never the roll-up.
		defer func() { _ = recover() }()
		add := func(module, verdict, subject, detail string, loud bool) {
			slots[i] = append(slots[i],
				makeSignal(module, verdict, subject, detail, loud))
		}
		tasks[i](add)
	}
	workers := runtime.GOMAXPROCS(0)
	if workers > len(tasks) {
		workers = len(tasks)
	}
	if len(exchanges) < 128 || workers <= 1 {
		for i := range tasks {
			run(i)
		}
	} else {
		var next atomic.Int64
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(next.Add(1)) - 1
					if i >= len(tasks) {
						return
					}
					run(i)
				}
			}()
		}
		wg.Wait()
	}
	out := []Signal{}
	for _, slot := range slots {
		out = append(out, slot...)
	}
	sortSignals(out)
	// Collapse exact duplicates — every field equal,
	// Detail included — so every renderer counts the
	// same roll-up. Two distinct findings can become
	// indistinguishable here: cleanSignalField redacts
	// token-shaped values, so two secondpath objects
	// whose IDs both redact to {redacted} arrive as
	// byte-identical signals (crAPI recordings,
	// 2026-12-22). The JSON renderer already deduped
	// these, so text listed 36 while JSON held 35;
	// deduping once in Collect keeps text, JSON, SARIF
	// and the reports in agreement. Signals differing
	// in any field, Detail included, are all kept.
	// 2026-12-26: whitespace-variant and loudness-only
	// duplicates are the same signal too — counting
	// both inflates the roll-up (and Summary). The
	// louder spelling sorts first and is kept.
	return dedupeSignals(out)
}

// cleanSignalField is the roll-up boundary guard for
// Subject and Detail (wave 22 BH). Subjects and details
// embed recording-controlled text (identity labels,
// methods, parameter/field names, path segments) from 154
// modules; most modules sanitise their own output, but
// the roll-up is printed line-wise by the CLI, so one
// module forgetting would let a hostile recording forge
// roll-up lines (newline + a fake loud marker), drive
// the terminal (ESC sequences), or visually reorder a
// subject (bidi overrides). Whitespace controls become a
// single space; other C0/C1 controls, DEL, zero-width and
// bidi/format characters are dropped; invalid UTF-8
// becomes U+FFFD. A token-shaped word is redacted too
// (wave 5C): one module letting a credential-shaped
// identity label or field value into its detail must not
// put it in the roll-up. Printable text — including
// non-ASCII — is otherwise returned byte-identical, with
// no allocation when nothing needs cleaning.
func cleanSignalField(s string) string {
	needs := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || isSignalControl(r) {
			needs = true
			break
		}
		i += size
	}
	if !needs {
		return neutraliseSignalClaims(redactTokenWords(s))
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case r == '\n' || r == '\r' || r == '\t' || r == '\v' || r == '\f' ||
			r == '\u0085' || r == '\u2028' || r == '\u2029':
			b.WriteByte(' ')
		case r == utf8.RuneError && size == 1:
			b.WriteRune(utf8.RuneError)
		case isSignalControl(r):
			// dropped
		default:
			b.WriteRune(r)
		}
	}
	return neutraliseSignalClaims(redactTokenWords(b.String()))
}

// redactTokenWords replaces every token-shaped
// space-separated word with {redacted} (wave 5C), folding
// only the token segment of a path-shaped word so the
// route shape survives. Ordinary words — verdicts,
// templates, slugs, identity labels — pass through
// byte-identical; the input is returned unchanged (no
// allocation) when no word is token-shaped.
//
// Wave 17A: the boundary is stricter than the shared
// path-segment rule, because Subject/Detail are prose,
// not routes. The old pre-filter was not a superset of
// models.IsTokenPathSegment — an upper+lower-only token
// (no digit, no dot) and a short eyJ JWT (under 24
// chars, plain, percent-encoded or punctuation-glued)
// leaked verbatim — and the path rule itself keeps
// shapes that are only safe as route structure: a
// 16+ mixed-class value, a 24+ two-class value, a token
// split into hyphen/underscore parts or embedded in a
// slug, and a short value named by its context
// (Bearer …, token=…). All of those fold here; snake_case
// verdicts, slugs, templates, hostnames, filenames and
// UUID/ObjectId ID shapes stay byte-identical.
func redactTokenWords(s string) string {
	if strings.ContainsAny(s, "\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000") {
		// Lane W: unicode spaces are printable and
		// preserved (wave 25 BN), but they must still
		// separate words for judging — a NBSP-glued
		// "Bearer<NBSP>token" leaked as one word.
		return redactUnicodeSpaceWords(s)
	}
	// Grouped PII across spaces (2026-12-26): judged
	// as a sequence, pre-scanned so ordinary fields
	// allocate nothing.
	var grouped []bool
	if hasGroupedSecret(s) {
		words, _ := splitSignalWords(s)
		grouped = groupedSecretWords(words)
	}
	var b strings.Builder
	changed := false
	prev, prev2, prev3 := "", "", ""
	wordIdx, continuation := 0, 0
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], ' ')
		var word string
		if j < 0 {
			word = s[i:]
			j = len(s)
		} else {
			word = s[i : i+j]
			j = i + j
		}
		replacement := word
		labelled := labelledPrevWord(prev3, prev2, prev, word)
		continuing := continuation > 0 && passphraseWord(word)
		if (grouped != nil && wordIdx < len(grouped) && grouped[wordIdx]) ||
			continuing || signalTokenWord(word) ||
			contextTokenWord(prev, word) || labelled {
			if strings.Contains(word, "/") &&
				!strings.ContainsAny(word, "<>") {
				replacement = models.RedactPath(word)
				if replacement == word {
					replacement = "{redacted}"
				}
			} else {
				replacement = "{redacted}"
			}
		}
		if replacement != word {
			if continuing {
				continuation--
			} else if labelled && strongPasswordLabel(prev2, prev) {
				continuation = 3
			} else {
				continuation = 0
			}
		} else {
			continuation = 0
		}
		prev3, prev2, prev = prev2, prev, word
		wordIdx++
		if replacement != word && !changed {
			changed = true
			b.Grow(len(s))
			b.WriteString(s[:i])
		}
		if changed {
			b.WriteString(replacement)
			if j < len(s) {
				b.WriteByte(' ')
			}
		}
		if j >= len(s) {
			break
		}
		i = j + 1
	}
	if !changed {
		return s
	}
	return b.String()
}

// tokenWordCandidate is the cheap pre-filter for
// signalTokenWord. It must be a superset of every shape
// the full check can flag (wave 17A — the old version
// missed upper+lower-only tokens and short JWTs):
// email-shaped (@), a lookalike spelling (non-ASCII),
// or 14+ chars mixing at least two of upper/lower/digit.
// Single-class long words — verdicts, slugs, templates —
// never pay for the full check. This runs on every
// subject/detail of every signal Collect emits.
func tokenWordCandidate(word string) bool {
	if strings.Contains(word, "@") {
		return true
	}
	if len(word) < 14 {
		return false
	}
	if strings.Contains(word, "%") || strings.Contains(word, "&#") {
		// An encoded spelling: its plain form may mix
		// classes the encoded form does not show (a
		// numeric-entity token is digits and glue only).
		return true
	}
	var upper, lower, digit bool
	for i := 0; i < len(word); i++ {
		switch c := word[i]; {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= '0' && c <= '9':
			digit = true
		case c >= 0x80:
			// A fullwidth/lookalike spelling of a token
			// is still the token once rendered.
			return true
		}
	}
	classes := 0
	for _, present := range []bool{upper, lower, digit} {
		if present {
			classes++
		}
	}
	return classes >= 2
}

// signalTokenWord reports whether one prose word carries
// a credential-shaped value: the shared path-segment
// rule, or the stricter prose shapes in opaqueSignalWord
// (also judged after one percent/entity/fullwidth
// decoding pass, so an encoded spelling folds too).
// signalWordCache memoises signalTokenWord: Collect
// cleans the same subjects/details for every exchange
// that shares a template. Bounded like models'
// foldCache — beyond the cap, results are computed but
// not stored, so hostile word variety cannot grow
// memory without limit. Only negative verdicts on safe
// keys are stored (2026-12-23 adversarial review): a
// positive word is by judgement a credential or email,
// and caching it retained the secret verbatim as a
// process-lifetime map key while distinct tokens filled
// the cap ahead of repeatable template words. Positive
// and unsafe-key verdicts memoise under a hash key
// instead (models.MemoHashStore). The context verdict
// (contextTokenWord) is never memoised either: it depends
// on the previous word, so caching it under the value
// alone would poison the same word in plain prose.
var signalWordCache sync.Map // string -> bool
var signalWordCacheSize atomic.Int64
var signalWordHashCache sync.Map // [16]byte -> bool
var signalWordHashCacheSize atomic.Int64

const signalWordCacheCap = 50000

func signalTokenWord(word string) bool {
	if prefixedSecretWord(word) || gluedLabelWord(word) {
		return true
	}
	if !tokenWordCandidate(word) {
		return false
	}
	if v, ok := signalWordCache.Load(word); ok {
		return v.(bool)
	}
	if v, ok := models.MemoHashLoad(&signalWordHashCache, word); ok {
		return v.(bool)
	}
	out := models.IsTokenPathSegment(word) || opaqueSignalWord(word)
	if !out {
		for _, decoded := range decodedSignalWords(word) {
			// Encoded label separators judge by their
			// plain form too (2026-12-26):
			// "password%3Ahunter2x9" and
			// "token&#61;abc12345xyz" are labelled
			// values once decoded.
			if models.IsTokenPathSegment(decoded) ||
				opaqueSignalWord(decoded) ||
				gluedLabelWord(decoded) ||
				prefixedSecretWord(decoded) {
				out = true
				break
			}
		}
	}
	if !out && models.MemoKeySafe(word) {
		models.MemoStore(&signalWordCache, &signalWordCacheSize,
			signalWordCacheCap, word, out)
	} else {
		models.MemoHashStore(&signalWordHashCache, &signalWordHashCacheSize,
			signalWordCacheCap, word, out)
	}
	return out
}

// decodedSignalWords returns the plain spellings of an
// encoded word: percent-decoded, entity-decoded and
// fullwidth-folded. Only spellings that differ are
// returned, so ordinary words allocate nothing here.
func decodedSignalWords(word string) []string {
	var out []string
	// Lane W: decode iteratively (bounded) so a double
	// percent/entity spelling is judged by its plain
	// form, as the report normaliser already does.
	seen := map[string]bool{word: true}
	frontier := []string{word}
	for layer := 0; layer < 4 && len(frontier) > 0; layer++ {
		var next []string
		for _, cur := range frontier {
			var decoded []string
			if strings.Contains(cur, "%") {
				if d, err := url.PathUnescape(cur); err == nil {
					decoded = append(decoded, d)
				}
			}
			if strings.Contains(cur, "&") {
				decoded = append(decoded, html.UnescapeString(cur))
			}
			for _, d := range decoded {
				if d != cur && !seen[d] {
					seen[d] = true
					out = append(out, d)
					next = append(next, d)
				}
			}
		}
		frontier = next
	}
	fullwidth := false
	for _, r := range word {
		if r >= 0xff01 && r <= 0xff5e {
			fullwidth = true
			break
		}
	}
	if fullwidth {
		out = append(out, strings.Map(func(r rune) rune {
			if r >= 0xff01 && r <= 0xff5e {
				return r - 0xfee0
			}
			return r
		}, word))
	}
	return out
}

// opaqueSignalWord judges the token-alphabet runs inside
// one prose word (punctuation, quotes, NBSP and query
// glue are separators, not shelter): any single segment
// that is opaque on its own, or a separator-joined run
// whose parts are jointly opaque, folds the word.
func opaqueSignalWord(word string) bool {
	for _, run := range strings.FieldsFunc(word, func(r rune) bool {
		return !(('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') ||
			('0' <= r && r <= '9') || r == '-' || r == '_' ||
			r == '.' || r == '~' || r == '+' || r == '/' ||
			r == '=')
	}) {
		segments := strings.FieldsFunc(run, func(r rune) bool {
			return !(('a' <= r && r <= 'z') ||
				('A' <= r && r <= 'Z') ||
				('0' <= r && r <= '9'))
		})
		for _, segment := range segments {
			if opaqueSignalSegment(segment) {
				return true
			}
		}
		if opaqueSignalJoined(segments) {
			return true
		}
	}
	return false
}

// opaqueSignalSegment is the prose segment rule: 16+
// chars mixing upper, lower and digit, or 24+ chars of
// letters with real digit weight (a base36/base62 value
// the path rule keeps until 32). Hex-only segments up to
// 32 stay — ObjectId/digest ID shapes are the caller's
// "{id}" decision, and 32+ hex is the path rule's token.
func opaqueSignalSegment(segment string) bool {
	if len(segment) < 16 {
		return false
	}
	var upper, lower, digits, letters, distinct int
	var seen [256]bool
	hex := true
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if !seen[c] {
			seen[c] = true
			distinct++
		}
		switch {
		case c >= 'A' && c <= 'Z':
			upper, letters = upper+1, letters+1
			if c > 'F' {
				hex = false
			}
		case c >= 'a' && c <= 'z':
			lower, letters = lower+1, letters+1
			if c > 'f' {
				hex = false
			}
		case c >= '0' && c <= '9':
			digits++
		default:
			return false
		}
	}
	if hex && len(segment) <= 32 {
		return false
	}
	if upper > 0 && lower > 0 && digits > 0 && distinct >= 10 {
		return true
	}
	return len(segment) >= 24 && digits >= 6 && letters >= 8 &&
		distinct >= 12
}

// opaqueSignalJoined catches a token split by -, _ or .
// into parts that are each too short to flag alone
// (the path rule's slug guard keeps exactly this shape).
// A slug stays: its parts are plain words (letters with
// at most a digit tail, one case), so at least two
// parts must mix classes internally, with digit weight
// and distinct characters a route slug does not reach.
// UUID shape is an ID, not a token, and stays.
func opaqueSignalJoined(segments []string) bool {
	if len(segments) < 3 || uuidSignalSegments(segments) {
		return false
	}
	total, digits, mixed, distinct := 0, 0, 0, 0
	var seen [256]bool
	for _, segment := range segments {
		if len(segment) < 3 {
			return false
		}
		var upper, lower, segDigits bool
		for i := 0; i < len(segment); i++ {
			c := segment[i]
			if !seen[c] {
				seen[c] = true
				distinct++
			}
			switch {
			case c >= 'A' && c <= 'Z':
				upper = true
			case c >= 'a' && c <= 'z':
				lower = true
			case c >= '0' && c <= '9':
				segDigits = true
				digits++
			}
		}
		total += len(segment)
		if segDigits && (upper || lower) || upper && lower {
			mixed++
		}
	}
	if total >= 24 && mixed >= 2 && digits >= 4 &&
		distinct >= 12 {
		return true
	}
	// Lane W: 3-char parts (Ab3-xY9-pQ7-…) dodge the
	// 4-char floor; five or more jointly mixed parts
	// with digit weight are a split token, not a slug.
	return len(segments) >= 5 && total >= 18 && mixed >= 3 &&
		digits >= 4 && distinct >= 12
}

func uuidSignalSegments(segments []string) bool {
	if len(segments) != 5 {
		return false
	}
	for i, want := range []int{8, 4, 4, 4, 12} {
		if len(segments[i]) != want {
			return false
		}
		for j := 0; j < len(segments[i]); j++ {
			c := segments[i][j]
			if !(('0' <= c && c <= '9') ||
				('a' <= c && c <= 'f') ||
				('A' <= c && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

// contextTokenWord catches a short value named by its
// context, which no shape rule can judge alone: the
// word after Bearer, and a sensitive key=value /
// key:value pair. The value must still look like a
// value (12+ chars with a digit or mixed case), so
// prose like "bearer auth required" or "token in URL"
// stays byte-identical.
func contextTokenWord(prev, word string) bool {
	if strings.EqualFold(strings.Trim(prev, "\"'([{<"), "bearer") {
		return signalValueShape(word)
	}
	key, value, ok := strings.Cut(word, "=")
	if !ok {
		key, value, ok = strings.Cut(word, ":")
	}
	if !ok || len(key) > 32 {
		return false
	}
	// Keep the original case: signalSensitiveLabel
	// folds for judging but needs camel boundaries
	// (authToken=…) intact (2026-12-28).
	key = strings.Trim(key, "\"'([{<?&;,")
	// Lane W: a sensitive key names its value, so a
	// short value (session=abc12345xyz) folds too;
	// signalLabelledValue keeps stoplist prose.
	if signalSensitiveLabel(key) {
		return signalLabelledValue(key, value, true)
	}
	return false
}

func signalValueShape(value string) bool {
	value = strings.Trim(value, "\"')]}>.,;")
	if len(value) < 12 {
		return false
	}
	var upper, lower, digit bool
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	return digit && (upper || lower) || upper && lower
}

// isSignalControl reports whether r must not reach a
// rendered roll-up: C0/C1 controls and DEL (ESC
// included), the whitespace controls cleanSignalField
// folds to a space, and every invisible/format class a
// hostile recording can hide text in — all Unicode
// format characters (Cf: zero-width, bidi
// embeddings/overrides/isolates, soft hyphen, BOM, tag
// characters U+E0001/U+E0020–U+E007F, deprecated
// U+206A–U+206F, interlinear annotation, shorthand and
// musical format controls), variation selectors, the
// combining grapheme joiner, Khmer/Mongolian inherent
// marks, Hangul fillers and the braille blank. The Cf
// class is taken whole (wave 25 BN, as in models/sarif)
// rather than enumerated, so a format character added
// to Unicode cannot reopen the hole. Invalid UTF-8 is
// handled by the caller, so a genuine U+FFFD survives.
func isSignalControl(r rune) bool {
	switch {
	case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
		return true
	case r == '\u2028' || r == '\u2029': // line/paragraph separators
		return true
	case unicode.Is(unicode.Cf, r):
		return true
	case r == '\u034f' || r == '\u2800' || r == '\u3164' || r == '\uffa0':
		return true
	case r >= '\u115f' && r <= '\u1160': // Hangul fillers
		return true
	case r >= '\u17b4' && r <= '\u17b5': // Khmer inherent marks
		return true
	case r >= '\u180b' && r <= '\u180d' || r == '\u180f': // Mongolian selectors
		return true
	case r >= '\ufe00' && r <= '\ufe0f': // variation selectors
		return true
	case r >= '\ufff9' && r <= '\ufffc': // annotation + object replacement
		return true
	case r >= '\U000e0000' && r <= '\U000e01ef': // tags + VS supplement
		return true
	}
	return false
}

// sortSignals orders the roll-up loud first, then module,
// subject, verdict and finally detail. The detail tiebreak
// makes the order total over every Signal field: two
// signals from one module can share loud/module/subject/
// verdict yet differ in detail (e.g. two fields on one
// template), and without it their relative order would
// depend on module emission order — input order by another
// name — instead of being deterministic.
func sortSignals(out []Signal) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Module != out[j].Module {
			return out[i].Module < out[j].Module
		}
		if out[i].Subject != out[j].Subject {
			return out[i].Subject < out[j].Subject
		}
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		return out[i].Detail < out[j].Detail
	})
}

// Summary counts loud and total signals for reporting.
func Summary(signals []Signal) string {
	loud := 0
	for _, s := range signals {
		if s.Loud {
			loud++
		}
	}
	return fmt.Sprintf("%d signal(s), %d loud", len(signals), loud)
}
