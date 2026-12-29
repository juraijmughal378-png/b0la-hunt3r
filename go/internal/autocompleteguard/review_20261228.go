package autocompleteguard

import (
	"regexp"
	"strings"
)

// Review 2026-12-28: a submitter's formmethod="get"
// override submits its whole form by GET even when the
// form itself says post (or dialog), putting sensitive
// fields in the URL. Second pass: formmethod's
// invalid-value default is also the GET state, so any
// present value other than post/dialog (empty, "put",
// padded " post ") is a GET override too.
// getSubmitterSpans returns the
// positions (and form= owner ids, when named) of enabled
// submitter elements carrying that override: input
// type=submit/image and button elements whose type is
// absent, submit, or invalid (all submit by default).
var submitterRe = regexp.MustCompile(
	`(?is)<(?:input|button)(?:[\t\n\f\r /](?:[^>"']|"[^"]*"|'[^']*')*)?>`)

type getSubmitter struct {
	start  int
	formID string
	named  bool
}

func getSubmitters(body string, disabled []disabledFieldset) []getSubmitter {
	var out []getSubmitter
	for _, loc := range submitterRe.FindAllStringIndex(body, -1) {
		if inDisabledFieldset(disabled, loc[0]) {
			continue
		}
		tag := body[loc[0]:loc[1]]
		attrs := parseAttrs(tag)
		if _, off := attrs["disabled"]; off {
			continue
		}
		formmethod, present := attrs["formmethod"]
		if !present {
			continue // no override: the form's method stands
		}
		// Enumerated attribute: exact keyword match,
		// ASCII case-insensitive, no trimming. Anything
		// but post/dialog is the invalid-value default,
		// the GET state.
		if v := strings.ToLower(formmethod); v == "post" || v == "dialog" {
			continue
		}
		typ := strings.ToLower(trimASCII(attrs["type"]))
		if strings.HasPrefix(strings.ToLower(tag), "<input") {
			if typ != "submit" && typ != "image" {
				continue
			}
		} else if typ == "button" || typ == "reset" || typ == "menu" {
			continue
		}
		formID, named := attrs["form"]
		out = append(out, getSubmitter{loc[0], formID, named})
	}
	return out
}
