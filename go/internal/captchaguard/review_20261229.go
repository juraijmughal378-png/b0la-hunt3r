package captchaguard

import "strings"

// Review 2026-12-29: a submitter's formaction overrides
// the form action, so an enabled submitter (input
// type=submit/image, or a button whose type is absent,
// submit or invalid — all submit by default) carrying a
// formaction to a sensitive path makes the flow
// sensitive even when the page and form action are
// benign and no password field is served.
func submitterFormactionSensitive(tag htmlTag) bool {
	action, ok := tag.attrs["formaction"]
	if !ok || !pathSensitive(action) {
		return false
	}
	if _, disabled := tag.attrs["disabled"]; disabled {
		return false
	}
	// Enumerated type: exact keyword match, ASCII
	// case-insensitive, no trimming.
	typ := strings.ToLower(tag.attrs["type"])
	switch tag.name {
	case "input":
		return typ == "submit" || typ == "image"
	case "button":
		return typ != "button" && typ != "reset" && typ != "menu"
	}
	return false
}
