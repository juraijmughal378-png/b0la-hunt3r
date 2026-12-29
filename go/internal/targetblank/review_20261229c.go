package targetblank

import "strings"

// Review 2026-12-29c: a submitter's formtarget/formaction
// override its form owner's target/action. Each enabled
// submitter carrying either attribute is judged as its
// own submission shape (a synthetic form tag), so a
// benign form whose button opens a cross-origin _blank
// context inventories like a _blank link. The owner is
// the ancestor form, or the form named by form=.
func submitterTags(tags []htmlTag) []htmlTag {
	var out []htmlTag
	for _, tag := range tags {
		if tag.name != "input" && tag.name != "button" {
			continue
		}
		if _, ok := tag.attrs["formtarget"]; !ok {
			if _, ok := tag.attrs["formaction"]; !ok {
				continue
			}
		}
		if _, disabled := tag.attrs["disabled"]; disabled {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(tag.attrs["type"]))
		if tag.name == "input" {
			if typ != "submit" && typ != "image" {
				continue
			}
		} else if typ == "button" || typ == "reset" {
			continue
		}
		var owner *htmlTag
		if formID, named := tag.attrs["form"]; named {
			for i := range tags {
				if tags[i].name == "form" && formID != "" &&
					tags[i].attrs["id"] == formID {
					owner = &tags[i]
					break
				}
			}
		} else if tag.formIdx >= 0 && tag.formIdx < len(tags) {
			owner = &tags[tag.formIdx]
		}
		if owner == nil {
			continue
		}
		attrs := map[string]string{}
		if v, ok := tag.attrs["formtarget"]; ok {
			attrs["target"] = v
		} else if v, ok := owner.attrs["target"]; ok {
			attrs["target"] = v
		}
		if v, ok := tag.attrs["formaction"]; ok {
			attrs["action"] = v
		} else if v, ok := owner.attrs["action"]; ok {
			attrs["action"] = v
		}
		if v, ok := owner.attrs["rel"]; ok {
			attrs["rel"] = v
		}
		out = append(out, htmlTag{name: "form", attrs: attrs, formIdx: -1})
	}
	return out
}
