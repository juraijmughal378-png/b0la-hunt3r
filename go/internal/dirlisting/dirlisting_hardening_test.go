package dirlisting

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 12 (2026-12-16).

func hardEx(status int, body string) []models.Exchange {
	return []models.Exchange{dlCovEx("GET", "https://app.example.test/files/", status, body)}
}

func TestHardeningInertListingShapes(t *testing.T) {
	for name, body := range map[string]string{
		"comment":    `<!-- <title>Index of /files</title> -->`,
		"textarea":   `<textarea><title>Index of /files</title></textarea>`,
		"template":   `<template><h1>Index of /files</h1></template>`,
		"script":     `<script>var s = "<title>Index of /files</title>";</script>`,
		"title attr": `<div title="<title>Index of /files</div>`,
		"commented parent": `<!-- <a href="../">Parent Directory</a> -->` +
			`<a href="a">a</a><a href="b">b</a>`,
	} {
		if entries := Analyze(hardEx(200, body)); len(entries) != 0 {
			t.Fatalf("%s flagged: %+v", name, entries)
		}
		if entries := Analyze(hardEx(403, body)); len(entries) != 0 {
			t.Fatalf("403 %s flagged: %+v", name, entries)
		}
	}
}

func TestHardeningListingVariants(t *testing.T) {
	for name, body := range map[string]string{
		"python title":   `<title>Directory listing for /files/</title><h1>Directory listing for /files/</h1>`,
		"tomcat title":   `<title>Directory Listing For /files/</title>`,
		"title attrs":    `<title data-x="1">Index of /files</title>`,
		"entity slash":   `<title>Index of &#47;files</title>`,
		"h1 nested":      `<h1><span>Index of /files</span></h1>`,
		"nginx single":   `<pre><a href='../'>../</a> <a href='a.txt'>a.txt</a></pre> Last modified`,
		"nginx unquoted": `<pre><a href=../>../</a> <a href=a.txt>a.txt</a></pre> Last modified`,
	} {
		entries := Analyze(hardEx(200, body))
		if len(entries) != 1 || entries[0].Verdict != VerdictServed {
			t.Fatalf("%s missed: %+v", name, entries)
		}
	}
	// Python/Tomcat title shape in a 403 is the same
	// title-marker proof as Index of.
	if entries := Analyze(hardEx(403, `<title>Directory listing for /files/</title>`)); len(entries) != 1 ||
		entries[0].Verdict != VerdictBlocked {
		t.Fatalf("403 python listing missed: %+v", entries)
	}
}

func TestHardeningParentLinkVariants(t *testing.T) {
	for name, body := range map[string]string{
		"single quotes": `<a href='../'>Parent Directory</a><a href='a'>a</a><a href='b'>b</a>`,
		"nested span":   `<a href="../"><span>Parent Directory</span></a><a href="a">a</a><a href="b">b</a>`,
		"entity text":   `<a href="../">Parent&#32;Directory</a><a href="a">a</a><a href="b">b</a>`,
		"attrs":         `<a class="up" href="../" title="up">Parent Directory</a><a href="a">a</a><a href="b">b</a>`,
	} {
		entries := Analyze(hardEx(200, body))
		if len(entries) != 1 || entries[0].Verdict != VerdictParentLink {
			t.Fatalf("%s missed: %+v", name, entries)
		}
	}
	// Nav links in a comment do not reach the threshold.
	body := `<a href="../">Parent Directory</a><a href="a">a</a><!-- <a href="b">b</a> -->`
	if entries := Analyze(hardEx(200, body)); len(entries) != 0 {
		t.Fatalf("commented anchor counted: %+v", entries)
	}
}
