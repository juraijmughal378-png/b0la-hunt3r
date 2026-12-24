# Client report HTML — accessibility & i18n audit (2026-12-22)

Scope: `go/internal/clientreport/clientreport_html.go` (`HTML()` +
`renderMLRankingHTML` + `htmlCSS`). Method: source audit plus WCAG 2.x
relative-luminance contrast computed from the actual CSS variables;
locks in `go/internal/clientreport/accessibility_20261222_test.go`
(contrast is recomputed from the stylesheet in the test, so a palette
edit below AA fails the suite).

## Already correct (verified, not changed)

- `<html lang="en">`, `<meta charset="utf-8">` first in `<head>`,
  non-empty `<title>` (escaped report title), viewport without
  `maximum-scale`/`user-scalable` (zoom allowed).
- Semantic landmarks: `header` / `main` / `footer`; each `section`
  is `aria-labelledby` its `h2`; findings are `article`s.
- Heading order never skips: one `h1`, then `h2` sections, `h3`
  per finding, `h4` subsections (test-enforced).
- Every table has a `<caption>`; every `<th>` carries `scope="col"` or
  `scope="row"` (test-enforced); wide tables sit in a focusable
  `role="region"` scroll wrapper with an `aria-label`.
- Skip link to `#main` is the first focusable element.
- No JavaScript, no animation (reduced-motion is moot), no external
  assets; meaning is never colour-alone (warnings carry text).
- Escaping: every dynamic value passes `esc()` = `scrub()` then
  `html.EscapeString`; hashes via `safeHash` + `EscapeString`;
  retest steps are scrubbed at authoring (`inline` → `mdEscape` →
  `scrub`) then unescaped/HTML-escaped. No dynamic value ever lands
  in an attribute — the only `href` in the document is the static
  skip link, and URLs render as text, never as links (no
  `javascript:` href surface). `scrub` also strips bidi/zero-width
  format characters, so operator text cannot spoof direction.

## Contrast (computed, WCAG AA text = 4.5:1, non-text = 3:1)

| Pair | Light | Dark |
|---|---|---|
| `--fg` on `--bg` | 17.40:1 | 14.79:1 |
| `--muted` on `--bg` | 7.46:1 | 7.88:1 |
| `--fg` on `--surface` (code, `th`) | 15.96:1 | 12.96:1 |
| `--fg` on `--warning-bg` | 15.97:1 | 11.26:1 |
| `--accent` on `--bg` | 7.84:1 | 8.46:1 |
| `--accent` on `--surface` | 7.19:1 | 7.41:1 |
| `--warning-border` on `--warning-bg` | 3.89:1 | 6.36:1 |
| `--border` on `--bg` (table grid) | 1.61:1 | 1.72:1 |

The table-grid border is below 3:1 in both schemes. It is treated
as decorative: cell meaning comes from captions, `scope="col"`
headers and row/column position, not from seeing the grid lines.
Recorded here rather than silently claimed as passing.

## Fixed in this audit

1. **Skip link colour (dark scheme ≈1.9:1).** `--accent` was
   defined but never used, so the only link in the document took
   the UA default blue — 1.90:1 on the dark `--bg`, 1.66:1 on
   `--surface`. Now `a { color: var(--accent); }` (7.84:1 light /
   8.46:1 dark on `--bg`) and a `:focus-visible` outline in
   `--accent` covers the skip link and the focusable table regions.
2. **Print palette leaked the dark scheme.** `@media print` reset
   only `--bg/--fg/--surface/--border`; a dark-scheme reader
   printing kept dark `--muted` (#a7adb5 → 2.26:1 on white) and
   `--accent` (#8ab4f8 → 2.11:1). Print now resets every variable
   (test asserts no dark variable is left unreset) and the print
   palette itself passes the same AA pairs.
3. **Skip target not focusable.** `<main id="main">` is now
   `tabindex="-1"`, so activating the skip link moves focus, not
   just scroll position.
4. **Duplicate region labels.** Every finding's comparison table
   was `aria-label="Comparison matrix"` — indistinguishable in a
   landmarks list. Now `Comparison matrix for finding F<n>`, and
   the caption matches (test asserts no duplicate `aria-label`).
5. **Warning glyph read aloud.** `⚠` is wrapped in
   `<span aria-hidden="true">`; the text already says
   "Cleanup not verified".
6. **RTL dynamic values.** The chrome is English, so `lang="en"`
   is correct and stays; but client/finding text may be Urdu or
   Arabic. Blocks now use `unicode-bidi: plaintext` (each block
   takes its own base direction) and `text-align: start` instead
   of `left`; table cells also get `overflow-wrap: anywhere` so a
   long URL/hash cannot force horizontal page scroll at 320px.
7. **Forced-colors mode.** Warning blocks get a `CanvasText`
   border when backgrounds are stripped.

## Residual / not fixed (honest list)

- **No localisation.** All chrome strings and
  severity/class labels are English (booleans render as
  plain-English `yes`/`no` in Markdown and HTML since
  2026-12-23, Lane G — no raw `true`/`false` reaches a
  client); there is no
  `Report.Lang` because labelling English chrome as another
  language would be wrong. A translated report needs translated
  chrome first, then `lang`/`dir` follow it.
- ~~**No row headers.**~~ Fixed 2026-12-22 (wave 1D):
  first cells (severity, class, comparison leg, priority
  `F<n>`, matrix check name, ML metric) are now
  `<th scope="row">`; the reviewer test that pinned
  `<td>critical</td>` and the structure test that counted
  only `scope="col"` were updated in the same change, and
  `exec_summary_20261222_test.go` locks the row headers
  plus the plain-English class labels.
- **Date is free text**, rendered verbatim (scrubbed/escaped);
  no `<time datetime>` because the operator-supplied format is
  not validated as ISO.
- The two 2-column summary tables have no scroll region; they fit
  narrow viewports, unlike the wide matrix tables that do.
- Repeated `h4` names ("Remediation", "Comparison matrix", …)
  repeat per finding; since 2026-12-23 each finding `article`
  is `aria-labelledby` its own `h3` (`finding-f<n>-heading`),
  but heading-only navigation still sees duplicate `h4`s.
- **Plain English (2026-12-23, Lane G).** Every report now
  carries a "Words used in this report" glossary (Markdown
  list / HTML `<dl>`) defining confirmed vs candidate,
  BOLA/BFLA, canary, oracle, evidence pack, SHA-256 hash
  and OWASP/CWE before Limitations. The taxonomy section
  gained an HTML twin (`RenderTaxonomySectionHTML`, same
  counted model as Markdown: captioned/scoped tables,
  labelled regions, plain-English family names with the
  machine code kept) and honesty enforcement: a pack whose
  verdict is not confirmed is listed as excluded and never
  classified or counted, exact duplicates are counted once
  with the count stated, and shares are labelled "Share of
  confirmed supplied".
