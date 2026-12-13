# Lab verification — 2026-12-13 thirteen inventory modules

Read-only, saved recordings only (`labs/recordings/`:
crAPI alice+bob = 50 exchanges, Juice Shop alice+bob = 10).
No live traffic was sent.

| Command | crAPI | Juice Shop |
|---|---|---|
| `smuggle-guard` | 0 | 0 |
| `csp-guard` | 0 | 0 |
| `isolation-guard` | 0 | 0 |
| `captcha-guard` | 0 | 0 |
| `jsonp-guard` | 0 | 0 |
| `dom-sink` | 0 | 0 |
| `postmessage-guard` | 0 | 0 |
| `js-lib` | 0 | 0 |
| `dir-listing` | 0 | 0 |
| `saml-guard` | 0 | 0 |
| `otp-guard` | 0 | 0 |
| `csv-guard` | 0 | 0 |
| `password-policy` | 0 | 0 |

Unified roll-up unchanged on both labs: crAPI **56
signals, 7 loud**; Juice Shop **6 signals, 1 loud** —
verified by re-running `signals` over the saved
recordings after the thirteen modules joined the
roll-up.

Honest negatives, all thirteen: the saved recordings are
headerless API traffic — no captured headers for the
framing/CSP/isolation judgements, no HTML pages for the
DOM/postMessage/library/form inventories, no sensitive
form flows, callback parameters, SAML/OTP exchanges, CSV
exports or directory listings. The modules' positive
shapes are pinned by unit tests, fuzzing, sample exports
and the synthetic-20261213 calibration set (TP 13 / FP 0 /
FN 0 / TN 13) instead. A header-captured lab recording is
what would let the header-side modules speak on the labs;
that needs a live lab session, not saved traffic.
