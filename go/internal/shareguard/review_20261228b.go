package shareguard

// Review 2026-12-28b: frame qualifiers reach the same
// navigator. frames/opener and indexed frame windows
// (frames[0], window[0], top[0][1]) are Window objects,
// so a share call through them is the Web Share API.
// The qualifier chain in the main patterns is widened
// with this spelling; frames/opener join the shadow
// name lists there so a locally bound frames/opener
// stays silent.
const review28bFrameQualifier = `(?:window|globalThis|self|top|parent|frames|opener)` +
	`(?:\s*\[\s*[0-9]+\s*\])*`
