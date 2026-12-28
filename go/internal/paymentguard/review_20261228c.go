package paymentguard

import (
	"net/url"
	"regexp"
	"strings"
)

// Wave-AU review (2026-12-28), third pass:
// Reflect.construct(PaymentRequest, [methodData, details])
// is the same construction as new PaymentRequest(...); the
// method-data argument is the first element of the argument
// array. Only that element is inspected, under the same
// argument-scan budget as the direct form.
var reflectConstructReC = regexp.MustCompile(
	`\bReflect` + gapPattern + `\.` + gapPattern +
		identifierPattern("construct", false) + gapPattern + `\(` + gapPattern +
		`(?:(?:window|globalThis|self)` + gapPattern + `\.` + gapPattern + `)?` +
		identifierPattern("PaymentRequest", false) + gapPattern + `,`)

func scanReflectConstructC(body string, page *url.URL,
	emit func(verdict, shape string), budget *int) {
	for _, m := range reflectConstructReC.FindAllStringIndex(body, -1) {
		if *budget <= 0 {
			emit(VerdictConstruct, "PaymentRequest:construct")
			continue
		}
		argsText := callArgs(body, m[1])
		methodData := ""
		if args := splitTopLevel(argsText); len(args) > 0 {
			// The argument array: [methodData, details].
			array := strings.TrimSpace(args[0])
			if strings.HasPrefix(array, "[") &&
				strings.HasSuffix(array, "]") {
				if elems := splitTopLevel(array[1 : len(array)-1]); len(elems) > 0 {
					methodData = elems[0]
				}
			}
		}
		*budget -= 2*len(argsText) + 2*len(methodData)
		seen := map[string]bool{}
		for _, lit := range supportedMethodLiterals(methodData) {
			verdict, shape, ok := classifyMethod(lit, page)
			if !ok || seen[shape] {
				continue
			}
			seen[shape] = true
			emit(verdict, shape)
		}
		if len(seen) == 0 {
			emit(VerdictConstruct, "PaymentRequest:construct")
		}
	}
}
