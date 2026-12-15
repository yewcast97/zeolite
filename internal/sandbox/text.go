package sandbox

import (
	"strings"
	"unicode"
)

// isBidiControl reports whether r is a Unicode directional formatting code point.
func isBidiControl(r rune) bool {
	return r == 0x061C || r == 0x200E || r == 0x200F ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069)
}

// CleanLine removes control and bidirectional formatting characters from
// untrusted single-line display text, collapses whitespace controls to spaces,
// and trims surrounding whitespace.
func CleanLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r) || isBidiControl(r):
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// SanitizeBrowserError maps an untrusted workstation Web Test Browser error
// string strictly to fixed app-owned phrases.
func SanitizeBrowserError(ready bool, raw string) string {
	if ready {
		return ""
	}
	switch {
	case raw == "":
		return ""
	case raw == "it did not start":
		return "it did not start"
	case raw == "it exited" || strings.HasPrefix(raw, "it exited:"):
		return "it exited"
	case raw == "not accepting connections yet":
		return "not accepting connections yet"
	default:
		return "not ready"
	}
}
