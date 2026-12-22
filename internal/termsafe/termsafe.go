// Package termsafe makes untrusted text safe to print in a terminal: it removes
// ANSI/OSC escape sequences and replaces control, format (zero-width, bidi,
// tag) and other invisible characters with visible escapes.
package termsafe

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clean returns s with escape sequences removed and every control or
// invisible character shown as \u{XXXX}. Newlines and tabs are shown as \n
// and \t so a single value never spans lines. Output is truncated to max
// runes when max > 0.
func Clean(s string, max int) string {
	var b strings.Builder
	n := 0
	for i := 0; i < len(s); {
		if max > 0 && n >= max {
			b.WriteString("…")
			break
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteString(`\x`)
			fmt.Fprintf(&b, "%02x", s[i])
			i++
			n++
			continue
		}
		if r == 0x1b { // ESC: drop the whole sequence
			i += skipEscape(s[i:])
			b.WriteString(`\e`)
			n++
			continue
		}
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\r':
			b.WriteString(`\r`)
		case unsafeRune(r):
			fmt.Fprintf(&b, `\u{%X}`, r)
		default:
			b.WriteRune(r)
		}
		i += size
		n++
	}
	return b.String()
}

func unsafeRune(r rune) bool {
	if r < 0x20 || (r >= 0x7f && r < 0xa0) {
		return true
	}
	if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) || unicode.Is(unicode.Cs, r) {
		return true
	}
	if r == 0x2028 || r == 0x2029 || r == 0xFFFD {
		return true
	}
	if r >= 0xE0000 && r <= 0xE007F {
		return true
	}
	if (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF) {
		return true
	}
	return !unicode.IsPrint(r) && r != ' '
}

// skipEscape returns the byte length of the escape sequence at the start of s
// (which begins with ESC).
func skipEscape(s string) int {
	if len(s) < 2 {
		return len(s)
	}
	switch s[1] {
	case '[': // CSI: parameters then a final byte 0x40-0x7e
		for j := 2; j < len(s); j++ {
			if s[j] >= 0x40 && s[j] <= 0x7e {
				return j + 1
			}
		}
		return len(s)
	case ']', 'P', '_', '^', 'X': // OSC/DCS/APC/PM/SOS: until BEL or ST
		for j := 2; j < len(s); j++ {
			if s[j] == 0x07 {
				return j + 1
			}
			if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
				return j + 2
			}
		}
		return len(s)
	}
	return 2
}
