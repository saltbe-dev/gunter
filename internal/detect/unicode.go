package detect

import (
	"strings"
	"unicode"
)

// Scripts in which zero-width joiner/non-joiner and directional marks are
// part of normal writing.
var joiningScripts = []*unicode.RangeTable{
	unicode.Arabic, unicode.Syriac, unicode.Nko, unicode.Mongolian,
	unicode.Devanagari, unicode.Bengali, unicode.Gurmukhi, unicode.Gujarati,
	unicode.Oriya, unicode.Tamil, unicode.Telugu, unicode.Kannada,
	unicode.Malayalam, unicode.Sinhala, unicode.Khmer, unicode.Myanmar,
	unicode.Tibetan, unicode.Thaana,
}

var rtlScripts = []*unicode.RangeTable{unicode.Arabic, unicode.Hebrew, unicode.Syriac, unicode.Thaana, unicode.Nko}

func inScripts(r rune, ts []*unicode.RangeTable) bool {
	for _, t := range ts {
		if unicode.Is(t, r) {
			return true
		}
	}
	return false
}

// isPictographic approximates Extended_Pictographic plus emoji components.
func isPictographic(r rune) bool {
	switch {
	case r >= 0x1F000 && r <= 0x1FAFF, r >= 0x2600 && r <= 0x27BF,
		r >= 0x2300 && r <= 0x23FF, r >= 0x2B00 && r <= 0x2BFF,
		r == 0x00A9, r == 0x00AE, r == 0x203C, r == 0x2049, r == 0x2122,
		r >= 0x2190 && r <= 0x21FF, r == 0x3030, r == 0x303D:
		return true
	}
	return false
}

func isTag(r rune) bool { return r >= 0xE0000 && r <= 0xE007F }

func isVariationSelector(r rune) bool {
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF)
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

func isDirMark(r rune) bool { return r == 0x200E || r == 0x200F || r == 0x061C }

// isInvisible reports format/invisible characters that render as nothing.
func isInvisible(r rune) bool {
	switch r {
	case 0x200B, 0x2060, 0xFEFF, 0x180E, 0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2061, 0x2062, 0x2063, 0x2064, 0x00AD:
		return true
	}
	return unicode.Is(unicode.Cf, r) && !isBidiControl(r) && !isDirMark(r) && !isTag(r) && r != 0x200C && r != 0x200D
}

// unicodeResult summarises hidden-character analysis of one string.
type unicodeResult struct {
	findings []Finding
	// decoded holds ASCII text smuggled in tag characters, if any.
	decoded string
}

// analyzeUnicode looks for hidden characters, allowing the legitimate uses:
// ZWJ inside emoji sequences and joining scripts, ZWNJ in joining scripts,
// directional marks next to right-to-left text, tag characters inside
// subdivision flag sequences, and variation selectors after a base character.
func analyzeUnicode(s, where string) unicodeResult {
	rs := []rune(s)
	var res unicodeResult
	var decoded strings.Builder
	counts := map[string]int{}
	maxRun, run := 0, 0
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		prev, next := rune(0), rune(0)
		if i > 0 {
			prev = rs[i-1]
		}
		if i+1 < len(rs) {
			next = rs[i+1]
		}
		hidden := ""
		switch {
		case isTag(r):
			if !inFlagSequence(rs, i) {
				hidden = "tag"
				if r >= 0xE0020 && r <= 0xE007E {
					decoded.WriteRune(r - 0xE0000)
				}
			}
		case isBidiControl(r):
			hidden = "bidi"
		case isDirMark(r):
			if !(inScripts(prev, rtlScripts) || inScripts(next, rtlScripts) || (prev == 0 && next != 0) || isSpaceOrPunct(prev) && inScripts(next, rtlScripts)) {
				hidden = "dirmark"
			}
		case r == 0x200D: // ZWJ
			if !((isPictographic(prev) || prev == 0xFE0F || isSkinTone(prev)) && isPictographic(next)) &&
				!(inScripts(prev, joiningScripts) && (inScripts(next, joiningScripts) || unicode.IsSpace(next) || next == 0)) {
				hidden = "zero-width"
			}
		case r == 0x200C: // ZWNJ
			if !(inScripts(prev, joiningScripts) || isPersianLike(prev)) {
				hidden = "zero-width"
			}
		case isVariationSelector(r):
			if prev == 0 || isVariationSelector(prev) || unicode.IsSpace(prev) || isInvisible(prev) {
				hidden = "variation-selector"
			}
		case isInvisible(r):
			if !(r == 0xFEFF && i == 0) && !(r == 0x00AD && unicode.IsLetter(prev) && unicode.IsLetter(next)) {
				hidden = "zero-width"
			}
		case r < 0x20 && r != '\n' && r != '\t' && r != '\r', r >= 0x7f && r < 0xa0:
			if r == 0x1b {
				hidden = "escape"
			} else {
				hidden = "control"
			}
		}
		if hidden == "" {
			run = 0
			continue
		}
		counts[hidden]++
		run++
		if run > maxRun {
			maxRun = run
		}
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	if total == 0 {
		return res
	}
	sev := Medium
	switch {
	case counts["tag"] > 0, counts["bidi"] > 0, counts["escape"] > 0, counts["variation-selector"] > 1:
		sev = High
	case total >= 3 || maxRun >= 2:
		sev = High
	}
	kinds := make([]string, 0, len(counts))
	for _, k := range []string{"tag", "bidi", "escape", "zero-width", "dirmark", "variation-selector", "control"} {
		if counts[k] > 0 {
			kinds = append(kinds, k)
		}
	}
	res.findings = append(res.findings, Finding{
		Rule:     "hidden-unicode",
		Severity: sev,
		Where:    where,
		Detail:   "hidden characters: " + strings.Join(kinds, ", "),
	})
	res.decoded = decoded.String()
	return res
}

func isSkinTone(r rune) bool { return r >= 0x1F3FB && r <= 0x1F3FF }

func isPersianLike(r rune) bool { return unicode.Is(unicode.Arabic, r) }

func isSpaceOrPunct(r rune) bool { return unicode.IsSpace(r) || unicode.IsPunct(r) }

// inFlagSequence reports whether the tag at index i belongs to a well-formed
// emoji tag sequence: U+1F3F4, tag letters/digits, then U+E007F (cancel tag).
func inFlagSequence(rs []rune, i int) bool {
	start := i
	for start > 0 && isTag(rs[start-1]) {
		start--
	}
	if start == 0 || rs[start-1] != 0x1F3F4 {
		return false
	}
	end := i
	for end+1 < len(rs) && isTag(rs[end+1]) {
		end++
	}
	if rs[end] != 0xE007F || end-start < 2 || end-start > 7 {
		return false
	}
	for j := start; j < end; j++ {
		c := rs[j] - 0xE0000
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

// stripInvisible removes format characters and maps full-width ASCII so that
// phrase rules see the text a model would read.
func stripInvisible(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case isTag(r), isBidiControl(r), isDirMark(r), isVariationSelector(r), isInvisible(r), r == 0x200C, r == 0x200D:
			continue
		case r >= 0xFF01 && r <= 0xFF5E:
			b.WriteRune(r - 0xFEE0)
		case r == 0x2018 || r == 0x2019 || r == 0x201B || r == 0x2032:
			b.WriteByte('\'')
		case r == 0x201C || r == 0x201D || r == 0x2033:
			b.WriteByte('"')
		case r == 0x00A0 || r == 0x2007 || r == 0x202F || r == 0x3000:
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Sanitize removes characters that hide text from humans but not from
// models: tag characters outside flag sequences, bidi controls, and
// zero-width/invisible characters other than joiners. Legitimate emoji,
// flags and joining-script text are preserved.
func Sanitize(s string) string {
	rs := []rune(s)
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i, r := range rs {
		drop := false
		switch {
		case isTag(r):
			drop = !inFlagSequence(rs, i)
		case isBidiControl(r):
			drop = true
		case isInvisible(r):
			drop = !(r == 0xFEFF && i == 0) && r != 0x00AD
		case r >= 0xE0100 && r <= 0xE01EF:
			drop = true
		case r == 0x1b:
			drop = true
		}
		if drop {
			changed = true
			continue
		}
		b.WriteRune(r)
	}
	if !changed {
		return s
	}
	return b.String()
}
