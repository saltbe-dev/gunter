package termsafe

import "testing"

func TestClean(t *testing.T) {
	cases := map[string]string{
		"plain":                       "plain",
		"a\x1b[31mred\x1b[0m":         `a\ered\e`,
		"x\x1b]0;title\x07y":          `x\ey`,
		"x\x1b]8;;http://e\x1b\\link": `x\elink`,
		"zero​width":                  `zero\u{200B}width`,
		"bidi‮gnp.exe":                `bidi\u{202E}gnp.exe`,
		"tag\U000E0041":               `tag\u{E0041}`,
		"line1\nline2\r":              `line1\nline2\r`,
		"bell\a":                      `bell\u{7}`,
		"c1\u009b31m":                 `c1\u{9B}31m`,
		"emoji ok 👍 ação 日本":          "emoji ok 👍 ação 日本",
		string([]byte{0xff, 'a'}):     `\xffa`,
	}
	for in, want := range cases {
		if got := Clean(in, 0); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Clean("abcdef", 3); got != "abc…" {
		t.Errorf("truncate: %q", got)
	}
}
