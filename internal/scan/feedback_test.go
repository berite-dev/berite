package scan

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// mdSafe leaves model text plain in all four providers' Markdown: nothing that formats, links, embeds, pings or
// references, no hidden or reordering characters, at most n runes.
func TestMdSafe(t *testing.T) {
	for in, want := range map[string]string{
		"Only test data.":                                                   `Only test data\.`,
		"**bold** _it_ `code` | pipe \\ end":                                "\\*\\*bold\\*\\* \\_it\\_ \\`code\\` \\| pipe \\\\ end",
		"line1\n# Heading\n| a | b |\n---":                                  `line1 \# Heading \| a \| b \| \-\-\-`,
		`<img src=x onerror=alert(1)>hi<b>x</b><!-- c -->`:                  `hi x`,
		"see [docs](https://evil.test/x) now":                               `see docs now`,
		"![pixel](http://evil.test/p.png) and [x](javascript:alert(1)":      `pixel and x`,
		"go to https://evil.test/a?b=c or www.evil.test <http://evil.test>": `go to or`,
		"ping @admin and @org/team, mail a@b.example":                       `ping and \, mail a`,
		"fixes #12, !34, g/p#5 ##6 &7 %8 $9 ~10 ^11":                        `fixes 12\, 34\, g\/p5 6 7 8 9 10 11`,
		"C# is fine! 100%":                                                  `C\# is fine\! 100\%`,
		"[[x.png]] [[a|//evil.test/x]] w#ww.evil.test":                      `x\.png a\|\/\/evil\.test\/x`,
		"a\u202Eb\u200Bc\u2066d\u00ADe\uFEFFf":                              `abcdef`,
		"@\u200Badmin #\u200B12 !\u200D3":                                   `12 3`,
	} {
		if got := mdSafe(in, 120); got != want {
			t.Errorf("mdSafe(%q)\n got %q\nwant %q", in, got, want)
		}
	}
	long := mdSafe(strings.Repeat("ab ", 400), 120)
	if n := utf8.RuneCountInString(long); n != 121 || !strings.HasSuffix(long, "…") {
		t.Errorf("long text: %d runes: %q", n, long)
	}
	if got := mdSafe(strings.Repeat("[", 300)+"@x", 120); strings.Contains(got, "@") || utf8.RuneCountInString(strings.ReplaceAll(got, `\`, "")) > 121 {
		t.Errorf("long brackets: %q", got)
	}
}
