package realrun

import (
	"strings"
	"testing"
	"unicode"
)

// Catches: a letter or a digit of an entry reaching the log of a public job, in any script or through a word of the closed list
// that happens to be a name; and a byte that is not UTF-8 shown as it came.
func TestShapeKeepsNothingOfAnEntry(t *testing.T) {
	for in, want := range map[string]string{
		"secret-site.example.com":               "aaaaaa-aaaa.aaaaaaa.aaa",
		"0.0.0.0 bad99.xn--p1ai":                "9.9.9.9 aaa99.aa--a9aa",
		"||secret.cn^$important,third-party":    "||aaaaaa.aa^$important,third-party",
		"||ads^":                                "||aaa^",
		"||all^$all":                            "||aaa^$all",
		"@@||secret*.com^$dnsrewrite=1.2.3.4":   "@@||aaaaaa*.aaa^$aaaaaaaaaa=9.9.9.9",
		"ads":                                   "aaa",
		"cn":                                    "aa",
		"all.domain.name":                       "aaa.aaaaaa.aaaa",
		"name,all":                              "aaaa,aaa",
		"x@cn":                                  "a@aa",
		"      - domain:cn":                     "      - domain:aa",
		"      - full:secret.org:@ads,@cn":      "      - full:aaaaaa.aaa:@ads,@cn",
		"      - include:category-ads-all":      "      - include:aaaaaaaa-aaa-aaa",
		"      - \"domain:secret.com:@secret\"": "      - \"domain:aaaaaa.aaa:@aaaaaa\"",
		"  - name: category-ai-!cn":             "  - name: aaaaaaaa-aa-!aa",
		"    length: 12":                        "    length: 99",
		"    attrs: [ads]":                      "    attrs: [aaa]",
		"lists:":                                "lists:",
		"    rules:":                            "    rules:",
		"# Number of entries: 1234":             "# Number of entries: 9999",
		"# Last modified: 24 Dec 2026 07:34":    "# Last modified: 99 aaa 9999 99:99",
		"! Title: Secret filter":                "! Title: aaaaaa aaaaaa",
		"# Version: 2026.1224.0734.25":          "# Version: 9999.9999.9999.99",
		"# secret.example was removed":          "# aaaaaa.aaaaaaa aaa aaaaaaa",
		"سایت۱۲.ایران":                          "aaaa99.aaaaa",
		"سَلام":                                 "aaaaa",
		"ab\xc7\xc8.com\r":                      "aa\ufffd.aaa\r",
	} {
		if got := shape([]byte(in)); got != want {
			t.Errorf("shape(%q) = %q, want %q", in, got, want)
		}
	}
	// The property itself, on lines made of the letters of two entries and every byte of the formats.
	for _, frame := range []string{"%", "||%^", "@@|%^$all,%", "0.0.0.0 % %", "      - domain:%:@%", "      - regexp:^%\\.%$", "%,%$%", "  - name: %", "/%/$%"} {
		in := strings.ReplaceAll(frame, "%", "zqj7گ۴")
		for _, r := range strings.ReplaceAll(shape([]byte(in)), "domain", "") {
			if strings.ContainsRune("zqj7گ۴", r) || (unicode.IsLetter(r) && r > unicode.MaxASCII) {
				t.Errorf("shape(%q) keeps %q: %q", in, r, shape([]byte(in)))
			}
		}
	}
}

// Catches: a shape that is not cut, and one that the CI runner or r1-pin would act on.
func TestQuotedShapeIsCutAndInert(t *testing.T) {
	long := quotedShape([]byte(strings.Repeat("a.", 400)))
	if want := `"` + strings.Repeat("a.", shapeWidth/2) + `"`; long != want {
		t.Errorf("long line: %s", long)
	}
	got := quotedShape([]byte("##[error]x ::set r1-pin\x1b\n"))
	if strings.Contains(got, "##[") || strings.Contains(got, "::") || strings.ContainsAny(got, "\x1b\n") || !strings.Contains(got, `\x1b`) {
		t.Errorf("not inert: %s", got)
	}
}
