package parse

import "testing"

// The forms a manifest of parts may take, and those it may not. Only the number is read from a line.
//
// Mutations: a gap accepted; a repeat counted as a part of its own; "01" or "+1" read as 1; a line with a second word read; a name of another list read.
func TestPartsReadsOnlyNamesOfTheList(t *testing.T) {
	const stem = "phishing-domains-ACTIVE"
	for text, want := range map[string]int{
		"phishing-domains-ACTIVE1.txt\n":                                                                                        1,
		"phishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE2.txt\n":                                                          2,
		"phishing-domains-ACTIVE2.txt\r\nphishing-domains-ACTIVE1.txt":                                                          2,
		"phishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE2.txt\n":                            2,
		"\ufeff./phishing-domains-ACTIVE1.txt\n\n/a/b/phishing-domains-ACTIVE2.txt\nhttps://h/x/phishing-domains-ACTIVE3.txt\n": 3,
	} {
		if n, err := Parts([]byte(text), stem, 8); err != nil || n != want {
			t.Errorf("%q: %d, %v, want %d", text, n, err, want)
		}
	}
	for _, text := range []string{
		"",
		"\n \n",
		"phishing-domains-ACTIVE2.txt\n",
		"phishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE3.txt\n",
		"phishing-domains-ACTIVE1.txt\nphishing-domains-ACTIVE9.txt\n",
		"phishing-domains-ACTIVE0.txt\n",
		"phishing-domains-ACTIVE01.txt\n",
		"phishing-domains-ACTIVE+1.txt\n",
		"phishing-domains-ACTIVE.txt\n",
		"phishing-domains-ACTIVE1.txt.gz\n",
		"xphishing-domains-ACTIVE1.txt\n",
		"phishing-domains-INACTIVE1.txt\n",
		"# parts\nphishing-domains-ACTIVE1.txt\n",
		"d41d8cd98f00b204e9800998ecf8427e phishing-domains-ACTIVE1.txt\n",
		"phishing-domains-ACTIVE1.txt d41d8cd98f00b204e9800998ecf8427e\n",
		"phishing-domains-ACTIVE1.txt\nfoo\n",
	} {
		if n, err := Parts([]byte(text), stem, 8); CodeOf(err) != CodeText {
			t.Errorf("%q: %d, %v, want a refusal", text, n, err)
		}
	}
}
