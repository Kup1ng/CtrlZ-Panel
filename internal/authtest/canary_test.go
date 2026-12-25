package authtest

import (
	"regexp"
	"strings"
	"testing"
)

// The canary check must not depend on what a random number generator drew. "09121" is the prefix
// of a Tehran mobile number and five hex digits of a UUID are as likely to spell it as any other
// five, which failed a full CI run once. A secret in the text is still found.
func TestScrubNoiseHidesRandomIdsAndClocksButNotSecrets(t *testing.T) {
	line := `{"time":"2026-11-14T04:57:07.498467+03:30","level":"INFO","msg":"sms sent","id":"01a1d7aa-573c-774e-a2ba-091213706079"}`
	if got := ScrubNoise(line); strings.Contains(got, "09121") || strings.Contains(got, "2026") || strings.Contains(got, "a2ba") {
		t.Errorf("a UUID or a clock value is still in the text: %s", got)
	}
	if got := ScrubNoise(line); !strings.Contains(got, `"msg":"sms sent"`) {
		t.Errorf("the scrub took more than the noise: %s", got)
	}
	leak := line + ` {"msg":"to 09121234567","id":"01a1d7aa-573c-774e-a2ba-091213706079"}`
	if !strings.Contains(ScrubNoise(leak), "09121234567") {
		t.Error("a phone number written beside a UUID was scrubbed away")
	}
	// AssertTextClean passes the first line and would flag the second.
	AssertTextClean(t, "a log", line, "09121", "+9891")
}

// The same for the text of a table row: "837204" sat in the microseconds of the created_at that an audit row and its notification
// share. The row is as Postgres prints it, the jsonb value has the other form of a time.
func TestRowNoiseHidesTimesAndIdsButNotACodeBesideThem(t *testing.T) {
	scrub := func(row string) string { return regexp.MustCompile("(?i)"+rowNoise).ReplaceAllString(row, " ") }
	row := `(01a1d7aa-573c-774e-a2ba-091283720413,password_changed,"{""at"": ""2026-12-25T12:40:11.837204Z""}","2026-12-25 12:40:11.837204+00")`
	got := scrub(row)
	if strings.Contains(got, "837204") || strings.Contains(got, "a2ba") {
		t.Errorf("a time or a UUID is still in the row: %s", got)
	}
	if !strings.Contains(got, "password_changed") {
		t.Errorf("the scrub took more than the noise: %s", got)
	}
	for _, leak := range []string{`"{""code"": ""837204""}"`, `"code 837204, 2026-12-25 12:40:11.5+00"`, "837204"} {
		if !strings.Contains(scrub(strings.Replace(row, "password_changed", leak, 1)), "837204") {
			t.Errorf("a code the program wrote was scrubbed away: %s", leak)
		}
	}
}
