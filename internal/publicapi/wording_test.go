package publicapi_test

// The words of the public reference (T-457). The reader holds an API token, so two things are never in what they read: something a
// token cannot do, told as if it could, and a reference of the build (a spec section, a decision or task number, a part of the
// inside of the server). What they read is the public document, the Persian text of each operation and the words the page /docs/api
// adds around them; all three are judged here.
//
// A sentence may name something a token cannot do only when it says where it is done: "in the panel", «در پنل».

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/publicapi"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
)

// beyondToken is something of the panel that no token reaches: the operations that are it, and the words that name it.
type beyondToken struct {
	ops   []string
	words *regexp.Regexp
}

// sessionOnly is held to the tenant document by TestEveryOperationATokenCannotCallHasItsWords: a new operation with
// `x-ctrlz-token: none` gets its words here, and an operation that a token comes to call leaves the list.
var sessionOnly = []beyondToken{
	{[]string{"getAuthConfig", "loginPassword", "requestOtp", "loginOtp", "loginTotp", "passkeyLoginBegin", "passkeyLoginFinish", "refreshSession",
		"logout", "logoutAll", "reauth", "reauthOtpRequest", "reauthPasskeyBegin", "reauthPasskeyFinish", "register", "lookupInvite", "resetVerify",
		"resetPasskeyBegin", "resetPasskeyFinish", "resetComplete", "getMe", "listSessions", "deleteSession", "totpSetup", "totpConfirm",
		"totpDisable", "regenerateRecoveryCodes", "listPasskeys", "passkeyBegin", "passkeyFinish", "reviewPasskeys", "renamePasskey",
		"deletePasskey", "setPasskeyEnforcement"},
		regexp.MustCompile(`(?i)\bsign(ing)?[- ](in|up)\b|\bsigned[- ]in\b|\blog(in|out)\b|\blogging (in|out)\b|\b(to|can|must|you) log (in|out)\b|\bregister\b|\bforgot password\b|\bpasskey|\btotp\b|\btwo[- ]factor|\brecovery code|\bsessions\b|ورود به|کلید عبور|نشست\x{200C}ها`)},
	{[]string{"changePassword", "startPhoneChange", "confirmPhoneChange"},
		regexp.MustCompile(`(?i)\bchang(e|es|ed|ing) (of )?(the |your |a )?(password|phone)|\b(password|phone) change|تغییر گذرواژه|تغییر شماره`)},
	// The person stops the change of number an administrator asked for (the Persian words are in the group above).
	{[]string{"cancelAdminPhoneChange"}, regexp.MustCompile(`(?i)\bchange of (the |your |a )?(phone )?number\b|\bnumber change\b`)},
	{[]string{"updatePreferences"}, regexp.MustCompile(`(?i)\bpreferences\b|\bonboarding\b|\btheme\b|تنظیمات، API`)},
	{[]string{"setHomeCountries"}, regexp.MustCompile(`(?i)\bhome countr|کشور(های)? خانه`)},
	{[]string{"setRetention", "clearAccountAnalytics", "clearEndpointAnalytics"},
		regexp.MustCompile(`(?i)\bclear(s|ed|ing)? (analytics|statistics|the statistics|the activity)|\bretention (decrease|change)|\bshorter retention|پاک\x{200C}?کردن آمار`)},
	{[]string{"deleteAccount"}, regexp.MustCompile(`(?i)\bdelet(e|es|ing) (the |your |an )?account\b|حذف حساب`)},
	{[]string{"setCleanup"}, regexp.MustCompile(`(?i)\bidle (clients|addresses)|کلاینت\x{200C}های بی\x{200C}کار`)},
	{[]string{"listNotifications", "readNotification", "listAnnouncements", "readAnnouncement"},
		regexp.MustCompile(`(?i)\bnotification|\bannouncement|\bbell\b|\bbanner|اعلان`)},
	{[]string{"lockProfile", "unlockProfile"},
		regexp.MustCompile(`(?i)\bunlock(s|ing)?\b|\block password|\block_passwords|\bthe lock\b|گذرواژهٔ قفل|گذرواژه\x{200C}های قفل|قفل را باز|باز کردن قفل`)},
	{[]string{"startFilterPreview", "getFilterPreview"}, regexp.MustCompile(`(?i)\bpreview|پیش\x{200C}?نمایش`)},
	{[]string{"listIpClaims", "setIpClaimAutoDelete", "getClaimLink", "rotateClaimLink", "releaseIpClaim", "pressClaimLink"},
		regexp.MustCompile(`(?i)\bclaim|\bproves? (an |the )?address|\blinked address|\bplain dns address|اثبات`)},
	{[]string{"listShareLinks", "createShareLink", "revokeShareLink", "openShare", "createAppleProfile", "createShareAppleProfile", "downloadAppleProfile"},
		regexp.MustCompile(`(?i)\bshar(e|ing) link|\bdownload link|\bapple dns profile|پیوند اشتراک|لینک اشتراک|پیوند دانلود`)},
	{[]string{"listApiTokens", "createApiToken", "patchApiToken", "deleteApiToken"},
		regexp.MustCompile(`(?i)\b(make|making|create|creating|rename|renaming) (a |new )?token|توکن بسازید|ساختن توکن`)},
	{[]string{"listFeedback", "createFeedback"}, regexp.MustCompile(`(?i)\bfeedback\b|\bfeature request|بازخورد`)},
	{[]string{"streamAnalyticsLogs"}, regexp.MustCompile(`(?i)\breal[- ]time\b|بلادرنگ|ریل[ \x{200C}]?تایم`)},
	{[]string{"createDomainTest", "getDomainTest"}, regexp.MustCompile(`(?i)\bdomain[- ]test|آزمایش دامنه`)},
	{[]string{"getPublicFreeDns"}, regexp.MustCompile(`(?i)\bfree dns\b|DNS رایگان`)},
	// Not the bare "root certificate": a token may read it and download it.
	{[]string{"ensureBlockCertificate"}, regexp.MustCompile(`(?i)\bask(s|ed|ing)? for (the |your )?(account's )?(root )?certificate\b|درخواست (ساخت )?گواهی`)},
}

var (
	inThePanel = regexp.MustCompile(`(?i)\bin the panel\b|در پنل`)
	// A spec section, a decision (D45), a phase (P5, P4b), a task (T-457) or a rule number of the build.
	buildReference = regexp.MustCompile(`\b(P[1-8]b?|D\d{1,3}|T-\d{2,})\b|(?i:\bspec\b)|\bSC \d+\.\d|\b(RULES|PS|AUTH) \d|\bp[1-8]-[a-z]|(?i:\bround \d)`)
	// Parts of the inside of the server, which a reader cannot see and cannot use.
	insideWord  = regexp.MustCompile(`(?i)\bpostgres|\bclickhouse\b|\brow level security\b|\bassets\.Store\b|\btenant|\bhub\b|\bcompiler\b|کامپایلر|جفت گره|پردازه|هاب `)
	sentenceEnd = regexp.MustCompile(`[.!?؟]+(\s+|$)`)
	markupTag   = regexp.MustCompile(`</?[A-Za-z]+>`)
)

type readText struct{ where, text string }

// sentences splits a text at the end of each sentence; a line break inside a paragraph is a space.
func sentences(text string) []string {
	var out []string
	for _, paragraph := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n\n") {
		for _, s := range sentenceEnd.Split(strings.Join(strings.Fields(paragraph), " "), -1) {
			if s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// wordingFindings returns one line for each sentence that a token holder should not read.
func wordingFindings(texts []readText) []string {
	var out []string
	for _, t := range texts {
		for _, s := range sentences(t.text) {
			if m := buildReference.FindString(s); m != "" {
				out = append(out, t.where+": carries the build reference "+m+": "+s)
			}
			if m := insideWord.FindString(s); m != "" {
				out = append(out, t.where+": names the inside of the server ("+strings.TrimSpace(m)+"): "+s)
			}
			if inThePanel.MatchString(s) {
				continue
			}
			for _, b := range sessionOnly {
				if m := b.words.FindString(s); m != "" {
					out = append(out, t.where+": names what a token cannot do ("+m+"), and not that it is done in the panel: "+s)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// documentTexts reads every description, summary and title of a document.
func documentTexts(t *testing.T, doc []byte) []readText {
	t.Helper()
	var root map[string]any
	if err := yaml.Unmarshal(doc, &root); err != nil {
		t.Fatal(err)
	}
	var out []readText
	var walk func(where string, v any)
	walk = func(where string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				if s, ok := c.(string); ok && (k == "description" || k == "summary" || k == "title") {
					out = append(out, readText{where + "/" + k, s})
					continue
				}
				walk(where+"/"+k, c)
			}
		case []any:
			for _, c := range x {
				walk(where, c)
			}
		}
	}
	walk("public-openapi.yaml", root)
	return out
}

// pageTexts reads the Persian text of each operation and the words of the reference page in both languages. The other sections of
// api.json are the panel's own screens (the token list, the Docs index), where a session is what the reader has.
func pageTexts(t *testing.T) []readText {
	t.Helper()
	root := filepath.Join("..", "..")
	files, err := filepath.Glob(filepath.Join(root, "content", "fa", "api", "*.mdx"))
	if err != nil {
		t.Fatal(err)
	}
	var out []readText
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, readText{"content/fa/api/" + filepath.Base(f), string(b)})
	}
	if len(out) < 50 {
		t.Fatalf("%d Persian operation texts were found: the reader looks in the wrong place", len(out))
	}
	for _, lang := range []string{"en", "fa"} {
		b, err := os.ReadFile(filepath.Join(root, "packages", "i18n", "messages", lang, "api.json"))
		if err != nil {
			t.Fatal(err)
		}
		var messages map[string]any
		if err := json.Unmarshal(b, &messages); err != nil {
			t.Fatal(err)
		}
		var walk func(where string, v any)
		walk = func(where string, v any) {
			switch x := v.(type) {
			case map[string]any:
				for k, c := range x {
					walk(where+"."+k, c)
				}
			case string:
				out = append(out, readText{where, markupTag.ReplaceAllString(x, "")})
			}
		}
		for _, section := range []string{"apiDocsPage", "refNav", "reference", "tokenScopes", "errorTable"} {
			if messages[section] == nil {
				t.Fatalf("%s/api.json has no section %s: the reference page's words moved and are no longer read", lang, section)
			}
			walk(lang+"/api.json:"+section, messages[section])
		}
	}
	return out
}

// Mutation caught: a description, a Persian text or a message of the reference page names a session-only feature as if a token had
// it (the Real-Time stream in the analytics group, the lock in the profiles group, a lock password on an Endpoint change), or
// carries (P5), (D45), "spec 14.3" or a word of the server's inside.
func TestThePublicReferenceIsWrittenForATokenHolder(t *testing.T) {
	texts := documentTexts(t, api.Public())
	if len(texts) < 100 {
		t.Fatalf("%d texts were read from the public document: the reader finds too little", len(texts))
	}
	for _, f := range wordingFindings(append(texts, pageTexts(t)...)) {
		t.Error(f)
	}
}

// Mutation caught: an operation is added with `x-ctrlz-token: none` and nothing watches for its name, or one becomes callable by a
// token while the reference is still refused for naming it.
func TestEveryOperationATokenCannotCallHasItsWords(t *testing.T) {
	ops, err := apispec.Parse(api.Tenant(), ratelimit.Tenant)
	if err != nil {
		t.Fatal(err)
	}
	var want, have []string
	for _, op := range ops {
		if op.Token == "none" {
			want = append(want, op.ID)
		}
	}
	for _, b := range sessionOnly {
		have = append(have, b.ops...)
	}
	sort.Strings(want)
	sort.Strings(have)
	for _, id := range want {
		if !slices.Contains(have, id) {
			t.Errorf("a token cannot call %s, and sessionOnly has no words for it", id)
		}
	}
	for _, id := range have {
		if !slices.Contains(want, id) {
			t.Errorf("sessionOnly lists %s, which is not an operation a token cannot call", id)
		}
	}
	if len(slices.Compact(have)) != len(want) || len(want) == 0 {
		t.Errorf("%d operations listed for %d that no token calls", len(have), len(want))
	}
}

// A lock password is never sent with a token (p3-endpoints 3.3), so the reference has no member for one.
//
// Mutation caught: x-ctrlz-session-only is taken off LockPasswords, or a new request body a token may send gains a password.
func TestThePublicDocumentAsksATokenForNoPassword(t *testing.T) {
	var doc map[string]any
	if err := yaml.Unmarshal(api.Public(), &doc); err != nil {
		t.Fatal(err)
	}
	password := regexp.MustCompile(`(?i)password`)
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if props, ok := x["properties"].(map[string]any); ok {
				for name := range props {
					if password.MatchString(name) {
						t.Errorf("the public document has the member %s", name)
					}
				}
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(doc)
	for name := range doc["components"].(map[string]any)["schemas"].(map[string]any) {
		if password.MatchString(name) {
			t.Errorf("the public document has the schema %s", name)
		}
	}
}

// /docs/api draws the text of a group and the summary of an operation as they are written, with no code spans (ApiDocsScreen), so a
// mark of Markdown there reaches the customer as the mark itself.
//
// Mutation caught: a backtick in an `x-ctrlz-public-description` of a tag (the profiles group's `profile_locked`), in a tag
// description or in a summary a token operation has.
func TestThePlainTextsOfTheReferenceCarryNoCodeMarks(t *testing.T) {
	var doc struct {
		Tags []struct {
			Name        string `yaml:"name"`
			Description string `yaml:"description"`
		} `yaml:"tags"`
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(api.Public(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, tag := range doc.Tags {
		if strings.Contains(tag.Description, "`") {
			t.Errorf("the group %s shows a backtick: %s", tag.Name, tag.Description)
		}
	}
	summaries := 0
	for path, item := range doc.Paths {
		for method, node := range item {
			var op struct {
				Summary string `yaml:"summary"`
			}
			// A path's own `parameters` is a list and no operation.
			if node.Decode(&op) != nil || op.Summary == "" {
				continue
			}
			summaries++
			if strings.Contains(op.Summary, "`") {
				t.Errorf("the summary of %s %s shows a backtick: %s", method, path, op.Summary)
			}
		}
	}
	if len(doc.Tags) == 0 || summaries < 50 {
		t.Fatalf("%d groups and %d summaries were read: the reader looks in the wrong place", len(doc.Tags), summaries)
	}
}

// The error table tells a token holder to confirm a `destinations_lost` refusal with `confirm_destinations` set to true, so every
// operation that can answer it takes that member.
//
// Mutation caught: an operation names destinations_lost and its request body has no confirm_destinations (the member renamed,
// hidden from the public document, or a new writer of profile roles without it), so the recovery the table gives cannot be sent.
func TestEveryOperationThatCanLoseDestinationsTakesTheConfirmation(t *testing.T) {
	var doc struct {
		Paths      map[string]map[string]yaml.Node `yaml:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]any `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(api.Public(), &doc); err != nil {
		t.Fatal(err)
	}
	found := 0
	for path, item := range doc.Paths {
		for method, node := range item {
			var op struct {
				Description string `yaml:"description"`
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							Ref string `yaml:"$ref"`
						} `yaml:"schema"`
					} `yaml:"content"`
				} `yaml:"requestBody"`
			}
			if node.Decode(&op) != nil || !strings.Contains(op.Description, "`destinations_lost`") {
				continue
			}
			found++
			name := strings.TrimPrefix(op.RequestBody.Content["application/json"].Schema.Ref, "#/components/schemas/")
			if _, ok := doc.Components.Schemas[name].Properties["confirm_destinations"]; !ok {
				t.Errorf("%s %s can answer destinations_lost, and its body %q has no confirm_destinations", method, path, name)
			}
		}
	}
	if found == 0 {
		t.Fatal("no operation names destinations_lost: the reader looks in the wrong place")
	}
}

// The guard breaks: on the committed document with one sentence put back, and on each kind of sentence alone.
//
// Mutation caught: a pattern stops matching, the sentence split loses a sentence, or "in the panel" excuses a neighbour sentence.
func TestTheWordingGuardCanFail(t *testing.T) {
	const group = "Statistics, the Activity Log with its CSV export, and the state of the statistics behind them."
	good := string(api.Public())
	for name, put := range map[string]string{
		"the text the audit found": "Statistics, the Activity Log with its Real-Time stream and CSV export, Domain Test and the filter mode preview.",
		"a phase number":           group + " (P5)",
	} {
		broken := strings.Replace(good, group, put, 1)
		if broken == good {
			t.Fatalf("%s: the analytics group text is not in the document, so nothing was broken", name)
		}
		if len(wordingFindings(documentTexts(t, []byte(broken)))) == 0 {
			t.Errorf("%s: put into the public document and accepted", name)
		}
	}

	for _, bad := range []string{
		"A delete needs its lock password in `lock_passwords`.",
		"Profiles, their documents, the lock, and the batch jobs.",
		"Unlock the profile first.",
		"It is shown in the panel. The Real-Time stream sends each query.",
		"A host never proves an address.",
		"Every share and download link of the Endpoint ends.",
		"The unblock requests of the account (P4b 13.2).",
		"An error of spec 14.3.",
		"New Domains skips these (D45).",
		"The plan (p7-admin-ops 7.4).",
		"A label of the Endpoint (SC 3.1).",
		"It is counted under row level security.",
		"The tenant's Endpoints.",
		"گذرواژهٔ قفل را در `lock_passwords` بدهید.",
		"میزبان هیچ\u200cوقت نشانی را اثبات نمی\u200cکند.",
		"آزمایش دامنه را اجرا کنید.",
		"Ask for the account's root certificate first.",
		"پیش از آن درخواست ساخت گواهی بدهید.",
	} {
		if len(wordingFindings([]readText{{"planted", bad}})) == 0 {
			t.Errorf("accepted: %s", bad)
		}
	}
	for _, fine := range []string{
		"A locked profile can be read and copied.",
		"A change that would stop a locked profile from applying to a device is refused: make it in the panel.",
		"Unlock the profile in the panel.",
		"Names under `.ir` are not covered, because their registration date is not published.",
		"IPv4 /16 or narrower, at most 1,000 rules, RFC 3339 and SHA-256.",
		"پیوند دانلودی که در پنل ساخته\u200cاید از کار می\u200cافتد.",
	} {
		if got := wordingFindings([]readText{{"planted", fine}}); len(got) != 0 {
			t.Errorf("refused: %v", got)
		}
	}
}

// The three marks of the tenant document that make the public one differ, on a document small enough to read.
//
// Mutation caught: a session-only member stays (also one written inline, or one that stays in `required`), the public text of a group
// or of an operation is not taken, the public name is not taken everywhere, or a mark is printed.
func TestGenerateWritesTheTokenHoldersView(t *testing.T) {
	const tenant = `openapi: 3.1.0
info: {version: 1.2.3-p9}
tags:
  - {name: things, description: For a session., x-ctrlz-public-description: For a token.}
paths:
  /things:
    post:
      tags: [things]
      operationId: makeThing
      description: With a lock password.
      x-ctrlz-public-description: Without one.
      x-ctrlz-token: write
      requestBody: {content: {application/json: {schema: {$ref: "#/components/schemas/Body"}}}}
components:
  schemas:
    Secret: {type: string, x-ctrlz-session-only: true}
    Body:
      x-ctrlz-public-name: Plain
      type: object
      required: [name, secret]
      properties:
        name: {type: string}
        secret: {$ref: "#/components/schemas/Secret"}
        inline: {type: string, x-ctrlz-session-only: true}
`
	out, err := publicapi.Generate([]byte(tenant))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Info struct {
			Version string `yaml:"version"`
		} `yaml:"info"`
		Tags []struct {
			Description string `yaml:"description"`
		} `yaml:"tags"`
		Components struct {
			Schemas map[string]struct {
				Required   []string       `yaml:"required"`
				Properties map[string]any `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	plain, ok := doc.Components.Schemas["Plain"]
	if !ok || len(doc.Components.Schemas) != 1 {
		t.Fatalf("the schemas are not the one under its public name:\n%s", out)
	}
	if len(plain.Properties) != 1 || plain.Properties["name"] == nil || !slices.Equal(plain.Required, []string{"name"}) {
		t.Errorf("a session-only member is left:\n%s", out)
	}
	text := string(out)
	if doc.Info.Version != "1.2.3" || len(doc.Tags) != 1 || doc.Tags[0].Description != "For a token." ||
		!strings.Contains(text, "description: Without one.") || strings.Contains(text, "With a lock password") ||
		!strings.Contains(text, "#/components/schemas/Plain") || strings.Contains(text, "x-ctrlz-public") || strings.Contains(text, "session-only") {
		t.Errorf("not the view of a token holder:\n%s", out)
	}

	clash := strings.Replace(tenant, "    Secret:", "    Plain: {type: string}\n    Secret:", 1)
	if _, err := publicapi.Generate([]byte(clash)); err == nil {
		t.Error("a public name that another schema has was accepted")
	}
}
