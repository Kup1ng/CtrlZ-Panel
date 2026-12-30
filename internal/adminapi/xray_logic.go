package adminapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/iso3166"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
	"github.com/Kup1ng/CtrlZ-Shared/sharelink"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"
)

// The parts of the Xray routes that need no transaction (p4b-proxy 7.2, 7.3, 13.1): what the node reports, the location key, the paste, the
// check of a fragment and the summary a list may show. Nothing here logs, and nothing returns a fragment but the functions whose result the
// reveal route and the parse route hand on.

// xrayInfo is what the hub kept of a node's Xray and proxy state in nodes.version_info (p4b-proxy 11, "Node state"): the keys xray_version,
// xray_upgrade and proxy. A field of another type than the expected one is left out, as parseVersionInfo does, so a change on the hub's side
// shows as a missing value and never as an error of the page.
type xrayInfo struct {
	version        string
	fetched        string
	upgradeVersion string
	upgradeOK      *bool
	failedIDs      []string
	proxyListening *bool
	proxyOpen      *int
	// down is version_info.xray_down: the last Heartbeat carried the xray_down fault. The Xray page reads this; the alert row only dates it,
	// because an admin may acknowledge (close) the alert while the fault still holds.
	down bool
	// guardOff is version_info.nft_failed: the last Heartbeat carried the nft_failed fault, which keeps the Xray slots stopped on purpose.
	guardOff bool
}

func parseXrayInfo(raw []byte) xrayInfo {
	var m map[string]json.RawMessage
	var x xrayInfo
	if json.Unmarshal(raw, &m) != nil {
		return x
	}
	tag := func(b json.RawMessage) string {
		var s string
		if json.Unmarshal(b, &s) == nil && xrayschema.ValidReleaseTag(s) {
			return s
		}
		return ""
	}
	x.version = tag(m["xray_version"])
	_ = json.Unmarshal(m["xray_down"], &x.down) // a value of another type leaves it false
	_ = json.Unmarshal(m["nft_failed"], &x.guardOff)
	var up struct {
		Fetched   json.RawMessage `json:"fetched"`
		Version   json.RawMessage `json:"version"`
		OK        *bool           `json:"ok"`
		FailedIDs []string        `json:"failed_ids"`
	}
	if json.Unmarshal(m["xray_upgrade"], &up) == nil {
		x.fetched, x.upgradeVersion, x.upgradeOK = tag(up.Fetched), tag(up.Version), up.OK
		for _, id := range up.FailedIDs {
			if len(x.failedIDs) < 64 && len(id) <= 36 && isLowerHex(id) {
				x.failedIDs = append(x.failedIDs, id)
			}
		}
	}
	var px struct {
		Listening *bool `json:"listening"`
		Open      *int  `json:"open_connections"`
	}
	if json.Unmarshal(m["proxy"], &px) == nil {
		x.proxyListening = px.Listening
		if px.Open != nil && *px.Open >= 0 && *px.Open <= 1<<31-1 {
			x.proxyOpen = px.Open
		}
	}
	return x
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return s != ""
}

// tableFor is the allow-list a config of this node is judged by (7.2): the release the node reports, or the newest table while it reports
// none. A release this build has no table for cannot be judged, so it is a refusal and not a guess.
func tableFor(n store.NodeRow) (xrayschema.Table, error) {
	v := parseXrayInfo(n.VersionInfo).version
	if v == "" {
		return xrayschema.Newest(), nil
	}
	t, err := xrayschema.For(v)
	if err != nil {
		return xrayschema.Table{}, errXray(httpx.CodeXrayRejected, "release", "unknown_release")
	}
	return t, nil
}

func errXray(code, field, fieldCode string) *httpx.Error {
	status := http.StatusUnprocessableEntity
	switch code {
	case httpx.CodeXrayTooLarge:
		status = http.StatusRequestEntityTooLarge
	case httpx.CodeXrayConfigLimit, httpx.CodeTagTaken:
		status = http.StatusConflict
	}
	return httpx.New(status, code).WithFields(httpx.FieldError{Name: field, Code: fieldCode})
}

// locKey is a location key before it is looked up: the country in upper case, the city and the label as typed but trimmed.
type locKey struct{ country, city, label string }

func (k locKey) folded() (country, city, label string) {
	return k.country, strings.ToLower(k.city), strings.ToLower(k.label)
}

// locationKey judges the key of a request (SC 10.1): a country of internal/iso3166 with an optional city, or a label alone, and never
// both a label and a country. The schema has bounded each text; this decides what a key is.
func locationKey(k gen.XrayLocationKey, field string) (locKey, error) {
	bad := func() (locKey, error) { return locKey{}, errXray(httpx.CodeLocationInvalid, field, "invalid") }
	trim := func(p *string) (string, bool) {
		if p == nil {
			return "", true
		}
		s := strings.TrimSpace(*p)
		return s, s != "" && utf8.RuneCountInString(s) <= 64
	}
	city, okCity := trim(k.City)
	label, okLabel := trim(k.Label)
	if !okCity || !okLabel {
		return bad()
	}
	if k.CountryCode == nil {
		if label == "" || city != "" {
			return bad()
		}
		return locKey{label: label}, nil
	}
	country := strings.ToUpper(strings.TrimSpace(*k.CountryCode))
	if label != "" || !iso3166.Valid(country) {
		return bad()
	}
	return locKey{country: country, city: city}, nil
}

// acceptedPrefix is how xrayschema words the Diff line of an unknown path the admin accepted. The routes store the paths that a check
// really used, so a path the admin typed that matches nothing is not kept; a test holds the text.
const acceptedPrefix = "accepted as unknown by the admin: "

// fragmentChecked is the verdict of one fragment: its normal form and the accepted paths that were used, or the refusal.
type fragmentChecked struct {
	normal  secret.Bytes
	used    []string
	release string
}

// checkFragment runs the allow-list on a fragment the admin sent (7.3). A fragment that is a whole Xray configuration or one outbound
// object, and not {"outbounds": [...]}, is read as an import first: what is left out of it is the admin's to accept (accept_left_out).
func checkFragment(tbl xrayschema.Table, text string, accept []string, acceptLeftOut bool, field string) (fragmentChecked, error) {
	text = strings.TrimSpace(text)
	frag, err := extractFragment(text, acceptLeftOut, field)
	if err != nil {
		return fragmentChecked{}, err
	}
	res := tbl.Check([]byte(frag), accept)
	if len(res.Rejected) > 0 {
		return fragmentChecked{}, errXray(httpx.CodeXrayRejected, field, "rejected")
	}
	if len(res.Warnings) > 0 {
		return fragmentChecked{}, errXray(httpx.CodeXrayUnknownKeys, field, "unknown_keys")
	}
	var used []string
	for _, c := range res.Diff {
		if strings.HasPrefix(c.Msg, acceptedPrefix) {
			used = append(used, c.Path)
		}
	}
	sort.Strings(used)
	used = compactStrings(used)
	return fragmentChecked{normal: secret.TakeBytes(res.Normalized), used: used, release: tbl.Release()}, nil
}

func compactStrings(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// extractFragment leaves a fragment of the one top-level key outbounds as it is (so its repeated keys are still seen by the check) and
// takes the single candidate of anything else, which the import of 7.3 would have parsed.
func extractFragment(text string, acceptLeftOut bool, field string) (string, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &top); err != nil {
		return "", errXray(httpx.CodeXrayRejected, field, "not_json")
	}
	if _, ok := top["outbounds"]; ok && len(top) == 1 {
		return text, nil
	}
	imp, err := sharelink.FromJSON([]byte(text))
	if err != nil {
		return "", errXray(httpx.CodeXrayRejected, field, "not_a_configuration")
	}
	if len(imp.LeftOut) > 0 && !acceptLeftOut {
		return "", errXray(httpx.CodeXrayLeftOut, field, "left_out")
	}
	if len(imp.Candidates) != 1 || imp.Candidates[0].Err != nil {
		return "", errXray(httpx.CodeXrayRejected, field, "one_exit")
	}
	return string(imp.Candidates[0].Fragment), nil
}

// xrayIssues turns the findings of xrayschema into the shape of the answer, bounded.
func xrayIssues(in []xrayschema.Issue) []gen.XrayIssue {
	out := make([]gen.XrayIssue, 0, len(in))
	for _, i := range in {
		if len(out) == 256 {
			break
		}
		out = append(out, gen.XrayIssue{Path: cleanText(i.Path, 256), Msg: cleanText(i.Msg, 500)})
	}
	return out
}

func xrayChanges(in []xrayschema.Change) []gen.XrayIssue {
	out := make([]gen.XrayIssue, 0, len(in))
	for _, c := range in {
		if len(out) == 512 {
			break
		}
		out = append(out, gen.XrayIssue{Path: cleanText(c.Path, 256), Msg: cleanText(c.Msg, 500)})
	}
	return out
}

// cleanText cuts a finding to what the schema of the answer holds: no control or format character, at most n characters. The messages of
// xrayschema are fixed texts and a path names a key the admin pasted, so the cut is a guard against a key with such a character in it.
func cleanText(s string, n int) string {
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count == n {
			break
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0xad || (r >= 0x200b && r <= 0x200f) || (r >= 0x2028 && r <= 0x202e) || (r >= 0x2060 && r <= 0x206f) || r == 0xfeff || r == 0x061c || r == 0x180e || (r >= 0xe000 && r <= 0xf8ff) || r >= 0xe0000 || r == utf8.RuneError {
			r = '?'
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

// parseText turns a paste into candidates (7.3). Text that starts with `{` is a configuration or one outbound; anything else is share links.
func parseText(tbl xrayschema.Table, text string) (gen.XrayParseResult, error) {
	text = strings.TrimSpace(text)
	out := gen.XrayParseResult{Release: tbl.Release(), Candidates: []gen.XrayCandidate{}, Errors: []gen.XrayLineError{}, LeftOut: []string{}}
	var cands []sharelink.Candidate
	switch {
	case strings.HasPrefix(text, "{"):
		imp, err := sharelink.FromJSON([]byte(text))
		if err != nil {
			return out, errValidation("text", "invalid_json")
		}
		cands = imp.Candidates
		for _, k := range imp.LeftOut {
			if len(out.LeftOut) < 64 {
				out.LeftOut = append(out.LeftOut, cleanText(k, 64))
			}
		}
	default:
		var err error
		cands, err = sharelink.Links(text)
		switch err {
		case nil:
		case sharelink.ErrTooMany:
			return out, errXray(httpx.CodeXrayTooLarge, "text", "too_many_links")
		case sharelink.ErrTooLarge:
			return out, errXray(httpx.CodeXrayTooLarge, "text", "too_large")
		default:
			return out, errValidation("text", "invalid")
		}
	}
	for _, c := range cands {
		if c.Err != nil {
			if len(out.Errors) < 128 {
				out.Errors = append(out.Errors, gen.XrayLineError{Line: c.Err.Line, Msg: cleanText(c.Err.Msg, 500)})
			}
			continue
		}
		if len(out.Candidates) == 128 {
			break
		}
		res := tbl.Check(c.Fragment, nil)
		cand := gen.XrayCandidate{Line: c.Line, Note: cleanText(c.Note, 500), Protocol: cleanText(c.Protocol, 32),
			Diff: xrayChanges(res.Diff), Warnings: xrayIssues(res.Warnings), Rejected: xrayIssues(res.Rejected), Omitted: []string{}}
		for _, o := range c.Omitted {
			if len(cand.Omitted) < 64 {
				cand.Omitted = append(cand.Omitted, cleanText(o, 200))
			}
		}
		if res.OK() {
			cand.Fragment = ptr(string(res.Normalized))
		} else if len(res.Preview) > 0 {
			cand.Preview = ptr(string(res.Preview))
		}
		out.Candidates = append(out.Candidates, cand)
	}
	return out, nil
}

// summarize reads what a person tells exits apart by from a stored fragment: the protocol, the transport, the security, the server and the
// port of the first outbound. The fragment is the normal form, so the keys are in their canonical case.
func summarize(fragment []byte) gen.XrayConfigSummary {
	var doc struct {
		Outbounds []map[string]json.RawMessage `json:"outbounds"`
	}
	var s gen.XrayConfigSummary
	if json.Unmarshal(fragment, &doc) != nil || len(doc.Outbounds) == 0 {
		return s
	}
	o := doc.Outbounds[0]
	text := func(b json.RawMessage, max int) *string {
		var v string
		if json.Unmarshal(b, &v) == nil && v != "" {
			v = cleanText(v, max)
			return &v
		}
		return nil
	}
	s.Protocol = text(o["protocol"], 32)
	var stream map[string]json.RawMessage
	_ = json.Unmarshal(o["streamSettings"], &stream)
	s.Network, s.Security = text(stream["method"], 32), text(stream["security"], 32)
	if s.Network == nil {
		s.Network = text(stream["network"], 32)
	}
	var settings map[string]json.RawMessage
	_ = json.Unmarshal(o["settings"], &settings)
	hold := settings
	for _, key := range []string{"vnext", "servers"} {
		var list []map[string]json.RawMessage
		if json.Unmarshal(settings[key], &list) == nil && len(list) > 0 {
			hold = list[0]
			break
		}
	}
	s.Server = text(hold["address"], 255)
	if n := portOf(hold["port"]); n != nil {
		s.Port = n
	}
	return s
}

func portOf(b json.RawMessage) *int {
	var n int
	if json.Unmarshal(b, &n) == nil && n >= 0 && n <= 65535 {
		return &n
	}
	var str string
	if json.Unmarshal(b, &str) == nil {
		if v, err := strconv.Atoi(str); err == nil && v >= 0 && v <= 65535 {
			return &v
		}
	}
	return nil
}

// prettyFragment indents a stored fragment for the editor. The text is what jsonb wrote, so it is valid JSON; the fallback is the text.
func prettyFragment(f []byte) string {
	var b bytes.Buffer
	if err := json.Indent(&b, f, "", "  "); err != nil {
		return string(f)
	}
	return b.String()
}

// stateView is what the page shows of a config's report. A report on another fragment than the stored one is the report of the fragment
// before an edit, so it reads as pending until the node reports on the new one; a last_good report is on the running fragment, which is
// the old one by definition.
func stateView(c store.XrayConfig, st store.XrayState, ok bool) gen.XrayConfigState {
	if !ok {
		return gen.XrayConfigState{State: gen.XrayConfigStateStatePending}
	}
	at := st.ReportedAt.UTC()
	if st.SHA256 != "" && st.SHA256 != c.SHA256 && st.State != string(gen.XrayConfigStateStateLastGood) {
		return gen.XrayConfigState{State: gen.XrayConfigStateStatePending, ReportedAt: &at}
	}
	v := gen.XrayConfigState{State: gen.XrayConfigStateState(st.State), Healthy: st.Healthy, LatencyMs: st.LatencyMS, ReportedAt: &at}
	if st.Error != "" {
		v.Error = ptr(cleanText(st.Error, 500))
	}
	return v
}

func locationView(l store.AdminLocation) gen.XrayLocation {
	return gen.XrayLocation{Id: l.ID, WireId: l.WireID, CountryCode: nonEmpty(l.Country), City: nonEmpty(l.City), Label: nonEmpty(l.Label)}
}

// configView is a config as every list shows it: no fragment.
func configView(c store.XrayConfig, states map[uuid.UUID]store.XrayState) gen.XrayConfigView {
	st, ok := states[c.ID]
	return gen.XrayConfigView{
		Id: c.ID, NodeId: c.NodeID, Location: locationView(c.Location), Tag: c.Tag, Priority: c.Priority, Enabled: c.Enabled, Note: c.Note,
		SchemaVersion: c.SchemaVersion, AcceptedUnknown: append([]string{}, c.AcceptedUnknown...),
		Summary: summarize(c.Fragment.Reveal()), State: stateView(c, st, ok), CreatedAt: c.CreatedAt.UTC(), UpdatedAt: c.UpdatedAt.UTC(),
	}
}

// probeURLs judges the probe addresses of PUT /settings/proxy: one or two, http, printable ASCII, with a public host. The database holds
// the same form (proxy_settings_probe_urls_form), and a node dials each of them through an exit, so a host that names the node's own
// network is no probe of an exit.
func probeURLs(urls []string) error {
	if len(urls) < 1 || len(urls) > 2 {
		return errValidation("probe_urls", "probe_count")
	}
	seen := map[string]bool{}
	for _, raw := range urls {
		if !probeURLOK(raw) {
			return errValidation("probe_urls", "invalid")
		}
		if seen[strings.ToLower(raw)] {
			return errValidation("probe_urls", "listed_twice")
		}
		seen[strings.ToLower(raw)] = true
	}
	return nil
}

func probeURLOK(raw string) bool {
	if len(raw) < 8 || len(raw) > 255 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		// '%' is refused as the CHECK proxy_settings_probe_urls_form of migration 0114 refuses it: a zone ("%25eth0") or any escape
		// has no place in a probe address, and a route that let it through would answer with a constraint error instead of a 422.
		if raw[i] < '!' || raw[i] > '~' || raw[i] == '%' {
			return false
		}
	}
	// url.Parse lower-cases the scheme, so the prefix is checked on the text: the schema and the CHECK of the table take lower case only.
	if !strings.HasPrefix(raw, "http://") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Host == "" || u.Fragment != "" {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	host := strings.ToLower(u.Hostname())
	if a, err := netip.ParseAddr(host); err == nil {
		// A zoned address is classed public by netclass (no prefix contains it) and then fails the wire check of every node's
		// config, which would stop all later changes to every node. Every other admin address path refuses a zone as well.
		return a.Zone() == "" && netclass.IsPublic(a.Unmap())
	}
	if !strings.Contains(host, ".") || strings.HasSuffix(host, ".") || host == "localhost" {
		return false
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".test", ".invalid", ".example", ".onion"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	// The last label is a top-level domain, which has a letter. A host of digits only (127.1, 10.0.0.010) or one that starts with 0x is an
	// inet_aton form that netip refuses and a resolver on the exit side may read as a loopback or private address.
	labels := strings.Split(host, ".")
	if last := labels[len(labels)-1]; !strings.ContainsAny(last, "abcdefghijklmnopqrstuvwxyz") || strings.HasPrefix(last, "0x") {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// copyTag is the tag a copy takes on the other node: the same, or the same with a numeric suffix when the other node has it (7.3). The
// stem is cut so that the whole stays within the 32 characters of the column.
func copyTag(tag string, taken func(string) bool) (string, bool) {
	if !taken(tag) {
		return tag, true
	}
	for n := 2; n < 100; n++ {
		suffix := fmt.Sprintf("-%d", n)
		stem := tag
		if len(stem)+len(suffix) > 32 {
			stem = stem[:32-len(suffix)]
		}
		if t := stem + suffix; !taken(t) {
			return t, true
		}
	}
	return "", false
}
