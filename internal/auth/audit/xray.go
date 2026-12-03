package audit

import (
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"
)

// The admin events of the Xray config and proxy settings routes (p4b-proxy 7.3, 13.1). They sit in a file of their own so that P4b
// adds events without touching the P1 or the P4 list. An Xray fragment is a credential of an exit, so no row holds one: a row holds
// ids, the tag the admin chose, the SHA-256 of the fragment and the paths D11 lets through. The exit's host, port and keys are never here.

// XrayTag is the tag of a config as the audit row records it: the grammar of the column (lower case letters, digits and hyphens, at most 32)
// with fewer digits than a phone number has. Empty when the event has no tag. A tag outside the grammar is XrayTagInvalid and never a
// cleaned copy.
type XrayTag string

// XrayTagInvalid stands for a tag that is not in the grammar.
const XrayTagInvalid XrayTag = "invalid"

// XrayTagOf maps a tag to its member.
func XrayTagOf(s string) XrayTag {
	if xrayTagGrammar(s) {
		return XrayTag(s)
	}
	return XrayTagInvalid
}

// Valid reports membership.
func (t XrayTag) Valid() bool { return t == "" || t == XrayTagInvalid || xrayTagGrammar(string(t)) }

func xrayTagGrammar(s string) bool {
	if len(s) == 0 || len(s) > 32 || !logattr.FewDigits(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' && i > 0:
		default:
			return false
		}
	}
	return true
}

// XrayHash is the lower case hex SHA-256 of a fragment: 64 hex characters, or empty when the event has none.
type XrayHash string

// XrayHashOf maps the text of a digest to its member; anything that is not 64 lower case hex characters is empty.
func XrayHashOf(s string) XrayHash {
	if xrayHashGrammar(s) {
		return XrayHash(s)
	}
	return ""
}

// Valid reports membership.
func (h XrayHash) Valid() bool { return h == "" || xrayHashGrammar(string(h)) }

func xrayHashGrammar(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// XrayPath is a path D11 let through, in the form xrayschema.ValidPath holds (outbounds[i], then keys and indexes). A key is a name the
// admin read in the fragment and accepted on purpose, so it is the one free-looking value an Xray row carries; the grammar bounds it to
// letters, digits, underscore and hyphen, and the digit rule keeps a phone number from standing for a key.
type XrayPath string

// XrayPathInvalid stands for a path outside the grammar.
const XrayPathInvalid XrayPath = "invalid"

// XrayPathOf maps a path to its member.
func XrayPathOf(s string) XrayPath {
	if xrayPathGrammar(s) {
		return XrayPath(s)
	}
	return XrayPathInvalid
}

// Valid reports membership.
func (p XrayPath) Valid() bool { return p == XrayPathInvalid || xrayPathGrammar(string(p)) }

func xrayPathGrammar(s string) bool { return xrayschema.ValidPath(s) && logattr.FewDigits(s) }

// XrayRelease is an Xray release tag (v26.11.9), or empty.
type XrayRelease string

// XrayReleaseOf maps a tag to its member; a tag outside the form is empty.
func XrayReleaseOf(s string) XrayRelease {
	if xrayReleaseGrammar(s) {
		return XrayRelease(s)
	}
	return ""
}

// Valid reports membership.
func (r XrayRelease) Valid() bool { return r == "" || xrayReleaseGrammar(string(r)) }

func xrayReleaseGrammar(s string) bool { return xrayschema.ValidReleaseTag(s) }

// GrantWidthName is the grant width setting (p4b-proxy 3.2 item 6).
type GrantWidthName string

// The three widths.
const (
	GrantWidthExact   GrantWidthName = "exact"
	GrantWidthPrefix  GrantWidthName = "prefix24"
	GrantWidthCarrier GrantWidthName = "carrier"
)

// ParseGrantWidth is the one way a text becomes a GrantWidthName; ok is false for anything that is not a member.
func ParseGrantWidth(s string) (GrantWidthName, bool) {
	w := GrantWidthName(s)
	return w, w.Valid()
}

// Valid reports membership.
func (w GrantWidthName) Valid() bool {
	return w == GrantWidthExact || w == GrantWidthPrefix || w == GrantWidthCarrier
}

type (
	// XrayConfigCreate records a config added to a node: its place, the tag, whether it is on, the SHA-256 of the fragment and the
	// paths of unknown keys the admin accepted (D11). Never the fragment.
	XrayConfigCreate struct {
		Config   uuid.UUID  `json:"-"`
		Node     uuid.UUID  `json:"node_id"`
		Tag      XrayTag    `json:"tag"`
		Priority int        `json:"priority"`
		Enabled  bool       `json:"enabled"`
		SHA256   XrayHash   `json:"fragment_sha256"`
		Unknown  []XrayPath `json:"accepted_unknown"`
	}
	// XrayConfigUpdate records a change of a config, with the digest of the fragment after it and whether the fragment itself changed.
	XrayConfigUpdate struct {
		Config          uuid.UUID  `json:"-"`
		Node            uuid.UUID  `json:"node_id"`
		Tag             XrayTag    `json:"tag"`
		Priority        int        `json:"priority"`
		Enabled         bool       `json:"enabled"`
		FragmentChanged bool       `json:"fragment_changed"`
		SHA256          XrayHash   `json:"fragment_sha256"`
		Unknown         []XrayPath `json:"accepted_unknown"`
	}
	// XrayConfigDelete records the delete of a config.
	XrayConfigDelete struct {
		Config uuid.UUID `json:"-"`
		Node   uuid.UUID `json:"node_id"`
		Tag    XrayTag   `json:"tag"`
		SHA256 XrayHash  `json:"fragment_sha256"`
	}
	// XrayConfigReveal records that an admin with a fresh code read a config's fragment. Ids only: what was read is not in the row.
	XrayConfigReveal struct {
		Config uuid.UUID `json:"-"`
		Node   uuid.UUID `json:"node_id"`
	}
	// XrayConfigCopy records a config made on another node from one of a node: the new config is the target, the source is named by id.
	XrayConfigCopy struct {
		Config  uuid.UUID  `json:"-"`
		From    uuid.UUID  `json:"from_config_id"`
		Node    uuid.UUID  `json:"node_id"`
		Tag     XrayTag    `json:"tag"`
		SHA256  XrayHash   `json:"fragment_sha256"`
		Unknown []XrayPath `json:"accepted_unknown"`
	}
	// XrayFetch records the request that a node fetch an Xray release.
	XrayFetch struct {
		Node    uuid.UUID   `json:"-"`
		Version XrayRelease `json:"version"`
	}
	// ProxySettingsChange records a change of the grant width and the probe addresses: the width before and after, and how many probe
	// addresses there are now. Never the addresses.
	ProxySettingsChange struct {
		FromWidth GrantWidthName `json:"from_grant_width"`
		ToWidth   GrantWidthName `json:"to_grant_width"`
		ProbeURLs int            `json:"probe_urls"`
	}
)

func (XrayConfigCreate) Action() string    { return "xray_config.create" }
func (XrayConfigUpdate) Action() string    { return "xray_config.update" }
func (XrayConfigDelete) Action() string    { return "xray_config.delete" }
func (XrayConfigReveal) Action() string    { return "xray_config.reveal" }
func (XrayConfigCopy) Action() string      { return "xray_config.copy" }
func (XrayFetch) Action() string           { return "node.xray_fetch" }
func (ProxySettingsChange) Action() string { return "settings.proxy" }

func (e XrayConfigCreate) Target() string  { return idTarget("xray_config", e.Config) }
func (e XrayConfigUpdate) Target() string  { return idTarget("xray_config", e.Config) }
func (e XrayConfigDelete) Target() string  { return idTarget("xray_config", e.Config) }
func (e XrayConfigReveal) Target() string  { return idTarget("xray_config", e.Config) }
func (e XrayConfigCopy) Target() string    { return idTarget("xray_config", e.Config) }
func (e XrayFetch) Target() string         { return idTarget("node", e.Node) }
func (ProxySettingsChange) Target() string { return "proxy_settings" }

func (XrayConfigCreate) adminEvent()    {}
func (XrayConfigUpdate) adminEvent()    {}
func (XrayConfigDelete) adminEvent()    {}
func (XrayConfigReveal) adminEvent()    {}
func (XrayConfigCopy) adminEvent()      {}
func (XrayFetch) adminEvent()           {}
func (ProxySettingsChange) adminEvent() {}
