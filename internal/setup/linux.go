package setup

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

// The setup code of scripts/client/ctrlz-linux.sh (p6-ops 9.9, T-367): base64url of one line of JSON. It is a code and not arguments of the
// command, because a DoH path token in an argument is in the process list and the shell history; the script reads it from standard input.
//
// The format is the script's, not ours to change alone: parse_code refuses an unknown key, a repeated key, a second line and any character
// outside its set, and linux_script_test.go feeds these codes to it.

// linuxCode is the JSON. The order of the fields is the order of the text (primary before fallback, SC 8a.8).
type linuxCode struct {
	// V is the version of the format. The script refuses any other.
	V        int    `json:"v"`
	Host     string `json:"host"`
	Primary  string `json:"primary"`
	Fallback string `json:"fallback"`
	// DoHPath is "/<token>", and only the DoH code has it: a DoT code must not carry a secret it has no use for.
	DoHPath string `json:"doh_path,omitempty"`
	// CAPEM is in every code while the hub has a zone CA, because the tenant side cannot tell a private zone from a public one and the
	// certificate is public. The script installs it only with --trust-ca.
	CAPEM    string `json:"ca_pem,omitempty"`
	PrevZone string `json:"prev_zone,omitempty"`
}

// LinuxDoTCode is the code of a DNS over TLS install. It holds no secret.
func LinuxDoTCode(v ResolverView) (string, error) { return linuxSetupCode(v, false) }

// LinuxDoHCode is the code of a DNS over HTTPS install (--doh). It holds the DoH token, so it is as secret as the DoH URL.
func LinuxDoHCode(v ResolverView) (string, error) { return linuxSetupCode(v, true) }

func linuxSetupCode(v ResolverView, doh bool) (string, error) {
	if !v.Ready {
		return "", ErrNotReady
	}
	c := linuxCode{
		V: 1, Host: v.Host, Primary: v.Legacy.DNS1.String(), Fallback: v.Legacy.DNS2.String(),
		CAPEM: v.ZoneCAPEM, PrevZone: v.PrevZone,
	}
	if doh {
		// The path of the URL the view gives, so the client of the code is the client of the page. The client label is in the host.
		path, ok := strings.CutPrefix(v.DoHURL, "https://"+v.Host)
		if !ok {
			return "", bad("DoH URL")
		}
		c.DoHPath = path
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw) + "\n", nil
}
