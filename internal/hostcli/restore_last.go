package hostcli

import (
	"errors"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// parseLast reads `--last LINE:HASH` (p7-admin-ops 9.4): the newest catalog line the owner trusts, taken from the off-site copy. "" is no anchor. After a
// server compromise the thief holds sign.key, and a signed `secrets` line made with it is encrypted to the public recipients, so nothing but this anchor tells
// a restore where the owner's chain ends: the verified chain stops at the line, the secrets object is the newest up to it, and a forged line after it is
// never read (13.4 item 2).
func parseLast(v string) (*catalog.Anchor, error) {
	if v == "" {
		return nil, nil
	}
	n, h, ok := strings.Cut(v, ":")
	num, err := strconv.ParseInt(n, 10, 64)
	if !ok || err != nil || num < 1 || len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" {
		return nil, errors.New("--last takes LINE:HASH, a line number and the 64 hex characters of its hash")
	}
	return &catalog.Anchor{N: num, Hash: h}, nil
}
