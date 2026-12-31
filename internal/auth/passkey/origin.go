package passkey

import (
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
)

// Origin is the one origin a ceremony accepts: https on the host that is served now (spec 7.2, T-105). It is worked out when
// it is needed and never taken from webauthn_config.allowed_origins: only PUT /settings/webauthn writes that column, so after a
// change of the panel host it names a host that serves nothing and every ceremony would be refused while the switch still
// shows on.
func Origin(servedHost string) string { return "https://" + httpx.CanonicalHost(servedHost) }

// Covers reports whether rpID is the served host or a dot-boundary suffix of it (7.2). A browser refuses every ceremony for
// an RP ID that is neither, whatever the origin says, and the RP ID cannot follow the host by itself: passkeys are bound to it.
func Covers(rpID, servedHost string) bool {
	name := httpx.HostName(servedHost)
	return rpID == name || strings.HasSuffix(name, "."+rpID)
}
