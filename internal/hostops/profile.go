package hostops

import (
	"os"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
)

// keptProfile is the CTRLZ_PROFILE of a compose.env that a host already has, "" when there is no file, no line or a name that is
// no profile. An existing server keeps the profile it has, whatever its memory would choose today: its limits are the ones it has
// been running under. The last line wins, as it does for Compose.
func keptProfile(envPath string) string {
	b, err := os.ReadFile(envPath)
	if err != nil {
		return ""
	}
	kept := ""
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimRight(line, "\r"), "="); ok && strings.TrimSpace(k) == "CTRLZ_PROFILE" {
			kept = strings.TrimSpace(v)
		}
	}
	if !hostcheck.KnownProfile(kept) {
		return ""
	}
	return kept
}
