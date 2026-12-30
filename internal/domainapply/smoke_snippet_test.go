package domainapply

import (
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// scripts/compose-smoke.sh shows on the pinned Caddy that the snippet of this tool is read and its pair served (p6-ops 5.11). It
// writes the snippet itself, so its two lines and the file names have to stay this tool's own. Catches: a change of the snippet or
// of the pair's names here that leaves the smoke proving the old form.
func TestTheComposeSmokeWritesTheSnippetOfThisTool(t *testing.T) {
	b, err := os.ReadFile("../../scripts/compose-smoke.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	_, rest, found := strings.Cut(s, "caddy_put \"$host.caddy\" <<EOF\n")
	body, _, closed := strings.Cut(rest, "EOF\n")
	if !found || !closed {
		t.Fatal("compose-smoke.sh writes no snippet: the handshake check is gone")
	}
	id := uuid.MustParse("00000000-0000-7000-8000-000000000001")
	if got := strings.NewReplacer("$kind", "panel", "$sid", id.String()).Replace(body); got != snippetText(certcheck.Panel, id) {
		t.Errorf("the smoke writes %q, the tool writes %q", got, snippetText(certcheck.Panel, id))
	}
	crt, key := pairNames(certcheck.Panel, id)
	for _, want := range []string{`caddy_put "$kind.$sid.crt"`, `caddy_put "$kind.$sid.key"`, "sid=" + id.String()} {
		if !strings.Contains(s, want) {
			t.Errorf("compose-smoke.sh lacks %s, so its pair is not %s and %s", want, crt, key)
		}
	}
}
