package restore

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

const printCanary = "CANARY-restore-4b1d-do-not-print"

// printedAs says in which form got holds the canary, or "" for not at all: as text, as hex, as the numbers %v prints a []byte
// as, or as the base64 encoding/json writes.
func printedAs(got string) string {
	b := []byte(printCanary)
	for form, want := range map[string]string{
		"text":    printCanary,
		"hex":     hex.EncodeToString(b),
		"HEX":     strings.ToUpper(hex.EncodeToString(b)),
		"numbers": strings.Trim(fmt.Sprint(b[:8]), "[]"),
		"go":      "0x43, 0x41, 0x4e",
		"base64":  base64.StdEncoding.EncodeToString(b),
	} {
		if strings.Contains(got, want) {
			return form
		}
	}
	return ""
}

// printedEveryWay is v through every letter as a verb, both slog handlers and encoding/json.
func printedEveryWay(v any) map[string]string {
	out := map[string]string{}
	verbs := []string{"%+v", "%#v", "% x", "%#x", "%#q", "%+q", "%10s", "%.3s"}
	for c := 'a'; c <= 'z'; c++ {
		verbs = append(verbs, "%"+string(c), "%"+string(c-'a'+'A'))
	}
	for _, verb := range verbs {
		out[verb] = fmt.Sprintf(verb, v)
	}
	var j, t bytes.Buffer
	slog.New(slog.NewJSONHandler(&j, nil)).Info("x", "v", v)
	slog.New(slog.NewTextHandler(&t, nil)).Info("x", "v", v)
	out["slog json"], out["slog text"] = j.String(), t.String()
	// An error is fine: a value that does not encode prints nothing.
	if b, err := json.Marshal(v); err == nil {
		out["json"] = string(b)
	}
	return out
}

// Neither an opened secrets object nor the host that holds a rehearsal's passwords may print them.
//
// Mutations: Entries, rpw or chpw holding the plain bytes again (the literals below then take []byte and every verb prints them).
func TestSecretsSetAndRehearsalPasswordsDoNotPrint(t *testing.T) {
	// The detector sees what a plain map prints, so a clean result below says something.
	plain := map[string][]byte{"secrets/pg_super": []byte(printCanary)}
	for _, v := range []string{fmt.Sprintf("%v", plain), fmt.Sprintf("%s", plain), fmt.Sprintf("%x", plain)} {
		if printedAs(v) == "" {
			t.Fatalf("the detector misses %q", v)
		}
	}

	key := secret.NewBytes([]byte(printCanary))
	set := &SecretsSet{Release: "1.2.0", Entries: map[string]secret.Bytes{"secrets/pg_super": key, "compose.env": key}}
	host := &RealHost{rpw: map[string]secret.Bytes{"migrator": key}, chpw: map[string]secret.Bytes{"api": key}}
	for name, v := range map[string]any{
		"set": set, "set value": *set, "set held": struct{ s SecretsSet }{*set},
		"host": host, "host value": *host, "host held": struct{ h RealHost }{*host},
	} {
		for how, got := range printedEveryWay(v) {
			if form := printedAs(got); form != "" {
				t.Errorf("%s of the %s printed the secret as %s: %q", how, name, form, got)
			}
		}
	}
}

// An age identity's String method returns the secret key, and fmt calls it on every element of an exported slice field.
//
// Mutation: Config.Identities or Feeder.Identities declared []age.Identity again.
func TestTheRestoreIdentitiesDoNotPrint(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	ids := seal.Identities{id}
	cfg := Config{Repo: "repo", Identities: ids}
	for name, v := range map[string]any{
		"identities": ids, "config": cfg, "config pointer": &cfg, "feeder": Feeder{Identities: ids}, "held": struct{ c Config }{cfg},
	} {
		for how, got := range printedEveryWay(v) {
			// The bech32 text is upper case; %x and %X of it would be its hex.
			if strings.Contains(got, "AGE-SECRET-KEY") || strings.Contains(strings.ToLower(got), hex.EncodeToString([]byte("AGE-SECRET-KEY"))) {
				t.Errorf("%s of the %s printed an identity", how, name)
			}
		}
	}
}
