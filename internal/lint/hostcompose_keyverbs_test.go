package lint_test

import (
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/keyops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

// words is what the stub docker recorded for `compose`.
func composeWords(r scriptResult) []string {
	rec := strings.TrimSuffix(r.read("args"), "\n")
	if rec == "" {
		return nil
	}
	return strings.Split(rec, "\n")
}

// The verbs of the key commands run exactly one thing each: the named command in the named service, with no flag a verb must
// never add. Mutations caught: another domain or service let through, the one-off name lost, a number passed on unchecked.
func TestHostComposeKeyVerbs(t *testing.T) {
	cases := []struct {
		args   []string
		prefix string   // of the one-off container; empty for a compose command that is no one-off
		after  []string // from the service word on
	}{
		{args: []string{"admin-rekey", "admin_totp"}, prefix: "ctrlz-admin-run-", after: []string{"admin-cli", "ctrlz-admin", "rekey", "admin_totp"}},
		{args: []string{"admin-rekey", "sms_cred"}, prefix: "ctrlz-admin-run-", after: []string{"admin-cli", "ctrlz-admin", "rekey", "sms_cred"}},
		{args: []string{"admin-declare-lost", "sms_cred", "3"}, prefix: "ctrlz-admin-run-",
			after: []string{"admin-cli", "ctrlz-admin", "keys", "declare-lost", "sms_cred", "--key-number", "3", "--yes"}},
		{args: []string{"keytool-rekey"}, prefix: "ctrlz-rekey-run-", after: []string{"rekey", "rekey", "user_totp"}},
		{args: []string{"keytool-declare-lost", "65535"}, prefix: "ctrlz-rekey-run-",
			after: []string{"rekey", "declare-lost", "user_totp", "--key-number", "65535", "--yes"}},
		{args: []string{"admin-key-counts", "admin_totp"}, prefix: "ctrlz-admin-run-",
			after: []string{"admin-cli", "ctrlz-admin", "keys", "status", "admin_totp", "--counts"}},
		{args: []string{"admin-key-counts", "sms_cred"}, prefix: "ctrlz-admin-run-",
			after: []string{"admin-cli", "ctrlz-admin", "keys", "status", "sms_cred", "--counts"}},
		{args: []string{"keytool-counts"}, prefix: "ctrlz-rekey-run-", after: []string{"rekey", "key-counts", "user_totp"}},
		{args: []string{"key-recreate", "api"}, after: []string{"up", "-d", "--no-deps", "--force-recreate", "--wait", "--wait-timeout", "300", "api"}},
		{args: []string{"key-recreate", "worker"}, after: []string{"up", "-d", "--no-deps", "--force-recreate", "--wait", "--wait-timeout", "300", "worker"}},
		// The verb of a repeat install: the services that bind the release directory are made anew, and no dependency of theirs.
		{args: []string{"remount", "caddy"}, after: []string{"up", "-d", "--no-deps", "--force-recreate", "caddy"}},
		{args: []string{"remount", "caddy", "hub", "postgres", "clickhouse", "valkey-api", "valkey-admin"},
			after: []string{"up", "-d", "--no-deps", "--force-recreate", "caddy", "hub", "postgres", "clickhouse", "valkey-api", "valkey-admin"}},
	}
	for _, c := range cases {
		t.Run(strings.Join(c.args, " "), func(t *testing.T) {
			r := runScript(t, scriptSpec{args: c.args, mode: "ok"})
			if r.code != 0 {
				t.Fatalf("exit %d\n%s%s", r.code, r.stdout, r.stderr)
			}
			words := composeWords(r)
			if len(words) < len(c.after) || !slices.Equal(words[len(words)-len(c.after):], c.after) {
				t.Fatalf("compose got %q, want it to end with %q", words, c.after)
			}
			before := " " + strings.Join(words[:len(words)-len(c.after)], " ") + " "
			if c.prefix != "" && !strings.Contains(before, " run --rm --no-deps -T --name "+c.prefix) {
				t.Errorf("not a named one-off: %q", before)
			}
			for _, w := range []string{" -v ", " -e ", " --env ", " --entrypoint ", " --user ", " -p ", " --privileged ", " -i ", " -t "} {
				if strings.Contains(before, w) {
					t.Errorf("a verb must never add%q: %q", w, before)
				}
			}
		})
	}
}

// Everything else is refused before docker is asked for anything.
func TestHostComposeKeyVerbsRefuse(t *testing.T) {
	for _, args := range [][]string{
		{"admin-rekey"}, {"admin-rekey", "user_totp"}, {"admin-rekey", "auth_mac"}, {"admin-rekey", "sms_cred", "x"},
		{"admin-declare-lost", "admin_totp", "1"}, {"admin-declare-lost", "sms_cred"}, {"admin-declare-lost", "sms_cred", "0"},
		{"admin-declare-lost", "sms_cred", "01"}, {"admin-declare-lost", "sms_cred", "65536"}, {"admin-declare-lost", "sms_cred", "1;id"},
		{"admin-declare-lost", "sms_cred", "1", "--yes"},
		{"keytool-rekey", "user_totp"}, {"keytool-declare-lost"}, {"keytool-declare-lost", "-1"}, {"keytool-declare-lost", "1 2"},
		{"keytool-reap", "x"},
		{"admin-key-counts"}, {"admin-key-counts", "user_totp"}, {"admin-key-counts", "auth_mac"}, {"admin-key-counts", "sms_cred", "--counts"},
		{"keytool-counts", "user_totp"}, {"key-verbs", "x"},
		{"key-recreate"}, {"key-recreate", "rekey"}, {"key-recreate", "hub"}, {"key-recreate", "postgres"}, {"key-recreate", "api", "admin"},
		{"key-recreate", "--build"},
		{"remount"}, {"remount", "api"}, {"remount", "worker"}, {"remount", "caddy", "migrate"}, {"remount", "--build"}, {"remount", "caddy hub"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			r := runScript(t, scriptSpec{args: args, mode: "ok"})
			if r.code != 12 {
				t.Errorf("exit %d, want 12\n%s%s", r.code, r.stdout, r.stderr)
			}
			if r.has("ran") || r.read("calls") != "" {
				t.Errorf("docker was called: %q %q", r.read("args"), r.read("calls"))
			}
		})
	}
}

// The verb the host asks before it changes a key: it answers 0 and starts nothing. A script without it answers 2, which is what
// the command reads as an older release.
func TestHostComposeKeyVerbsProbe(t *testing.T) {
	r := runScript(t, scriptSpec{args: []string{"key-verbs"}})
	if r.code != 0 || r.has("ran") || r.read("calls") != "" {
		t.Errorf("exit %d, docker: %q %q", r.code, r.read("args"), r.read("calls"))
	}
}

// A rekey container that an earlier run left holds the one address the tools role may log in from, so it is removed by the labels
// of this project's rekey one-offs and by nothing wider.
func TestHostComposeKeytoolReap(t *testing.T) {
	r := runScript(t, scriptSpec{args: []string{"keytool-reap"}, psOut: "abc123"})
	if r.code != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	calls := r.read("calls")
	for _, want := range []string{"label=com.docker.compose.project=ctrlz", "label=com.docker.compose.service=rekey",
		"label=com.docker.compose.oneoff=True", "rm -f abc123"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q in %q", want, calls)
		}
	}
	if !strings.Contains(r.stderr, "removed a rekey container") {
		t.Errorf("not said: %q", r.stderr)
	}
	r = runScript(t, scriptSpec{args: []string{"keytool-reap"}})
	if r.code != 0 || strings.Contains(r.read("calls"), "rm ") {
		t.Errorf("with nothing left: exit %d, %q", r.code, r.read("calls"))
	}
}

// The services that the key commands recreate are exactly the running services that mount the file or its public half. A service
// that reads a key and is not recreated would go on with the old one until its next restart, and the removal of the old key would
// then break it. Mutations caught: a service dropped from or added to a profile of keyops.
func TestKeyCommandsRecreateEveryReader(t *testing.T) {
	c := loadCompose(t)
	for _, domain := range keyring.Domains() {
		var mounted []string
		for name, s := range c.Services {
			if name == "rekey" || name == "admin-cli" { // behind a profile: never running, and it reads its files at each command
				continue
			}
			if slices.Contains(s.Secrets, "kek_"+domain) || slices.Contains(s.Secrets, "pub_"+domain) {
				mounted = append(mounted, name)
			}
		}
		p, ok := keyops.ProfileOf(domain)
		if !ok {
			t.Fatalf("no profile for %s", domain)
		}
		got := slices.Clone(p.Services)
		sort.Strings(got)
		sort.Strings(mounted)
		if !slices.Equal(got, mounted) {
			t.Errorf("%s: the key commands recreate %v, the compose file mounts it in %v", domain, got, mounted)
		}
	}
}

// A one-off whose client ended badly may have left its container: it is removed by the name of its own prefix, and these verbs
// answer 0 or 1. Mutation caught: the trap removing the admin prefix only, so a failed rekey container keeps the address.
func TestHostComposeKeyVerbsFailing(t *testing.T) {
	for args, prefix := range map[string]string{"keytool-rekey": "ctrlz-rekey-run-", "admin-rekey sms_cred": "ctrlz-admin-run-"} {
		for _, mode := range []string{"fail", "usage"} {
			r := runScript(t, scriptSpec{args: strings.Fields(args), mode: mode})
			if r.code != 1 {
				t.Errorf("%s, %s: exit %d, want 1\n%s", args, mode, r.code, r.stderr)
			}
			if !strings.Contains(r.read("calls"), "rm -f "+prefix) {
				t.Errorf("%s, %s: the container was not removed by name: %q", args, mode, r.read("calls"))
			}
		}
	}
}
