package lint_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/internal/seccompgen"
)

// The mount lint of p6-ops 3.3 and 9.5 (O2b).
//
// composekeys_test.go holds each service's volume entries to an exact table; this file holds the host directories of the panel host to the
// table of the spec itself (composeHostMounts), read the other way round: for each directory, which services bind it and who may write it. Every
// service runs as 65532, and a directory the worker writes (the bundles, the catalogue and GeoIP files, the inbox, the host firewall's node file)
// is trusted by whoever reads it only as far as the reader opens it read-only. So the lint judges four facts, whatever a per-service table says:
//
//  1. Every absolute bind of the file is a row of composeHostMounts for that service, written the way the row says (read-only, or plain for the
//     one that may write), and every row is in the file, so a directory that stopped being mounted does not leave a row behind that excuses a
//     later mount.
//  2. /srv/ctrlz/hostfw is the worker's alone, and only the worker writes any of the directories the worker writes: the hub in particular holds no
//     writable bind but the NTS directory, because `probes` sets its own egress and a hub that ran foreign code must not widen it (9.5).
//  3. The three private files of P6 (acme_key, catalog_key, egress_proxy) are mounted by the worker and by no other service, and the worker mounts no
//     *_intake_key: the worker seals an issued key to the public halves and cannot open it again (3.3).
//  4. The seccomp profile the file names exists, and its rules are the ones of 9.5 (internal/seccompgen judges them).

// composeP6PrivateSecrets are the three private files of 3.3.
var composeP6PrivateSecrets = []string{"acme_key", "catalog_key", "egress_proxy"}

// composeMountProblems judges the host mounts and the P6 secrets of a Compose file's text.
func composeMountProblems(text string) []string {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return []string{"docker-compose.yml: " + err.Error()}
	}
	var out []string
	seen := map[string]map[string]bool{} // path -> service -> mounted
	services := composeMap(doc["services"])
	names := make([]string, 0, len(services))
	for name := range services {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		s := composeMap(services[name])
		vols, _ := composeStrings(s["volumes"])
		for _, v := range vols {
			parts := strings.Split(v, ":")
			src := parts[0]
			if !strings.HasPrefix(src, "/") {
				continue
			}
			mayWrite, listed := composeHostMounts[src][name]
			if !listed {
				out = append(out, name+" mounts the host directory "+src+", which p6-ops 3.3 does not give it")
				continue
			}
			if seen[src] == nil {
				seen[src] = map[string]bool{}
			}
			seen[src][name] = true
			readOnly := len(parts) == 3 && parts[2] == "ro"
			plain := len(parts) == 2
			switch {
			case mayWrite && !plain:
				out = append(out, name+" mounts "+src+" with a mode; the directory it may write is written in the plain form")
			case !mayWrite && !readOnly:
				out = append(out, name+" mounts "+src+" writable, and p6-ops 3.3 gives it read-only")
			}
		}
		secrets, _ := composeStrings(s["secrets"])
		for _, sec := range secrets {
			for _, private := range composeP6PrivateSecrets {
				if sec == private && name != "worker" {
					out = append(out, name+" mounts the secret "+sec+", which only the worker may (p6-ops 3.3)")
				}
			}
			if name == "worker" && strings.HasSuffix(sec, "_intake_key") {
				out = append(out, "worker mounts the secret "+sec+": it seals to the public halves and must not open what it sealed (p6-ops 3.3)")
			}
		}
	}
	for path, who := range composeHostMounts {
		for svc := range who {
			if !seen[path][svc] {
				out = append(out, "the table of p6-ops 3.3 has "+svc+" mount "+path+" and the file does not")
			}
		}
	}
	// Fact 2, read from the file: who writes a directory the worker writes. The per-row flags above already refuse a writable bind that the
	// table does not give, so what is left to state is the hostfw row and the hub.
	for path, who := range composeHostMounts {
		if path == "/srv/ctrlz/hostfw" && (len(who) != 1 || !who["worker"]) {
			out = append(out, "/srv/ctrlz/hostfw is the worker's alone (p6-ops 9.5), the table lists "+strings.Join(mapKeys(who), ", "))
		}
		if who["hub"] && path != "/etc/chrony/ctrlz-nts" {
			out = append(out, "the hub writes "+path+", which only the NTS directory may be (p6-ops 9.5)")
		}
	}
	sort.Strings(out)
	return out
}

func mapKeys(m map[string]bool) []string {
	var k []string
	for key := range m {
		k = append(k, key)
	}
	sort.Strings(k)
	return k
}

func TestComposeHostMountsAreThoseOfTheSpec(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if p := composeMountProblems(string(b)); len(p) != 0 {
		t.Fatalf("%s", strings.Join(p, "\n"))
	}
}

// TestComposeHostMountsLintCanFail plants each break in the real file and requires the words of its own clause.
func TestComposeHostMountsLintCanFail(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	good := string(b)
	replace := func(old, new string) func(string) string {
		return func(s string) string {
			if strings.Count(s, old) != 1 {
				t.Fatalf("the text %q occurs %d times in the real file", old, strings.Count(s, old))
			}
			return strings.Replace(s, old, new, 1)
		}
	}
	// after adds lines right after the first line that holds marker, as the next lines of the same list.
	after := func(marker, lines string) func(string) string {
		return func(s string) string {
			i := strings.Index(s, marker)
			if i < 0 {
				t.Fatalf("no line with %q", marker)
			}
			j := i + strings.Index(s[i:], "\n") + 1
			return s[:j] + lines + s[j:]
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(string) string
		want   string
	}{
		{"hostfw mounted by the hub", after("      - /srv/ctrlz/bundles:/srv/ctrlz/bundles:ro\n      - /srv/ctrlz/catalog:/srv/ctrlz/catalog:ro\n", "      - /srv/ctrlz/hostfw:/srv/ctrlz/hostfw\n"), "hub mounts the host directory /srv/ctrlz/hostfw"},
		{"hostfw mounted by the admin", after("      - /srv/ctrlz/inbox:/srv/ctrlz/inbox\n      - /etc/ctrlz/trust:/etc/ctrlz/trust:ro\n", "      - /srv/ctrlz/hostfw:/srv/ctrlz/hostfw:ro\n"), "admin mounts the host directory /srv/ctrlz/hostfw"},
		{"hostfw lost by the worker", replace("      - /srv/ctrlz/hostfw:/srv/ctrlz/hostfw\n", ""), "worker mount /srv/ctrlz/hostfw and the file does not"},
		{"hostfw read-only in the worker", replace("      - /srv/ctrlz/hostfw:/srv/ctrlz/hostfw\n", "      - /srv/ctrlz/hostfw:/srv/ctrlz/hostfw:ro\n"), "the directory it may write is written in the plain form"},
		{"the hub writes the bundles", replace("      - /srv/ctrlz/bundles:/srv/ctrlz/bundles:ro\n      - /srv/ctrlz/catalog:/srv/ctrlz/catalog:ro\n", "      - /srv/ctrlz/bundles:/srv/ctrlz/bundles\n      - /srv/ctrlz/catalog:/srv/ctrlz/catalog:ro\n"), "hub mounts /srv/ctrlz/bundles writable"},
		{"the api writes the GeoIP files", replace("      - /srv/ctrlz/geoip:/srv/ctrlz/geoip:ro\n    # pub_invite_sign", "      - /srv/ctrlz/geoip:/srv/ctrlz/geoip\n    # pub_invite_sign"), "api mounts /srv/ctrlz/geoip writable"},
		{"the admin writes the trust files", replace("      - /srv/ctrlz/inbox:/srv/ctrlz/inbox\n      - /etc/ctrlz/trust:/etc/ctrlz/trust:ro\n", "      - /srv/ctrlz/inbox:/srv/ctrlz/inbox\n      - /etc/ctrlz/trust:/etc/ctrlz/trust\n"), "admin mounts /etc/ctrlz/trust writable"},
		{"the worker mounts the host's /etc", after("      - /srv/ctrlz/hostfw:/srv/ctrlz/hostfw\n", "      - /etc:/host-etc:ro\n"), "worker mounts the host directory /etc"},
		{"the api mounts the catalogue", after("      - api_spool:/spool\n", "      - /srv/ctrlz/catalog:/srv/ctrlz/catalog:ro\n"), "api mounts the host directory /srv/ctrlz/catalog"},
		{"the hub's NTS directory moved back into the release", replace("      - /etc/chrony/ctrlz-nts:/var/lib/ctrlz/nts\n", "      - ../../deploy/chrony/nts:/var/lib/ctrlz/nts\n"), "hub mount /etc/chrony/ctrlz-nts and the file does not"},
		{"the admin mounts the acme private key", replace("kek_invite_sign, wildcard_intake_pub, web_intake_pub, acme_key_pub]", "kek_invite_sign, wildcard_intake_pub, web_intake_pub, acme_key_pub, acme_key]"), "admin mounts the secret acme_key"},
		{"the hub mounts the catalogue signing key", replace("block_root_key, spool_key, clickhouse_ingest_password, spool_key_prev]", "block_root_key, spool_key, clickhouse_ingest_password, spool_key_prev, catalog_key]"), "hub mounts the secret catalog_key"},
		{"the api mounts the egress proxy", replace("valkey_password_api, kek_user_totp, kek_otp_delivery, kek_auth_mac, kek_doh_token, pub_invite_sign]", "valkey_password_api, kek_user_totp, kek_otp_delivery, kek_auth_mac, kek_doh_token, pub_invite_sign, egress_proxy]"), "api mounts the secret egress_proxy"},
		{"the worker mounts an intake key", replace("acme_key, acme_key_pub, catalog_key, egress_proxy, wildcard_intake_pub, web_intake_pub]", "acme_key, acme_key_pub, catalog_key, egress_proxy, wildcard_intake_pub, web_intake_pub, wildcard_intake_key]"), "worker mounts the secret wildcard_intake_key"},
	} {
		mutated := tc.mutate(good)
		if mutated == good {
			t.Errorf("%s: the plant changed nothing", tc.name)
			continue
		}
		p := composeMountProblems(mutated)
		found := false
		for _, line := range p {
			found = found || strings.Contains(line, tc.want)
		}
		if !found {
			t.Errorf("%s: no problem says %q; got %v", tc.name, tc.want, p)
		}
	}
	// The table itself, by what a table edit could open: hostfw given to a second service, and the hub made a writer of another directory.
	for name, edit := range map[string]func(){
		"hostfw shared":     func() { composeHostMounts["/srv/ctrlz/hostfw"]["hub"] = false },
		"the hub may write": func() { composeHostMounts["/srv/ctrlz/bundles"]["hub"] = true },
	} {
		path := "/srv/ctrlz/hostfw"
		if name == "the hub may write" {
			path = "/srv/ctrlz/bundles"
		}
		old, had := composeHostMounts[path]["hub"]
		edit()
		p := strings.Join(composeMountProblems(good), "\n")
		if had {
			composeHostMounts[path]["hub"] = old
		} else {
			delete(composeHostMounts[path], "hub")
		}
		if !strings.Contains(p, "alone") && !strings.Contains(p, "which only the NTS directory may be") {
			t.Errorf("%s: a table edit went unnoticed: %s", name, p)
		}
	}
}

// TestComposeSeccompProfile holds the committed profile to the rules of 9.5 on every system (the generator's own output is compared on
// Linux by tools/genseccomp, since moby's DefaultProfile is a Linux-only function).
func TestComposeSeccompProfile(t *testing.T) {
	root := repoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "deploy", "compose", "seccomp.json"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := seccompgen.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := seccompgen.Verify(p); err != nil {
		t.Fatal(err)
	}
	// The planted breaks of a hand edit: x32 back, and the arch map back.
	for name, edit := range map[string]func([]byte) []byte{
		"the x86 sub-architectures back": func(b []byte) []byte {
			return []byte(strings.Replace(string(b), "\"SCMP_ARCH_X86_64\"\n", "\"SCMP_ARCH_X86_64\",\n\t\t\"SCMP_ARCH_X32\"\n", 1))
		},
		"an archMap back": func(b []byte) []byte {
			return []byte(strings.Replace(string(b), "\"architectures\"", "\"archMap\": [{\"architecture\": \"SCMP_ARCH_X86_64\", \"subArchitectures\": []}],\n\t\"architectures\"", 1))
		},
	} {
		mutated := edit(b)
		if string(mutated) == string(b) {
			t.Fatalf("%s: the plant changed nothing", name)
		}
		q, err := seccompgen.Parse(mutated)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if seccompgen.Verify(q) == nil {
			t.Errorf("%s: Verify accepted the profile", name)
		}
	}
}
