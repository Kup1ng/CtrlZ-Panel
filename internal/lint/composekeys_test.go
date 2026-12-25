package lint_test

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Rule exposure-is-declared, the Compose half (round 16, admin-r16-4, rebuilt for admin-r16-17).
//
// The invariant: nothing a service can be given by the Compose file is outside a list somebody read. The
// lints of this directory decode the file into a struct of the fields seen so far, and yaml.v3 drops every
// other key, so `volumes`, `privileged`, `pid`, `devices`, a `sysctls` of any other kind, `userns_mode`, `extra_hosts` and a
// `cap_add` outside caddy passed unseen: a later edit that bound ../../secrets into the internet-facing api,
// or mounted the Docker socket, or made valkey privileged, kept every Compose test green. The secrets rule
// (TestComposeKeyFilesFollowTheDomains, TestComposeSecretsAreFiles) reads the `secrets:` list only, which a
// bind mount of the same files does not touch. The first version of this lint then accepted every value of
// `security_opt`, `tmpfs`, `user`, `build`, `ulimits` and `ports` (it knew the key names only) and never looked
// inside the top-level `volumes`, `networks` and `secrets`, so `seccomp:unconfined` on the api, a named volume
// declared as a bind of the Docker socket through `driver_opts`, `driver: host` and `build.context: /` passed.
//
// What it judges: the whole document as generic data (anchors and merges resolved), so nothing is dropped, and
// every key AND value that gives a container more than the image's default, against closed tables:
//
//  1. The top level holds only name, services, networks, volumes, secrets and x-* extension fields. A
//     top-level volume has NO content at all (a named volume; a driver, driver_opts, external or name makes it
//     a bind of something); a top-level network holds only driver (bridge), internal, enable_ipv6, its fixed bridge name in driver_opts and an ipam
//     of subnet and ip_range; a top-level secret holds only `file`, a name under the secrets directory
//     variable and nothing else.
//  2. A service holds only the keys of composeServiceKeys. Anything else (privileged, pid, ipc, uts, devices,
//     userns_mode, extra_hosts, cgroup_parent, group_add, include, extends, configs, a key not
//     yet invented) fails, whatever its value.
//  3. The keys that widen what a container may do take their values from closed tables, exactly: security_opt
//     (no-new-privileges, and the seccomp profile of p6-ops 9.5 on every service), cap_drop (ALL, and every service has it), sysctls (net.mptcp.enabled "0", and every service with a network of its
//     own has it: the container's namespace starts with MPTCP on, p6-ops 9.5), read_only (true), cap_add, network_mode, user, tmpfs, build, ports, ulimits,
//     shm_size, profiles and volumes (the entries of each service). A service that is not in a table may have
//     none of that key.
//  4. Whatever the tables say, no volume source may be the secrets directory (or hold the word), the Docker
//     socket or a path outside the repository, and every bind mount of a host path is read-only, except the host directories of p6-ops 3.3 that
//     composeHostMounts gives a service to write (composemounts_test.go holds that table to the spec). These hold if
//     someone edits the tables.
//  5. Every named volume, network, secret and dependency a service uses is declared, and every secret entry of
//     a service is a plain name (the long form can name a target path or a mode).
//  6. Every service that has a network of its own names its resolver (`dns`), exactly as its row of the table says (p6-ops 9.5):
//     Docker's embedded DNS forwards the names of a non-internal network from the host's namespace, past every row of the firewall
//     table, unless the container is given a server to forward to. The worker, which resolves names outside the stack, names the
//     pinned resolvers of the host through the variables CTRLZ_WORKER_DNS1 to 3, and no service keeps the embedded resolver's own way out. The address is judged by where it sits, and not only by its text: a service whose networks are all
//     internal may use any address (nothing leaves), and a service with a network that has a route out needs an address inside the
//     subnet of an internal network it joins, outside that network's ip_range and not the fixed address of any service, so the
//     forward stays on-link on a bridge that has no way out. A renumbered subnet, a network added to a service, or a service on
//     Compose's implicit `default` network makes the address off-link, and the forward would leave by the default route in plaintext.
//
// What it does not judge: the values of logging, image, mem_limit, pids_limit and stop_grace_period (the value
// gives no reach, or another lint judges it: environment is composeenv_test.go, and command, entrypoint and
// healthcheck are composecmd_test.go, closed tables since round 17), and a file that is not
// docker-compose.yml. The tables are the review: a new volume, capability or port is a line here with its
// reason. Each clause has its own planted break in TestComposeKeysLintCanFail, named by the words the clause
// puts in its problem, so a clause that is deleted fails the plant of its own even when a table still refuses it.

// composeSeccompOpt is the security_opt entry that gives a service the profile of tools/genseccomp (p6-ops 9.5).
const composeSeccompOpt = "seccomp=./seccomp.json"

// composeServiceKeys are the keys a service may have.
var composeServiceKeys = map[string]string{
	"build": "judged by composeTables.Build", "image": "", "command": "", "entrypoint": "", "environment": "",
	"secrets": "plain names only", "volumes": "judged by composeTables.Volumes", "networks": "", "ports": "judged by composeTables.Ports",
	"depends_on": "", "healthcheck": "", "restart": "", "logging": "", "security_opt": "judged exactly", "cap_drop": "judged exactly",
	"cap_add": "judged by composeTables.CapAdd", "read_only": "judged exactly", "pids_limit": "", "mem_limit": "",
	"user": "judged by composeTables.User", "stop_grace_period": "", "profiles": "judged by composeTables.Profiles",
	"network_mode": "judged by composeTables.NetworkMode", "tmpfs": "judged by composeTables.Tmpfs",
	"shm_size": "judged by composeTables.ShmSize", "ulimits": "judged by composeTables.Ulimits",
	"pull_policy": "judged by composeTables.PullPolicy",
	"dns":         "judged by composeTables.DNS",
	"sysctls":     "judged exactly",
}

// composeTables are the closed tables the lint judges against; the real ones are realComposeTables.
type composeTables struct {
	CapAdd      map[string][]string
	NetworkMode map[string]string
	Volumes     map[string][]string
	User        map[string]string
	Tmpfs       map[string][]string
	Build       map[string]map[string]string
	Ports       map[string][]string
	Ulimits     map[string]any
	ShmSize     map[string]string
	Profiles    map[string][]string
	PullPolicy  map[string]string
	DNS         map[string][]string
}

func valkeyZoneVolumes(zone string) []string {
	return []string{
		"valkey_" + zone + "_data:/data",
		"./valkey/valkey.conf:/etc/valkey/valkey.conf:ro",
		"./valkey/start.sh:/etc/valkey/start.sh:ro",
		"./valkey/maintain.sh:/etc/valkey/maintain.sh:ro",
		"./valkey/sweep.lua:/etc/valkey/sweep.lua:ro",
		"../../internal/ratelimit/lua:/etc/valkey/lua:ro",
	}
}

// composeNoDNS is the value of dns of a service that resolves no outside name and has only internal networks (the x-no-external-dns anchor
// of the file). caddy and hub are on a bridge with a route out, so each has an unassigned address of an internal network it joins instead:
// the forward then stays on that bridge whatever the host's firewall table holds (p6-ops 9.5).
var (
	composeNoDNS    = []string{"192.0.2.53"}
	composeCaddyDNS = []string{"10.213.78.253"} // app, above its ip_range, apart from caddy's 10.213.78.200
	composeHubDNS   = []string{"10.213.77.253"} // backend, above its ip_range, apart from .200 to .203
	// The worker resolves names outside the stack, so it names the pinned resolvers of the host, from compose.env (p6-ops 9.5). Its first is
	// required, the others default to it. The row is the exact text: the file's own interpolation is not evaluated here.
	composeWorkerDNS = []string{
		"${CTRLZ_WORKER_DNS1:?set CTRLZ_WORKER_DNS1 in .env to the address of a domestic resolver (p6-ops 9.5), not a loopback address}",
		"${CTRLZ_WORKER_DNS2:-${CTRLZ_WORKER_DNS1}}",
		"${CTRLZ_WORKER_DNS3:-${CTRLZ_WORKER_DNS1}}",
	}
	// What an entrypoint that owns a directory as root and then drops to its user needs, and nothing else.
	composeServerDirCaps = []string{"CHOWN", "SETUID", "SETGID", "FOWNER", "DAC_OVERRIDE"}
)

func realComposeTables() composeTables {
	return composeTables{
		// The capability each service adds back after dropping all of them.
		// postgres and clickhouse start as root to own their data directory and then drop to the server user (setuid, setgid).
		CapAdd: map[string][]string{
			"caddy": {"NET_BIND_SERVICE"}, "caddy-init": {"CHOWN"},
			"postgres": composeServerDirCaps, "clickhouse": composeServerDirCaps,
		},
		// The service that has no network of its own.
		NetworkMode: map[string]string{"caddy-init": "none"},
		// Every volume entry of every service, exactly. A bind mount is read-only; a named volume is one of the
		// top-level volumes.
		Volumes: map[string][]string{
			// p6-catalog 3.3: the GeoIP files the worker writes, read-only.
			"api":        {"api_spool:/spool", "/srv/ctrlz/geoip:/srv/ctrlz/geoip:ro"},
			"caddy-init": {"caddy_data:/data", "caddy_config:/config", "hub_spool:/spool"},
			"caddy":      {"./caddy/Caddyfile:/etc/caddy/Caddyfile:ro", "./caddy/claim:/etc/caddy/claim:ro", "caddy_data:/data", "caddy_config:/config"},
			// P4 10.4: the apply step reads the current .env (read-only: it prints the new one, the script renames it into place) and
			// fills the Caddy data volume with the certificate pairs and snippets of the two hosts.
			"domain-apply": {composeEnvFileBind, "caddy_data:/caddy-data"},
			"postgres": {
				"pgdata:/var/lib/postgresql",
				"./postgres/postgresql.conf:/etc/postgresql/postgresql.conf:ro",
				"./postgres/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro",
				"./postgres/initdb:/docker-entrypoint-initdb.d:ro",
				"../../migrations/postgres/bootstrap:/ctrlz-bootstrap:ro",
				"./postgres/entrypoint.sh:/ctrlz-postgres/entrypoint.sh:ro",
				"./postgres/watchdog.sh:/ctrlz-postgres/watchdog.sh:ro",
				// p7-admin-ops 9.2: the archive command and the two volumes of the backup (TestBackupReach holds who else may not mount them).
				"./postgres/archive.sh:/ctrlz-postgres/archive.sh:ro",
				"walarchive:/walarchive",
				"backup_staging:/backup-staging",
			},
			// P4 3.3: the hub writes hub_tls.spki to hub_public, admin reads it; both read the signed bundles and root.json. The host directories are
			// p6-ops 3.3 (composeHostMounts holds who may bind each, and how): the hub reads the bundles, the catalogue tables and the trust files
			// and writes the NTS leaf.
			"hub": {
				"hub_public:/var/lib/ctrlz/hub_public", "/srv/ctrlz/bundles:/srv/ctrlz/bundles:ro", "/srv/ctrlz/catalog:/srv/ctrlz/catalog:ro",
				"/etc/ctrlz/trust:/etc/ctrlz/trust:ro", "artifacts:/var/lib/ctrlz/artifacts:ro", composeNTSBind,
				"../../deploy/chrony/nts-mark:/var/lib/ctrlz/nts-mark:ro", "hub_spool:/var/lib/ctrlz/hub-spool",
			},
			// P4 6.5: the compiler, which runs in the worker, writes the artifact store; the hub reads it. P6 (p6-ops 3.3, 9.5): the worker writes the
			// bundles, the catalogue and GeoIP files, the inbox and the host firewall's node file, and reads the trust files and the firewall's state.
			"worker": {
				"artifacts:/var/lib/ctrlz/artifacts", "/srv/ctrlz/bundles:/srv/ctrlz/bundles", "/srv/ctrlz/catalog:/srv/ctrlz/catalog",
				"/srv/ctrlz/geoip:/srv/ctrlz/geoip", "/srv/ctrlz/inbox:/srv/ctrlz/inbox", "/srv/ctrlz/hostfw:/srv/ctrlz/hostfw",
				"/etc/ctrlz/trust:/etc/ctrlz/trust:ro", "/var/lib/ctrlz-host:/var/lib/ctrlz-host:ro",
			},
			"admin": {
				"hub_public:/var/lib/ctrlz/hub_public:ro", "/srv/ctrlz/bundles:/srv/ctrlz/bundles:ro", "/srv/ctrlz/geoip:/srv/ctrlz/geoip:ro",
				"/srv/ctrlz/inbox:/srv/ctrlz/inbox", "/etc/ctrlz/trust:/etc/ctrlz/trust:ro",
			},
			"clickhouse": {
				"chdata:/var/lib/clickhouse",
				"./clickhouse/ctrlz.xml:/etc/clickhouse-server/config.d/ctrlz.xml:ro",
				"./clickhouse/users.xml:/etc/clickhouse-server/users.d/ctrlz-users.xml:ro",
				"backups:/backups", // the disk of the backup (p7-admin-ops 9.2)
				"./clickhouse/client.sh:/ctrlz-clickhouse/client.sh:ro", // the host tool's client, which reads the password file itself (B6)
			},
			"valkey-api":   valkeyZoneVolumes("api"),
			"valkey-admin": valkeyZoneVolumes("admin"),
		},
		// The user a service runs as, where the file sets one (the image's own user otherwise). caddy-init is
		// the one root container, for one chown.
		User: map[string]string{
			"caddy": "65532:65532", "caddy-init": "0:0", "web-panel": "65532:65532", "web-admin": "65532:65532",
			"valkey-api": "999:999", "valkey-admin": "999:999",
		},
		// A tmpfs the container writes to: the Valkey zones' /tmp, which holds the ACL file for the length of one read,
		// and the one scratch directory of each web container (its root is read-only and Next writes nothing else).
		Tmpfs: map[string][]string{
			"web-panel":    {"/tmp"},
			"web-admin":    {"/tmp"},
			"valkey-api":   {"/tmp:size=1m,mode=0700,uid=999,gid=999"},
			"valkey-admin": {"/tmp:size=1m,mode=0700,uid=999,gid=999"},
		},
		// What a build may name: the image of the Go services, from the repository root.
		Build: map[string]map[string]string{"migrate": {"context": "../..", "dockerfile": "deploy/docker/Dockerfile"}},
		// The only published ports of the stack: the front door and the hub's node port (TestComposePublishesNoDatabasePort holds the same fact).
		Ports: map[string][]string{"caddy": {"${CTRLZ_HTTP_PORT:-80}:80", "${CTRLZ_HTTPS_PORT:-443}:443"}, "hub": {"9443:9443"}},
		// clickhouse opens many files; it is the one service that raises a limit.
		Ulimits:  map[string]any{"clickhouse": map[string]any{"nofile": map[string]any{"soft": 262144, "hard": 262144}}},
		ShmSize:  map[string]string{"postgres": "${PG_SHM_SIZE:-512m}"},
		Profiles: map[string][]string{"rekey": {"tools"}, "domain-apply": {"tools"}, "admin-cli": {"admin-cli"}},
		// The Panel image and the two web images are bare names a registry would resolve (admin-r17-4): every
		// service that runs one is never pulled. imagePullProblems holds the same fact from the image side.
		PullPolicy: map[string]string{
			"api": "never", "admin": "never", "admin-cli": "never", "worker": "never", "hub": "never", "migrate": "never", "migrate-analytics": "never", "rekey": "never", "domain-apply": "never",
			"web-panel": "never", "web-admin": "never",
		},
		// The resolver of every service that resolves no name outside the stack: TEST-NET-1, which the host firewall drops (special4), so
		// Docker's embedded resolver answers the Compose names and sends nothing out. caddy and hub are the two on a bridge with a route out,
		// where that drop is only as good as the host table: each has an unassigned address of an internal network it joins. caddy-init has network_mode none and no resolver at all.
		DNS: map[string][]string{
			"caddy": composeCaddyDNS, "api": composeNoDNS, "admin": composeNoDNS, "admin-cli": composeNoDNS, "hub": composeHubDNS, "migrate": composeNoDNS, "migrate-analytics": composeNoDNS, "rekey": composeNoDNS,
			"domain-apply": composeNoDNS, "web-panel": composeNoDNS, "web-admin": composeNoDNS, "postgres": composeNoDNS, "clickhouse": composeNoDNS,
			"valkey-api": composeNoDNS, "valkey-admin": composeNoDNS,
			// Not black-holed: it resolves the DDNS host names tenants enter and the SMS gateways, through the pinned resolvers its egress row allows.
			"worker": composeWorkerDNS,
		},
	}
}

// composeAllowedTop are the top-level keys.
var composeAllowedTop = map[string]bool{"name": true, "services": true, "networks": true, "volumes": true, "secrets": true}

// composeSecretFile is the one shape a top-level secret's file may have: a name under the secrets directory.
var composeSecretFile = regexp.MustCompile(`^\$\{CTRLZ_SECRETS_DIR:-\.\./\.\./secrets\}/[a-z0-9_]+$`)

func composeMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func composeStrings(v any) ([]string, bool) {
	l, ok := v.([]any)
	if !ok {
		return nil, v == nil
	}
	var out []string
	for _, x := range l {
		s, ok := x.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func composeSameStrings(a, b []string) bool {
	a, b = append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}

// composeNames returns the names a service lists under `networks` or `depends_on`, which are a list or a map.
func composeNames(v any) []string {
	var out []string
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	case map[string]any:
		for k := range x {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// composeOnlyKeys reports each key of m that is not in allowed.
func composeOnlyKeys(what string, m map[string]any, allowed ...string) []string {
	var out []string
	for k := range m {
		ok := false
		for _, a := range allowed {
			ok = ok || a == k
		}
		if !ok {
			out = append(out, fmt.Sprintf("%s has the key %s, which is not on the list", what, k))
		}
	}
	return out
}

// composeBridgeNames are the fixed bridge names of the networks (p6-ops 9.5): the host firewall table and the operator name an
// interface, and Docker's br-<hash> changes with every re-create. They are the only network driver option the file may carry,
// and a network carries its own name and no other, so a driver option cannot point a network at docker0 or at a host bridge.
var composeBridgeNames = map[string]string{
	"ingress": "br-cz-ingress", "hub_ingress": "br-cz-hubin", "web": "br-cz-web", "app": "br-cz-app",
	"egress": "br-cz-egress", "vk_api": "br-cz-vkapi", "vk_admin": "br-cz-vkadm", "backend": "br-cz-backend",
}

func composeBridgeNameProblems(name string, raw any) []string {
	want := composeBridgeNames[name]
	if raw == nil {
		return []string{fmt.Sprintf("the network %s has no driver_opts, want the bridge name %s", name, want)}
	}
	opts := composeMap(raw)
	out := composeOnlyKeys("the driver_opts of "+name, opts, "com.docker.network.bridge.name")
	if got := opts["com.docker.network.bridge.name"]; got != want {
		out = append(out, fmt.Sprintf("the network %s has the bridge name %v, want %s", name, got, want))
	}
	return out
}

// composeTopLevelProblems judges the top-level volumes, networks and secrets (rule point 1) and returns the names
// each declares.
func composeTopLevelProblems(doc map[string]any) (problems []string, volumes, networks, secrets map[string]bool) {
	volumes, networks, secrets = map[string]bool{}, map[string]bool{}, map[string]bool{}
	for name, raw := range composeMap(doc["volumes"]) {
		volumes[name] = true
		if raw != nil {
			problems = append(problems, fmt.Sprintf("the top-level volume %s has content (%v): a named volume is declared with no options, since a driver or driver_opts makes it a bind of any host path", name, raw))
		}
	}
	for name, raw := range composeMap(doc["networks"]) {
		networks[name] = true
		n := composeMap(raw)
		if raw != nil && n == nil {
			problems = append(problems, "the network "+name+" is not a mapping")
			continue
		}
		problems = append(problems, composeOnlyKeys("the network "+name, n, "driver", "internal", "enable_ipv6", "ipam", "driver_opts")...)
		problems = append(problems, composeBridgeNameProblems(name, n["driver_opts"])...)
		if d, ok := n["driver"]; ok && d != "bridge" {
			problems = append(problems, fmt.Sprintf("the network %s has driver %v: only bridge is allowed", name, d))
		}
		for _, k := range []string{"internal", "enable_ipv6"} {
			if v, ok := n[k]; ok {
				if _, isBool := v.(bool); !isBool {
					problems = append(problems, fmt.Sprintf("the network %s has %s %v, want a boolean", name, k, v))
				}
			}
		}
		if ipam, ok := n["ipam"]; ok {
			m := composeMap(ipam)
			problems = append(problems, composeOnlyKeys("the ipam of "+name, m, "config")...)
			cfg, _ := m["config"].([]any)
			for _, c := range cfg {
				problems = append(problems, composeOnlyKeys("an ipam config of "+name, composeMap(c), "subnet", "ip_range")...)
			}
		}
	}
	for name, raw := range composeMap(doc["secrets"]) {
		secrets[name] = true
		s := composeMap(raw)
		problems = append(problems, composeOnlyKeys("the secret "+name, s, "file")...)
		if f, _ := s["file"].(string); !composeSecretFile.MatchString(f) {
			problems = append(problems, fmt.Sprintf("the secret %s has file %v, want a name under ${CTRLZ_SECRETS_DIR:-../../secrets}", name, s["file"]))
		}
	}
	return problems, volumes, networks, secrets
}

// composeHostMounts is p6-ops 3.3's table of the host directories a service may bind, as the mount lint holds it: for each absolute host
// path, the services that may mount it and whether that service may write (true) or only read (false). Every service runs as 65532, so a
// host directory owned by 65532 is writable by every one that mounts it read-write, and this table is the only thing that says which one. A
// service that is not listed under a path may not bind it at all, a listed one may not write unless it is marked true, and a path that is
// not here is "outside the repository" for everybody.
//
// hostfw is the worker's alone, read-write: it holds the node file the host firewall reads as root. The hub must not write it, because
// `probes` sets the hub's own egress and a hub that ran foreign code would then widen it (p6-ops 9.5). The inbox is the one directory two
// services write (the admin puts an uploaded file there, the worker takes it). ctrlz-nts is the hub's alone, read-write: the NTS leaf that
// chrony reads, owned by 65532 with the group chrony belongs to.
var composeHostMounts = map[string]map[string]bool{
	"/srv/ctrlz/bundles":    {"worker": true, "hub": false, "admin": false},
	"/srv/ctrlz/catalog":    {"worker": true, "hub": false},
	"/srv/ctrlz/geoip":      {"worker": true, "api": false, "admin": false},
	"/srv/ctrlz/inbox":      {"worker": true, "admin": true},
	"/srv/ctrlz/hostfw":     {"worker": true},
	"/etc/ctrlz/trust":      {"hub": false, "admin": false, "worker": false},
	"/var/lib/ctrlz-host":   {"worker": false},
	"/etc/chrony/ctrlz-nts": {"hub": true},
}

// composeNTSBind is the hub's one writable bind of the NTS leaf and key of the panel host's chrony (p4-nodes 12, T-411; p6-ops 3.3, 9.5). A
// named volume would put the files where only the container runtime sees them, and the release tree (deploy/chrony/nts before P6) is
// replaced by an upgrade, so the directory is the host's own. It is named in full under composeHostMounts, so "a bind mount is read-only"
// still holds for every other entry and for this one under any other service or with a mode written.
const composeNTSBind = "/etc/chrony/ctrlz-nts:/var/lib/ctrlz/nts"

// composeEnvFileBind is domain-apply's read-only mount of the current .env. On a release the file is /etc/ctrlz/compose.env, outside the
// release (p6-ops 3.3, 9.2), so the path is a variable that file sets, with the .env of the Compose directory as the default. It is the one
// bind whose source is a variable.
const (
	composeEnvFileSrc  = "${CTRLZ_ENV_FILE:-./.env}"
	composeEnvFileBind = composeEnvFileSrc + ":/compose/.env:ro"
)

// composeVolumeProblems judges the volume entries of one service: the exact table, then the clauses that hold
// whatever the table says (rule point 4 and the declared-volume half of point 5).
func composeVolumeProblems(name string, vols []string, table []string, named map[string]bool) []string {
	var out []string
	if !composeSameStrings(vols, table) {
		out = append(out, fmt.Sprintf("%s mounts %v, the table allows %v", name, vols, table))
	}
	for _, v := range vols {
		parts := strings.Split(v, ":")
		if strings.HasPrefix(v, composeEnvFileSrc+":") {
			// The variable has a colon of its own (${VAR:-default}), which the split above cuts in two.
			parts = append([]string{composeEnvFileSrc}, strings.Split(v[len(composeEnvFileSrc)+1:], ":")...)
		}
		src := parts[0]
		lower := strings.ToLower(src)
		isBind := strings.HasPrefix(src, ".") || strings.HasPrefix(src, "/") || strings.HasPrefix(src, "~") || strings.Contains(src, "$")
		switch {
		case strings.Contains(lower, "secret") || strings.Contains(lower, "docker.sock") || strings.Contains(lower, "/var/run") || strings.Contains(lower, "/run/"):
			out = append(out, fmt.Sprintf("%s mounts %s: the secrets directory and the Docker socket are never a volume", name, v))
		case !isBind:
			if !named[src] {
				out = append(out, fmt.Sprintf("%s mounts the volume %s, which the file does not declare", name, src))
			}
		default:
			// A bind is read-only, except a host directory of composeHostMounts that this service may write, written in the plain form of
			// two parts (a mode of rw would be a second way to say the same thing, and the exact table cannot see the difference).
			mayWrite, listed := composeHostMounts[src][name]
			if (len(parts) < 3 || parts[len(parts)-1] != "ro") && !(listed && mayWrite && len(parts) == 2) {
				out = append(out, fmt.Sprintf("%s mounts the host path %s writable: a bind mount is read-only", name, v))
			}
			if listed && !mayWrite && (len(parts) < 3 || parts[len(parts)-1] != "ro") {
				out = append(out, fmt.Sprintf("%s mounts %s, which p6-ops 3.3 gives it read-only", name, v))
			}
			// One of two homes only: the compose directory, or a directory of the repository two levels up; and the host directories of 3.3 a
			// service is listed for, and the .env variable of domain-apply.
			switch {
			case strings.HasPrefix(src, "/"):
				if !listed {
					out = append(out, fmt.Sprintf("%s mounts %s, a host path outside the repository and outside the list of p6-ops 3.3", name, src))
				}
			case src == composeEnvFileSrc:
				if name != "domain-apply" {
					out = append(out, fmt.Sprintf("%s mounts %s, a host path outside the repository", name, src))
				}
			case strings.HasPrefix(src, "~") || strings.Contains(src, "$") || strings.Count(src, "../") > 2 ||
				(strings.HasPrefix(src, "../") && !strings.HasPrefix(src, "../../")):
				out = append(out, fmt.Sprintf("%s mounts %s, a host path outside the repository", name, src))
			}
		}
	}
	return out
}

// composeKeyProblems judges the text of a Compose file against the real tables.
func composeKeyProblems(text string) []string {
	return composeKeyProblemsWith(text, realComposeTables())
}

// composeKeyProblemsWith is composeKeyProblems against the tables it is given.
func composeKeyProblemsWith(text string, tb composeTables) []string {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return []string{"docker-compose.yml: " + err.Error()}
	}
	var out []string
	for k := range doc {
		if !composeAllowedTop[k] && !strings.HasPrefix(k, "x-") {
			out = append(out, "the top level has the key "+k+", which is not on the list")
		}
	}
	services := composeMap(doc["services"])
	if len(services) == 0 {
		return append(out, "the file has no services")
	}
	top, named, nets, secs := composeTopLevelProblems(doc)
	out = append(out, top...)
	fixed := composeFixedAddrs(services)
	for name, raw := range services {
		s := composeMap(raw)
		for key := range s {
			if _, ok := composeServiceKeys[key]; !ok {
				out = append(out, fmt.Sprintf("%s has the key %s, which is not on the list of service keys", name, key))
			}
		}
		// security_opt: no-new-privileges and the seccomp profile of p6-ops 9.5 on every service, network_mode or not: network_mode none still
		// gives a container a loopback of its own, and seccomp applies to each process. The profile is the one file next to the Compose file
		// (Compose reads it itself), never another path and never unconfined (O2b-r1-6).
		wantOpt := []string{"no-new-privileges:true", composeSeccompOpt}
		if got, plain := composeStrings(s["security_opt"]); !plain || !composeSameStrings(got, wantOpt) {
			out = append(out, fmt.Sprintf("%s has security_opt %v, want exactly %v (the seccomp profile is p6-ops 9.5's, on every service)", name, s["security_opt"], wantOpt))
		}
		// Every service drops every capability, with no exception (a service that forgot the key kept Docker's default set, NET_RAW included).
		if got, plain := composeStrings(s["cap_drop"]); !plain || !composeSameStrings(got, []string{"ALL"}) {
			out = append(out, fmt.Sprintf("%s has cap_drop %v, want [ALL]", name, s["cap_drop"]))
		}
		// A service with a namespace of its own turns MPTCP off in it. caddy-init, on network_mode none, opens no socket and has no row for it.
		if _, hasMode := s["network_mode"]; !hasMode {
			if !reflect.DeepEqual(s["sysctls"], map[string]any{"net.mptcp.enabled": "0"}) {
				out = append(out, fmt.Sprintf("%s has sysctls %v, want exactly net.mptcp.enabled: \"0\" (a new namespace starts with MPTCP on)", name, s["sysctls"]))
			}
		} else if v, ok := s["sysctls"]; ok {
			out = append(out, fmt.Sprintf("%s has sysctls %v and a network_mode, which Docker may refuse; it opens no socket, leave them out", name, v))
		}
		if v, ok := s["read_only"]; ok && v != true {
			out = append(out, fmt.Sprintf("%s has read_only %v, want true", name, v))
		}
		if v, ok := s["cap_add"]; ok {
			got, plain := composeStrings(v)
			if !plain || !composeSameStrings(got, tb.CapAdd[name]) {
				out = append(out, fmt.Sprintf("%s adds the capabilities %v, the table allows %v", name, v, tb.CapAdd[name]))
			}
		}
		if v, ok := s["network_mode"]; ok {
			if str, _ := v.(string); str == "" || str != tb.NetworkMode[name] {
				out = append(out, fmt.Sprintf("%s has network_mode %v, the table allows %q", name, v, tb.NetworkMode[name]))
			}
		}
		if v, ok := s["user"]; ok {
			if str, _ := v.(string); str == "" || str != tb.User[name] {
				out = append(out, fmt.Sprintf("%s runs as %v, the table allows %q", name, v, tb.User[name]))
			}
		}
		if v, ok := s["tmpfs"]; ok {
			got, plain := composeStrings(v)
			if !plain || !composeSameStrings(got, tb.Tmpfs[name]) {
				out = append(out, fmt.Sprintf("%s has the tmpfs %v, the table allows %v", name, v, tb.Tmpfs[name]))
			}
		}
		if v, ok := s["build"]; ok {
			got := map[string]string{}
			for k, x := range composeMap(v) {
				got[k], _ = x.(string)
			}
			if !reflect.DeepEqual(got, tb.Build[name]) {
				out = append(out, fmt.Sprintf("%s builds %v, the table allows %v", name, v, tb.Build[name]))
			}
		}
		if v, ok := s["ports"]; ok {
			got, plain := composeStrings(v)
			if !plain || !composeSameStrings(got, tb.Ports[name]) {
				out = append(out, fmt.Sprintf("%s publishes %v, the table allows %v", name, v, tb.Ports[name]))
			}
		}
		if v, ok := s["ulimits"]; ok && !reflect.DeepEqual(v, tb.Ulimits[name]) {
			out = append(out, fmt.Sprintf("%s has ulimits %v, the table allows %v", name, v, tb.Ulimits[name]))
		}
		if v, ok := s["shm_size"]; ok && v != tb.ShmSize[name] {
			out = append(out, fmt.Sprintf("%s has shm_size %v, the table allows %q", name, v, tb.ShmSize[name]))
		}
		if v, ok := s["pull_policy"]; ok {
			if str, _ := v.(string); str == "" || str != tb.PullPolicy[name] {
				out = append(out, fmt.Sprintf("%s has pull_policy %v, the table allows %q", name, v, tb.PullPolicy[name]))
			}
		}
		if _, hasNet := s["network_mode"]; !hasNet {
			out = append(out, composeDNSProblems(name, s, tb, composeMap(doc["networks"]), fixed)...)
		}
		if v, ok := s["profiles"]; ok {
			got, plain := composeStrings(v)
			if !plain || !composeSameStrings(got, tb.Profiles[name]) {
				out = append(out, fmt.Sprintf("%s has the profiles %v, the table allows %v", name, v, tb.Profiles[name]))
			}
		}
		for _, n := range composeNames(s["networks"]) {
			if !nets[n] {
				out = append(out, fmt.Sprintf("%s joins the network %s, which the file does not declare", name, n))
			}
		}
		for _, d := range composeNames(s["depends_on"]) {
			if _, ok := services[d]; !ok {
				out = append(out, fmt.Sprintf("%s depends on %s, which is not a service", name, d))
			}
		}
		if v, ok := s["secrets"]; ok {
			plainNames, plain := composeStrings(v)
			if !plain {
				out = append(out, name+" lists a secret in the long form, which can name a target path and a mode")
			}
			for _, sec := range plainNames {
				if !secs[sec] {
					out = append(out, fmt.Sprintf("%s uses the secret %s, which the file does not declare", name, sec))
				}
			}
		}
		vols, plain := composeStrings(s["volumes"])
		if !plain {
			out = append(out, name+" lists a volume in the long form; write each as source:target[:ro]")
			continue
		}
		out = append(out, composeVolumeProblems(name, vols, tb.Volumes[name], named)...)
	}
	for name := range tb.Volumes {
		if _, ok := services[name]; !ok {
			out = append(out, "the volume table names the service "+name+", which the file does not have")
		}
	}
	for name := range tb.DNS {
		if _, ok := services[name]; !ok {
			out = append(out, "the dns table names the service "+name+", which the file does not have")
		}
	}
	for name := range tb.CapAdd {
		if _, ok := services[name]; !ok {
			out = append(out, "the capability table names the service "+name+", which the file does not have")
		}
	}
	sort.Strings(out)
	return out
}

// composeDNSProblems judges the `dns` key of one service that has a network of its own: exactly the table's resolver (and that resolver
// where it sits, composeDNSPlacementProblems), or no key at all and a row of the open table. A service in neither table fails, so a new
// service has to say which it is.
func composeDNSProblems(name string, s map[string]any, tb composeTables, networks map[string]any, fixed map[netip.Addr]string) []string {
	v := s["dns"]
	want, listed := tb.DNS[name]
	got, plain := composeStrings(v)
	switch {
	case !listed:
		return []string{name + " is in no dns table row: give it dns " + fmt.Sprint(composeNoDNS) +
			" when every network it joins is internal, or an unassigned address of the subnet of an internal network it joins (above that network's ip_range) when one has a route out, or the pinned resolvers of the host when it resolves names outside the stack"}
	case v == nil:
		return []string{fmt.Sprintf("%s has no dns key, the table gives it %v: without one Docker's embedded resolver forwards from the host namespace, past the firewall rows", name, want)}
	case !plain || !composeSameStrings(got, want):
		return []string{fmt.Sprintf("%s has dns %v, the table allows %v", name, v, want)}
	}
	return composeDNSPlacementProblems(name, s, got, networks, fixed)
}

// composeFixedAddrs maps every fixed address a service asks for (ipv4_address, ipv6_address) to the service, so a resolver address cannot be
// one that a container really holds.
func composeFixedAddrs(services map[string]any) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for name, raw := range services {
		for _, n := range composeMap(composeMap(raw)["networks"]) {
			for _, k := range []string{"ipv4_address", "ipv6_address"} {
				if str, _ := composeMap(n)[k].(string); str != "" {
					if a, err := netip.ParseAddr(str); err == nil {
						out[a] = name
					}
				}
			}
		}
	}
	return out
}

// composeDNSPlacementProblems holds the fact the table value rests on. Docker's embedded resolver forwards to the `dns` address from
// inside the container's namespace; on an internal bridge nothing leaves, but on a bridge with a route out an address that is not on-link
// goes by the default route, in plaintext. So when every network of the service is internal any address is safe, and otherwise the address
// has to be on-link in an internal network the service joins: inside its subnet, outside its ip_range (Docker would hand it to a container)
// and not the fixed address of a service. A service with no `networks` key is on the implicit `default` network, which is not internal.
func composeDNSPlacementProblems(name string, s map[string]any, addrs []string, networks map[string]any, fixed map[netip.Addr]string) []string {
	joined := composeNames(s["networks"])
	if len(joined) == 0 {
		joined = []string{"default"}
	}
	var internal, routed []string
	for _, n := range joined {
		if composeMap(networks[n])["internal"] == true {
			internal = append(internal, n)
		} else {
			routed = append(routed, n)
		}
	}
	if len(routed) == 0 {
		return nil
	}
	var out []string
	for _, a := range addrs {
		// The pinned resolvers of the host (the worker's row): an address of the host's own choosing, which the egress row of the firewall
		// table names. The forward starts in the container's namespace whatever it is, so there is no placement to judge.
		if strings.HasPrefix(a, "${CTRLZ_WORKER_DNS") {
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil {
			out = append(out, fmt.Sprintf("%s has dns %q, which is not an address", name, a))
			continue
		}
		onLink := false
		for _, n := range internal {
			cfgs, _ := composeMap(composeMap(networks[n])["ipam"])["config"].([]any)
			for _, c := range cfgs {
				subnet, err := netip.ParsePrefix(fmt.Sprint(composeMap(c)["subnet"]))
				if err != nil || !subnet.Contains(ip) {
					continue
				}
				onLink = true
				if r, ok := composeMap(c)["ip_range"].(string); ok {
					if rng, err := netip.ParsePrefix(r); err == nil && rng.Contains(ip) {
						out = append(out, fmt.Sprintf("%s has dns %s, inside the ip_range of %s: Docker may hand it to a container, which would then answer the lookups", name, a, n))
					}
				}
				if holder, ok := fixed[ip]; ok {
					out = append(out, fmt.Sprintf("%s has dns %s, the fixed address of %s: that container would answer the lookups", name, a, holder))
				}
			}
		}
		if !onLink {
			out = append(out, fmt.Sprintf("%s joins %v, which has a route out, and its dns %s lies in no subnet of an internal network it joins (%v): the forward is off-link, so it would leave by the default route in plaintext", name, routed, a, internal))
		}
	}
	return out
}

func TestComposeKeysAreAnAllowList(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if p := composeKeyProblems(string(b)); len(p) != 0 {
		t.Fatalf("%s", strings.Join(p, "\n"))
	}
}

// TestComposeKeysLintCanFail plants every kind of break the rule names, each in the document of the real file,
// and requires the problem that the clause of that break writes: a plant that a table also refuses is no proof
// of its clause, so each row names the words of the clause it is aimed at.
func TestComposeKeysLintCanFail(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	good := string(b)
	if p := composeKeyProblems(good); len(p) != 0 {
		t.Fatalf("the real file is refused: %v", p)
	}
	// plant adds lines after the name line of a service, as keys of that service (an explicit key wins over a merged one).
	plant := func(service, lines string) func(string) string {
		return func(s string) string {
			i := strings.Index(s, "\n  "+service+":\n")
			if i < 0 {
				t.Fatalf("no service %s", service)
			}
			j := i + len("\n  "+service+":\n")
			return s[:j] + lines + s[j:]
		}
	}
	replace := func(old, new string) func(string) string {
		return func(s string) string {
			if strings.Count(s, old) != 1 {
				t.Fatalf("the text %q occurs %d times in the real file", old, strings.Count(s, old))
			}
			return strings.Replace(s, old, new, 1)
		}
	}
	// dropSeccompBefore removes the profile entry of the service whose image line is marker: the last entry before that line.
	dropSeccompBefore := func(marker string) func(string) string {
		return func(s string) string {
			at := strings.Index(s, marker)
			if at < 0 {
				t.Fatalf("no line with %q", marker)
			}
			const entry = ", \"seccomp=./seccomp.json\"]"
			i := strings.LastIndex(s[:at], entry)
			if i < 0 {
				t.Fatalf("no profile entry before %q", marker)
			}
			return s[:i] + "]" + s[i+len(entry):]
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(string) string
		want   string // words of the clause the plant is aimed at
	}{
		// Volumes: the table AND the clauses that hold whatever the table says.
		{"a bind of the secrets directory into the api", replace("      - api_spool:/spool\n", "      - api_spool:/spool\n      - ../../secrets:/keys:ro\n"), "never a volume"},
		{"a bind of kek_root into the api", replace("      - api_spool:/spool\n", "      - api_spool:/spool\n      - ../../secrets/kek_root:/kek_root:ro\n"), "never a volume"},
		{"the Docker socket in the worker", plant("migrate", "    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"), "never a volume"},
		{"a writable bind in a valkey zone", replace("./valkey/valkey.conf:/etc/valkey/valkey.conf:ro\n      - ./valkey/start.sh:/etc/valkey/start.sh:ro\n      - ./valkey/maintain.sh:/etc/valkey/maintain.sh:ro\n      - ./valkey/sweep.lua:/etc/valkey/sweep.lua:ro\n      - ../../internal/ratelimit/lua:/etc/valkey/lua:ro\n    networks: [vk_api]",
			"./valkey/valkey.conf:/etc/valkey/valkey.conf\n      - ./valkey/start.sh:/etc/valkey/start.sh:ro\n      - ./valkey/maintain.sh:/etc/valkey/maintain.sh:ro\n      - ./valkey/sweep.lua:/etc/valkey/sweep.lua:ro\n      - ../../internal/ratelimit/lua:/etc/valkey/lua:ro\n    networks: [vk_api]"), "writable"},
		{"an undeclared named volume", plant("migrate", "    volumes:\n      - nowhere:/data\n"), "does not declare"},
		{"a long-form volume", plant("migrate", "    volumes:\n      - {type: bind, source: ../../secrets, target: /s}\n"), "long form"},
		{"a volume added to a service in the table", replace("      - hub_public:/var/lib/ctrlz/hub_public\n", "      - hub_public:/var/lib/ctrlz/hub_public\n      - ../../apps:/apps:ro\n"), "the table allows"},
		{"a host path outside the repository", plant("migrate", "    volumes:\n      - /etc:/www:ro\n"), "outside the repository"},
		{"a host path two levels above the repository", plant("migrate", "    volumes:\n      - ../../../x:/www:ro\n"), "outside the repository"},
		{"a host path one level up", plant("migrate", "    volumes:\n      - ../x:/www:ro\n"), "outside the repository"},
		{"a host path from a variable", plant("migrate", "    volumes:\n      - ${HOME}:/www:ro\n"), "outside the repository"},
		// The top level.
		{"a named volume declared as a bind of the Docker socket", replace("\nvolumes:\n  pgdata:\n", "\nvolumes:\n  pgdata:\n    driver_opts: {type: none, o: bind, device: /var/run/docker.sock}\n"), "has content"},
		{"a named volume with a driver", replace("\nvolumes:\n  pgdata:\n", "\nvolumes:\n  pgdata:\n    driver: local\n"), "has content"},
		{"a top-level network on the host", replace("  egress:\n    driver: bridge", "  egress:\n    driver: host"), "only bridge"},
		{"an external network", replace("  hub_ingress:\n    driver: bridge", "  hub_ingress:\n    driver: bridge\n    external: true"), "which is not on the list"},
		{"a network on the host's docker0 bridge", replace("      com.docker.network.bridge.name: br-cz-web", "      com.docker.network.bridge.name: docker0"), "want br-cz-web"},
		{"a network with another driver option", replace("      com.docker.network.bridge.name: br-cz-web", "      com.docker.network.bridge.name: br-cz-web\n      com.docker.network.bridge.enable_icc: \"true\""), "which is not on the list"},
		{"a network that lost its bridge name", replace("    driver_opts:\n      com.docker.network.bridge.name: br-cz-web\n", ""), "want the bridge name br-cz-web"},
		{"a network flag that is not a boolean", replace("      com.docker.network.bridge.name: br-cz-web\n    internal: true", "      com.docker.network.bridge.name: br-cz-web\n    internal: \"false\""), "want a boolean"},
		{"an ipam key that is not subnet or ip_range", replace("        - subnet: fd00:213:77:1::/64", "        - subnet: fd00:213:77:1::/64\n          gateway: fd00::1"), "an ipam config"},
		{"a secret that is read from the environment", replace("  valkey_password_api:\n    file: ${CTRLZ_SECRETS_DIR:-../../secrets}/valkey_password_api", "  valkey_password_api:\n    environment: HOME"), "the secret valkey_password_api has the key"},
		{"a secret whose file is outside the secrets directory", replace("  valkey_password_api:\n    file: ${CTRLZ_SECRETS_DIR:-../../secrets}/valkey_password_api", "  valkey_password_api:\n    file: /etc/shadow"), "want a name under"},
		{"a top-level include", func(s string) string { return "include:\n  - other.yml\n" + s }, "the top level has the key include"},
		{"a top-level configs", func(s string) string { return "configs:\n  x: {file: ./x}\n" + s }, "the top level has the key configs"},
		// Service keys and the values of the keys that widen a container.
		{"privileged", plant("valkey-api", "    privileged: true\n"), "service keys"},
		{"pid host", plant("api", "    pid: host\n"), "service keys"},
		{"ipc host", plant("api", "    ipc: host\n"), "service keys"},
		{"uts host", plant("api", "    uts: host\n"), "service keys"},
		{"devices", plant("api", "    devices: [\"/dev/mem\"]\n"), "service keys"},
		// sysctls (p6-ops 9.5): the one value, on every service that has a namespace of its own, and none on the service that has none.
		{"another sysctl on the api", plant("api", "    sysctls: {net.ipv4.ip_forward: 1}\n"), "want exactly net.mptcp.enabled"},
		{"a second sysctl beside the one", plant("api", "    sysctls: {net.mptcp.enabled: \"0\", net.ipv4.ip_forward: 1}\n"), "want exactly net.mptcp.enabled"},
		{"MPTCP left on in the api", plant("api", "    sysctls: {net.mptcp.enabled: \"1\"}\n"), "want exactly net.mptcp.enabled"},
		{"every hardened service without the sysctl", replace("has none (internal/lint composekeys).\n  sysctls: {net.mptcp.enabled: \"0\"}\n", "has none (internal/lint composekeys).\n"), "want exactly net.mptcp.enabled"},
		{"postgres without the sysctl", replace("\"DAC_OVERRIDE\"]\n    sysctls: {net.mptcp.enabled: \"0\"}\n    image: postgres", "\"DAC_OVERRIDE\"]\n    image: postgres"), "postgres has sysctls"},
		{"clickhouse without the sysctl", replace("    sysctls: {net.mptcp.enabled: \"0\"}\n    image: clickhouse", "    image: clickhouse"), "clickhouse has sysctls"},
		{"a sysctl on the service that has no namespace of its own", plant("caddy-init", "    sysctls: {net.mptcp.enabled: \"0\"}\n"), "a network_mode"},
		// cap_drop: every service has it (postgres and clickhouse had none), and the two that start as root add back five and no more.
		{"postgres without cap_drop", replace("    cap_drop: [\"ALL\"]\n    cap_add: [\"CHOWN\", \"SETUID\", \"SETGID\", \"FOWNER\", \"DAC_OVERRIDE\"]\n    sysctls: {net.mptcp.enabled: \"0\"}\n    image: postgres", "    cap_add: [\"CHOWN\", \"SETUID\", \"SETGID\", \"FOWNER\", \"DAC_OVERRIDE\"]\n    sysctls: {net.mptcp.enabled: \"0\"}\n    image: postgres"), "postgres has cap_drop"},
		{"clickhouse without cap_drop", replace("    cap_drop: [\"ALL\"]\n    cap_add: [\"CHOWN\", \"SETUID\", \"SETGID\", \"FOWNER\", \"DAC_OVERRIDE\"]\n    sysctls: {net.mptcp.enabled: \"0\"}\n    image: clickhouse", "    cap_add: [\"CHOWN\", \"SETUID\", \"SETGID\", \"FOWNER\", \"DAC_OVERRIDE\"]\n    sysctls: {net.mptcp.enabled: \"0\"}\n    image: clickhouse"), "clickhouse has cap_drop"},
		{"NET_RAW added back to postgres", replace("\"DAC_OVERRIDE\"]\n    sysctls: {net.mptcp.enabled: \"0\"}\n    image: postgres", "\"DAC_OVERRIDE\", \"NET_RAW\"]\n    sysctls: {net.mptcp.enabled: \"0\"}\n    image: postgres"), "postgres adds the capabilities"},
		{"userns_mode", plant("api", "    userns_mode: host\n"), "service keys"},
		{"extra_hosts", plant("api", "    extra_hosts: [\"x:1.2.3.4\"]\n"), "service keys"},
		{"cgroup_parent", plant("api", "    cgroup_parent: x\n"), "service keys"},
		{"group_add", plant("api", "    group_add: [docker]\n"), "service keys"},
		{"extends", plant("api", "    extends: {service: worker}\n"), "service keys"},
		{"a key nobody has invented yet", plant("api", "    brand_new_option: true\n"), "service keys"},
		{"cap_add outside caddy", plant("valkey-api", "    cap_add: [SYS_ADMIN]\n"), "adds the capabilities"},
		{"a second cap for caddy", replace(`cap_add: ["NET_BIND_SERVICE"]`, `cap_add: ["NET_BIND_SERVICE", "SYS_PTRACE"]`), "adds the capabilities"},
		{"network_mode host", plant("valkey-api", "    network_mode: host\n"), "network_mode"},
		{"network_mode on caddy-init changed", replace("network_mode: none", "network_mode: host"), "network_mode"},
		{"a long-form secret", plant("web-panel", "    secrets:\n      - {source: pg_tenant_password, target: /x, mode: 0444}\n"), "long form"},
		{"a secret the file does not declare", plant("web-panel", "    secrets: [ghost_secret]\n"), "uses the secret ghost_secret"},
		// The seccomp profile (p6-ops 9.5): on every service with a namespace of its own, the file next to the Compose file and no other, and not
		// on caddy-init.
		{"the api without the seccomp profile", plant("api", "    security_opt: [\"no-new-privileges:true\"]\n"), "want exactly"},
		{"the api with another profile file", plant("api", "    security_opt: [\"no-new-privileges:true\", \"seccomp=./other.json\"]\n"), "want exactly"},
		{"the api with an absolute profile path", plant("api", "    security_opt: [\"no-new-privileges:true\", \"seccomp=/etc/docker/seccomp.json\"]\n"), "want exactly"},
		{"the hardened block without the profile", replace("  security_opt: [\"no-new-privileges:true\", \"seccomp=./seccomp.json\"]\n  cap_drop", "  security_opt: [\"no-new-privileges:true\"]\n  cap_drop"), "want exactly"},
		{"postgres without the profile", dropSeccompBefore("image: postgres:"), "postgres has security_opt"},
		{"clickhouse without the profile", dropSeccompBefore("image: clickhouse/"), "clickhouse has security_opt"},
		{"caddy-init without the profile", replace("    security_opt: [\"no-new-privileges:true\", \"seccomp=./seccomp.json\"]\n    cap_drop: [\"ALL\"]\n    cap_add: [\"CHOWN\"]", "    security_opt: [\"no-new-privileges:true\"]\n    cap_drop: [\"ALL\"]\n    cap_add: [\"CHOWN\"]"), "caddy-init has security_opt"},
		{"seccomp unconfined on the api", plant("api", "    security_opt: [\"no-new-privileges:true\", \"seccomp:unconfined\"]\n"), "want exactly"},
		{"no security_opt entry that matters", plant("api", "    security_opt: [\"label:disable\"]\n"), "want exactly"},
		{"a capability left in", plant("api", "    cap_drop: [NET_RAW]\n"), "want [ALL]"},
		{"a writable root", plant("api", "    read_only: false\n"), "want true"},
		{"a tmpfs over the secrets", plant("api", "    tmpfs: [\"/run/secrets\"]\n"), "has the tmpfs"},
		{"another tmpfs in a zone", plant("valkey-api", "    tmpfs: [\"/tmp:size=1m,mode=0700,uid=999,gid=999\", \"/run/secrets\"]\n"), "has the tmpfs"},
		{"root for the api", plant("api", "    user: \"0:0\"\n"), "runs as"},
		{"a user that is no table row", plant("hub", "    user: \"65532:65532\"\n"), "runs as"},
		{"a build of the whole disk", plant("api", "    build: {context: /, dockerfile: x}\n"), "builds"},
		{"the migrate build moved", replace("context: ../..", "context: /"), "builds"},
		{"a published port of the api", plant("api", "    ports: [\"8080:8080\"]\n"), "publishes"},
		{"a third published port of caddy", replace("      - \"${CTRLZ_HTTPS_PORT:-443}:443\"\n", "      - \"${CTRLZ_HTTPS_PORT:-443}:443\"\n      - \"2019:2019\"\n"), "publishes"},
		{"a ulimit on the api", plant("api", "    ulimits: {nproc: 1}\n"), "has ulimits"},
		{"the clickhouse ulimit changed", replace("nofile: {soft: 262144, hard: 262144}", "nofile: {soft: 1, hard: 262144}"), "has ulimits"},
		{"a shm_size on the api", plant("api", "    shm_size: 4g\n"), "shm_size"},
		{"a profile on the api", plant("api", "    profiles: [tools]\n"), "the profiles"},
		{"a pull policy on a third-party image", plant("caddy", "    pull_policy: never\n"), "has pull_policy"},
		{"a pull policy that fetches the Panel image", plant("api", "    pull_policy: always\n"), "has pull_policy"},
		{"a web service that may be pulled", replace("    image: ${CTRLZ_WEB_ADMIN_IMAGE:-ctrlz/web-admin:dev}\n    pull_policy: never\n", "    image: ${CTRLZ_WEB_ADMIN_IMAGE:-ctrlz/web-admin:dev}\n    pull_policy: missing\n"), "has pull_policy"},
		{"a second tmpfs in a web service", func(s string) string {
			return strings.Replace(s, "tmpfs: [\"/tmp\"]", "tmpfs: [\"/tmp\", \"/run/secrets\"]", 1)
		}, "has the tmpfs"},
		{"a mount in a web service", plant("web-panel", "    volumes:\n      - ../../apps:/apps:ro\n"), "the table allows"},
		{"an undeclared network", replace("    networks: [web]\n\n  web-admin:", "    networks: [web, nowhere]\n\n  web-admin:"), "joins the network nowhere"},
		// The resolver (p6-ops 9.5): a service without the key, with another one, the open row given a key, and a service that is in no table.
		{"the api without dns", replace("  api:\n    dns: *no-external-dns\n", "  api:\n"), "has no dns key"},
		{"caddy without dns", replace("    dns: [\"10.213.78.253\"]\n", ""), "has no dns key"},
		{"the hub resolving through a public server", replace("    dns: [\"10.213.77.253\"]\n", "    dns: [\"1.1.1.1\"]\n"), "has dns"},
		// caddy and hub on the shared black hole: on a bridge with a route out it would leave in plaintext until the P6 table drops it.
		{"caddy on the shared black-hole address", replace("    dns: [\"10.213.78.253\"]\n", "    dns: *no-external-dns\n"), "has dns"},
		{"the hub on the shared black-hole address", replace("    dns: [\"10.213.77.253\"]\n", "    dns: *no-external-dns\n"), "has dns"},
		{"the api with a second resolver", replace("  api:\n    dns: *no-external-dns\n", "  api:\n    dns: [\"192.0.2.53\", \"9.9.9.9\"]\n"), "has dns"},
		// The worker's pinned resolvers (p6-ops 9.5): the exact form, the first required and the others defaulting to it.
		{"the worker without dns", replace("    dns:\n      - \"${CTRLZ_WORKER_DNS1:?", "    dnz:\n      - \"${CTRLZ_WORKER_DNS1:?"), "worker has no dns key"},
		{"the worker on the black-hole address", replace("      - \"${CTRLZ_WORKER_DNS2:-${CTRLZ_WORKER_DNS1}}\"\n      - \"${CTRLZ_WORKER_DNS3:-${CTRLZ_WORKER_DNS1}}\"\n", "      - \"192.0.2.53\"\n"), "worker has dns"},
		{"the worker's first resolver optional", replace("${CTRLZ_WORKER_DNS1:?set", "${CTRLZ_WORKER_DNS1:-set"), "worker has dns"},
		{"the worker with a resolver of its own choosing", replace("      - \"${CTRLZ_WORKER_DNS3:-${CTRLZ_WORKER_DNS1}}\"\n", "      - \"9.9.9.9\"\n"), "worker has dns"},
		// Where the resolver sits (CD-r2-1, CD-r2-2): the table value is safe only on-link in an internal network, or when nothing the service joins has a route out.
		{"app renumbered, caddy's dns left behind", func(s string) string {
			return replace("10.213.78.0/25", "10.213.80.0/25")(replace("10.213.78.0/24", "10.213.80.0/24")(s))
		}, "lies in no subnet of an internal network"},
		{"the api on a network with a route out", replace("    networks: [app, backend, vk_api]\n", "    networks: [app, backend, vk_api, egress]\n"), "lies in no subnet of an internal network"},
		{"a new service in no table", replace("\n  web-admin:\n", "\n  newsvc:\n    image: busybox\n    networks: [web]\n\n  web-admin:\n"), "in no dns table row"},
		{"a dependency that is no service", plant("web-panel", "    depends_on: [ghost]\n"), "which is not a service"},
	} {
		p := composeKeyProblems(tc.mutate(good))
		if len(p) == 0 {
			t.Errorf("%s: no problem reported", tc.name)
			continue
		}
		// A plant that only made the YAML invalid (a key twice) is a vacuous pass.
		if len(p) == 1 && strings.HasPrefix(p[0], "docker-compose.yml:") {
			t.Errorf("%s: the plant is not valid YAML, so it proves nothing: %s", tc.name, p[0])
			continue
		}
		found := false
		for _, line := range p {
			found = found || strings.Contains(line, tc.want)
		}
		if !found {
			t.Errorf("%s: no problem says %q (a table may have refused it, and not the clause aimed at); got %v", tc.name, tc.want, p)
		}
	}
}

// TestComposeDNSTableClausesFail plants in the tables and not in the file, since the two clauses it aims at judge the tables: a
// row of the dns table that names a service the file lacks (a rename that left the row behind).
func TestComposeDNSTableClausesFail(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	good := string(b)
	if p := composeKeyProblems(good); len(p) != 0 {
		t.Fatalf("the real file is refused: %v", p)
	}
	copyTables := func() composeTables {
		tb := realComposeTables()
		dns := map[string][]string{}
		for k, v := range tb.DNS {
			dns[k] = v
		}
		tb.DNS = dns
		return tb
	}
	for _, tc := range []struct {
		name   string
		tables func() composeTables
		want   string
	}{
		{"a closed row for a service the file lacks", func() composeTables {
			tb := copyTables()
			tb.DNS["renamed-away"] = composeNoDNS
			return tb
		}, "the dns table names the service renamed-away"},
	} {
		p := composeKeyProblemsWith(good, tc.tables())
		found := false
		for _, line := range p {
			found = found || strings.Contains(line, tc.want)
		}
		if !found {
			t.Errorf("%s: no problem says %q; got %v", tc.name, tc.want, p)
		}
	}
}

// TestComposeDNSPlacementClausesFail plants in the file and in the table together, since the tables pin the address text and the clauses
// aimed at here judge where the address sits: a new service on the implicit default network with the no-route address, and an address
// of the right subnet that is in the ip_range or is a container's fixed address.
func TestComposeDNSPlacementClausesFail(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	good := string(b)
	withDNS := func(service string, addr []string) composeTables {
		tb := realComposeTables()
		dns := map[string][]string{}
		for k, v := range tb.DNS {
			dns[k] = v
		}
		dns[service] = addr
		tb.DNS = dns
		return tb
	}
	caddyDNS := func(addr string) string {
		return strings.Replace(good, "    dns: [\"10.213.78.253\"]\n", "    dns: [\""+addr+"\"]\n", 1)
	}
	for _, tc := range []struct {
		name   string
		file   string
		tables composeTables
		want   string
	}{
		{"a new service on the default network with the no-route address",
			strings.Replace(good, "\n  web-admin:\n", "\n  newsvc:\n    image: busybox\n    dns: [\"192.0.2.53\"]\n\n  web-admin:\n", 1),
			withDNS("newsvc", composeNoDNS), "lies in no subnet of an internal network"},
		{"caddy's dns inside the ip_range of app", caddyDNS("10.213.78.5"), withDNS("caddy", []string{"10.213.78.5"}), "inside the ip_range"},
		{"caddy's dns the fixed address of caddy", caddyDNS("10.213.78.200"), withDNS("caddy", []string{"10.213.78.200"}), "the fixed address of caddy"},
		{"caddy's dns that is no address", caddyDNS("not-an-address"), withDNS("caddy", []string{"not-an-address"}), "which is not an address"},
	} {
		if tc.file == good {
			t.Fatalf("%s: the plant changed nothing", tc.name)
		}
		p := composeKeyProblemsWith(tc.file, tc.tables)
		found := false
		for _, line := range p {
			found = found || strings.Contains(line, tc.want)
		}
		if !found {
			t.Errorf("%s: no problem says %q; got %v", tc.name, tc.want, p)
		}
	}
}

// TestComposeVolumeClausesHoldWhateverTheTableSays gives composeVolumeProblems a table that already names the
// bad entry, so that the exact-table check passes and only the clauses of rule point 4 can refuse it: a table
// edit must not be able to open the hole.
func TestComposeVolumeClausesHoldWhateverTheTableSays(t *testing.T) {
	declared := map[string]bool{"pgdata": true}
	for _, tc := range []struct {
		entry, want string
	}{
		{"../../secrets:/keys:ro", "never a volume"},
		{"./secrets/kek_root:/k:ro", "never a volume"},
		{"/var/run/docker.sock:/s:ro", "never a volume"},
		{"/run/user/1000/podman.sock:/s:ro", "never a volume"},
		{"./a:/b", "writable"},
		{"./a:/b:rw", "writable"},
		{"nowhere:/d", "does not declare"},
		{"/etc:/e:ro", "outside the repository"},
		{"~/x:/e:ro", "outside the repository"},
		{"$HOME/x:/e:ro", "outside the repository"},
		{"../x:/e:ro", "outside the repository"},
		{"../../../x:/e:ro", "outside the repository"},
		// The host directories of p6-ops 3.3 belong to the services of composeHostMounts; "svc" is none of them, and only domain-apply may name the .env variable.
		{"/srv/ctrlz/bundles:/srv/ctrlz/bundles:ro", "outside the repository"},
		{"/srv/ctrlz/hostfw:/srv/ctrlz/hostfw", "outside the repository"},
		{composeEnvFileBind, "outside the repository"},
	} {
		p := composeVolumeProblems("svc", []string{tc.entry}, []string{tc.entry}, declared)
		found := false
		for _, line := range p {
			if strings.Contains(line, "the table allows") {
				t.Errorf("%s: the exact table refused it, so the clause is not what this row tests: %v", tc.entry, p)
			}
			found = found || strings.Contains(line, tc.want)
		}
		if !found {
			t.Errorf("%s: no problem says %q although the table allows it; got %v", tc.entry, tc.want, p)
		}
	}
	// The hub's NTS directory is the one writable bind, under that service and in that exact form.
	if p := composeVolumeProblems("hub", []string{composeNTSBind}, []string{composeNTSBind}, declared); len(p) != 0 {
		t.Errorf("the hub's NTS bind is refused: %v", p)
	}
	for _, c := range []struct{ service, entry string }{
		{"worker", composeNTSBind},
		{"hub", composeNTSBind + ":rw"},
		{"hub", "../../deploy/chrony:/var/lib/ctrlz/nts"},
	} {
		p := composeVolumeProblems(c.service, []string{c.entry}, []string{c.entry}, declared)
		if len(p) == 0 || !strings.Contains(strings.Join(p, ";"), "writable") {
			t.Errorf("%s %s: the writable clause did not fire: %v", c.service, c.entry, p)
		}
	}
	// The host directories each service is listed for, in the form the table gives: the worker writes the inbox and hostfw, reads the trust files.
	for _, c := range []struct{ service, entry string }{
		{"worker", "/srv/ctrlz/hostfw:/srv/ctrlz/hostfw"}, {"worker", "/srv/ctrlz/inbox:/srv/ctrlz/inbox"}, {"admin", "/srv/ctrlz/inbox:/srv/ctrlz/inbox"},
		{"hub", "/srv/ctrlz/bundles:/srv/ctrlz/bundles:ro"}, {"worker", "/etc/ctrlz/trust:/etc/ctrlz/trust:ro"}, {"domain-apply", composeEnvFileBind},
	} {
		if p := composeVolumeProblems(c.service, []string{c.entry}, []string{c.entry}, declared); len(p) != 0 {
			t.Errorf("%s %s is refused: %v", c.service, c.entry, p)
		}
	}
	for _, c := range []struct{ service, entry, want string }{
		{"hub", "/srv/ctrlz/hostfw:/srv/ctrlz/hostfw", "outside the repository"}, // not listed for the hub
		{"hub", "/srv/ctrlz/bundles:/srv/ctrlz/bundles", "writable"},             // listed read-only for the hub
		{"api", "/srv/ctrlz/geoip:/srv/ctrlz/geoip:rw", "writable"},              // a mode of rw is no read-only
		{"worker", "/srv/ctrlz/inbox:/srv/ctrlz/inbox:rw", "writable"},           // the plain form is the only writable one
		{"worker", "/etc/ctrlz/trust:/etc/ctrlz/trust", "writable"},              // read-only for the worker
	} {
		p := composeVolumeProblems(c.service, []string{c.entry}, []string{c.entry}, declared)
		if !strings.Contains(strings.Join(p, ";"), c.want) {
			t.Errorf("%s %s: no problem says %q: %v", c.service, c.entry, c.want, p)
		}
	}
	for _, ok := range []string{"pgdata:/var/lib/postgresql", "./a/b:/c:ro", "../../migrations/x:/c:ro"} {
		if p := composeVolumeProblems("svc", []string{ok}, []string{ok}, declared); len(p) != 0 {
			t.Errorf("%s is refused: %v", ok, p)
		}
	}
}
