package lint_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

// The pages of the first install are all a person with a release has (T-572, T-458), so what they say about files and names is
// read from the code here.

func techPage(t *testing.T, lang, page string) string {
	t.Helper()
	return strings.ReplaceAll(slurp(t, filepath.Join(repoRoot(t), "content", lang, "tech", page+".mdx")), "\r\n", "\n")
}

// Mutations caught: a program added to, renamed in or dropped from the release set while the pages keep the old list; a page
// that says again that the offline program is in no release file.
func TestTechDocsNameTheOfflineProgramOfTheReleaseSet(t *testing.T) {
	var files []string
	for _, b := range release.SetBuilds() {
		if strings.HasPrefix(b.Name, "ctrlz-root") {
			files = append(files, b.Name, b.Name+release.SumSuffix)
		}
	}
	if len(files) != 4 {
		t.Fatalf("the release set has %v for the offline machine; the pages describe Linux and Windows", files)
	}
	for _, lang := range []string{"en", "fa"} {
		program := pageSection(t, lang, "root-ceremony", "program")
		for _, f := range files {
			if !strings.Contains(program, "`"+f+"`") {
				t.Errorf("%s: the program section does not name %s", lang, f)
			}
		}
		for _, check := range []string{"sha256sum -c ctrlz-root" + release.SumSuffix, "Get-FileHash .\\ctrlz-root.exe"} {
			if !strings.Contains(program, check) {
				t.Errorf("%s: the program section does not show %q", lang, check)
			}
		}
		for _, page := range []string{"root-ceremony", "install"} {
			text := techPage(t, lang, page)
			for _, stale := range []string{"Not yet available", "not finished", "هنوز در دسترس نیست", "تمام نشده"} {
				if strings.Contains(text, stale) {
					t.Errorf("content/%s/tech/%s.mdx still says %q", lang, page, stale)
				}
			}
		}
	}
}

// The catalog grant is the whole list a command gives. Mutations caught: a command of a page that names the panel's catalog
// keys and leaves out the offline one, which makes a root that no data bundle of a release verifies against; the second
// rotation of the catalog key left as prose ("a root with NEW alone"), which a person turns into that command.
func TestTechDocsKeepTheOfflineCatalogKeyInTheRoot(t *testing.T) {
	want := map[string]int{"root-ceremony": 1, "key-rotation": 2}
	for _, lang := range []string{"en", "fa"} {
		for page, n := range want {
			found := 0
			for _, line := range strings.Split(techPage(t, lang, page), "\n") {
				// A synopsis has FILE...; only a command a person types is judged.
				if !strings.HasPrefix(line, "./ctrlz-root ") || !strings.Contains(line, "--catalog-pub") || strings.Contains(line, "[") {
					continue
				}
				found++
				if !strings.Contains(line, "--catalog-pub catalog_offline.key.pub") {
					t.Errorf("content/%s/tech/%s.mdx: %s", lang, page, line)
				}
			}
			if found != n {
				t.Errorf("content/%s/tech/%s.mdx has %d commands with --catalog-pub, want %d", lang, page, found, n)
			}
		}
	}
}

// `build panel` reads only files named <kind>-<version>.ctrlz. Mutations caught: a kind of the panel file added that the
// release page does not pack; a pack command whose name the builder would refuse.
func TestTechDocsPackEveryBundleOfThePanelByItsName(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		page := techPage(t, lang, "build-release")
		for _, k := range release.PanelKinds() {
			kind := strings.ToLower(strings.TrimPrefix(k.String(), "KIND_"))
			if !strings.Contains(page, "--out bundles/"+kind+"-<version>.ctrlz") {
				t.Errorf("%s: the release page does not pack %s by its name", lang, kind)
			}
		}
		for _, from := range []string{"root-ceremony", "install"} {
			if !strings.Contains(techPage(t, lang, from), "(/docs/tech/build-release)") {
				t.Errorf("%s: %s does not lead to the release page", lang, from)
			}
		}
	}
}

// A release is built once in a tree and needs a folder that no source and no release file holds (round 3). Mutations caught:
// the page of the release silent on the base of the service catalogue or on the clean checkout; the upgrade page sending the
// operator after a changed file when a root key was replaced.
func TestTechDocsSayWhatASecondReleaseAndTheServicesBundleNeed(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		need := pageSection(t, lang, "build-release", "requirements")
		for _, want := range []string{"`catalog-data/base`", "checkout", "`cache`", "`release-set`"} {
			if !strings.Contains(need, want) {
				t.Errorf("%s: what a release needs does not say %q", lang, want)
			}
		}
		if !strings.Contains(pageSection(t, lang, "upgrade", "run"), "(/docs/tech/compromise#root-key)") {
			t.Errorf("%s: the upgrade page does not lead to the section on a replaced root key", lang)
		}
	}
}

// Mutations caught: the hub's placeholder zone or the node's name of a name server changes and the page of the zone keeps the
// old one; a slot that is no longer in the name; the step of a new node's Xray core is dropped or renamed.
func TestTechDocsZoneAndNewNodeFollowTheCode(t *testing.T) {
	m := regexp.MustCompile(`(?m)^const PlaceholderZone = "([^"]+)"`).FindStringSubmatch(slurp(t, filepath.Join(repoRoot(t), "internal", "hub", "hubtrust", "hubtrust.go")))
	if m == nil {
		t.Fatal("hubtrust.go no longer has PlaceholderZone")
	}
	page := slurp(t, filepath.Join(repoRoot(t), "packages", "ui", "src", "admin", "xray", "XrayReleasesPage.tsx"))
	command := slurp(t, filepath.Join(repoRoot(t), "packages", "ui", "src", "admin", "updates", "opsParts.ts"))
	if !strings.Contains(page, "nodeCommand(bundle)") || !strings.Contains(command, "`sudo ctrlz-node upgrade ${row.kind === \"os_debs\" ? \"os\" : row.kind} ${version}`") {
		t.Fatal("the Xray page of the admin no longer gives `sudo ctrlz-node upgrade xray <tag>`")
	}
	for _, lang := range []string{"en", "fa"} {
		zone := techPage(t, lang, "dns-zone")
		for _, want := range []string{"`" + m[1] + "`", "`ns1.dns.example.com`", "`ns2.dns.example.com`", "dig +norecurse @192.0.2.21 dns.example.com SOA"} {
			if !strings.Contains(zone, want) {
				t.Errorf("%s: the zone page lacks %q", lang, want)
			}
		}
		if !strings.Contains(pageSection(t, lang, "add-a-node", "xray"), "sudo ctrlz-node upgrade xray v") {
			t.Errorf("%s: the page of a new node does not have the Xray step", lang)
		}
		for _, from := range []string{"first-login", "add-a-node"} {
			if !strings.Contains(techPage(t, lang, from), "(/docs/tech/dns-zone)") {
				t.Errorf("%s: %s does not lead to the zone page", lang, from)
			}
		}
	}
}

// subsection is the text under the third-level heading with the id, inside the second-level section, up to the next one.
func subsection(t *testing.T, lang, page, section, id string) string {
	t.Helper()
	for _, part := range strings.Split("\n"+pageSection(t, lang, page, section), "\n### ") {
		heading, body, _ := strings.Cut(part, "\n")
		if strings.HasSuffix(heading, `\{#`+id+`\}`) {
			return body
		}
	}
	t.Fatalf("content/%s/tech/%s.mdx has no subsection %q in the section %q", lang, page, id, section)
	return ""
}

// firstMatch is the one group of the pattern in a source file; no match is a failure, so code that moved cannot leave a test
// with nothing to compare a page with.
func firstMatch(t *testing.T, file, pattern string) string {
	t.Helper()
	m := regexp.MustCompile(pattern).FindStringSubmatch(slurp(t, filepath.Join(repoRoot(t), filepath.FromSlash(file))))
	if m == nil {
		t.Fatalf("%s no longer matches %q", file, pattern)
	}
	return m[1]
}

// An operator opens a provider's firewall from these tables. The node's own listeners are in the node repository, so the rows
// are a fixed list here; what the panel itself connects to is read from its code. Mutations caught: a row of the node table
// dropped, added, reordered or moved to another address in one language; UDP 443 of the proxy address left out; the pair
// link or SSH opened to everyone; the panel probing a node on a port the page does not list; the panel's firewall opening
// another port than its table says; the page of a new node no longer leading to the table.
func TestTechDocsGiveThePortsOfANodeAndOfThePanel(t *testing.T) {
	names := map[string]map[string]string{
		"en": {"dns": "DNS", "proxy": "Proxy", "free": "Free DNS", "host": "The host", "everyone": "Everyone"},
		"fa": {"dns": "DNS", "proxy": "پروکسی", "free": "DNS رایگان", "host": "میزبان", "everyone": "همه"},
	}
	node := [][2]string{
		{"dns", "UDP 53"}, {"dns", "TCP 53"}, {"dns", "TCP 853"}, {"dns", "UDP 853"}, {"dns", "TCP 443"}, {"dns", "UDP 443"}, {"dns", "TCP 9444"},
		{"proxy", "TCP 80"}, {"proxy", "TCP 443"}, {"proxy", "UDP 443"},
		{"free", "UDP 53"}, {"free", "TCP 53"},
		{"host", "TCP 22"},
	}
	listed := func(address, port string) bool { return slices.Contains(node, [2]string{address, port}) }

	dot := firstMatch(t, "internal/hub/hubprobe/hubprobe.go", `cfg\.DoTPort = (\d+)`)
	doh := firstMatch(t, "internal/hub/hubprobe/hubprobe.go", `cfg\.DoHPort = (\d+)`)
	proxy := firstMatch(t, "internal/hub/hubprobe/hubprobe.go", `cfg\.ProxyPort = (\d+)`)
	role := firstMatch(t, "internal/hostops/nft.go", `daddr @role_probes_%s tcp dport (\d+) accept`)
	for _, want := range [][2]string{{"dns", "TCP " + dot}, {"dns", "TCP " + doh}, {"proxy", "TCP " + proxy}, {"dns", "TCP " + role}, {"free", "TCP " + role}} {
		if !listed(want[0], want[1]) {
			t.Errorf("the panel connects to %s on the %s address, and the node table of the pages has no such row", want[1], want[0])
		}
	}
	for _, p := range strings.Split(firstMatch(t, "internal/hostops/nft.go", `daddr @probes_%s tcp dport \{ ([0-9, ]+) \} accept`), ", ") {
		if !listed("dns", "TCP "+p) {
			t.Errorf("the panel's firewall lets the hub probe TCP %s of a node, and the node table of the pages has no such row", p)
		}
	}

	var panel []string
	for _, p := range strings.Split(firstMatch(t, "internal/hostops/nft.go", `%s tcp dport \{ ([0-9, ]+) \} accept\\n", outside\)`), ", ") {
		panel = append(panel, "TCP "+p)
	}
	panel = append(panel,
		"TCP "+firstMatch(t, "internal/hostops/nft.go", `saddr @src9443_%s fib saddr \. iif oif exists tcp dport (\d+) accept\\n", outside`),
		"TCP "+firstMatch(t, "internal/hostops/nft.go", `saddr @nodes_%s fib saddr \. iif oif exists tcp dport (\d+) accept`),
		"UDP "+firstMatch(t, "internal/hostops/nft.go", `saddr @nodes_%s fib saddr \. iif oif exists udp dport (\d+) accept`))

	for lang, name := range names {
		rows := tableRows(t, subsection(t, lang, "overview", "ports", "node-ports"))
		if len(rows) != len(node) {
			t.Fatalf("%s: the node table has %d rows, want %d", lang, len(rows), len(node))
		}
		for i, row := range rows {
			if len(row) != 5 || row[0] != name[node[i][0]] || row[1] != node[i][1] {
				t.Errorf("%s: row %d of the node table is %q, want the %s address and %s", lang, i+1, row, node[i][0], node[i][1])
				continue
			}
			closed := node[i][1] == "TCP 9444" || node[i][0] == "host"
			if (row[2] == name["everyone"]) == closed {
				t.Errorf("%s: the node table opens %s to %q", lang, node[i][1], row[2])
			}
		}
		// A firewall that keeps no state drops the replies to what the node opens itself. Its ephemeral range starts at 10240
		// and its Unbound sends from 40000 to 41999 (the node's packaging/sysctl/60-ctrlz.conf, which this repository does not hold).
		// Mutation caught: the line about such a firewall dropped, or given another range.
		if nodes := subsection(t, lang, "overview", "ports", "node-ports"); !standsAlone(nodes, "10240") || !standsAlone(nodes, "41999") {
			t.Errorf("%s: the node ports do not say which replies a firewall with no state has to let in", lang)
		}
		var got []string
		for _, row := range tableRows(t, subsection(t, lang, "overview", "ports", "panel-ports")) {
			got = append(got, row[0])
		}
		if !slices.Equal(got, panel) {
			t.Errorf("%s: the panel table lists %v, and its firewall opens %v", lang, got, panel)
		}
		if !strings.Contains(pageSection(t, lang, "add-a-node", "needs"), "(/docs/tech/overview#node-ports)") {
			t.Errorf("%s: the page of a new node does not lead to the ports of a node", lang)
		}
	}
}

// The panel server and the nodes are patched from one signed file, which the upgrade page asks for. Mutations caught: a step
// of the page dropped; the whole gather folder copied, held.txt with it, which a server refuses; the file of another layout
// than the scripts write and the host takes; the set packed into bundles/, which `build panel` refuses; the variable that
// accepts a held package renamed in the script and not on the page; the card or button of the admin renamed; the upgrade page
// without the way to the steps.
func TestTechDocsBuildTheSetOfSystemPackages(t *testing.T) {
	root := repoRoot(t)
	gather := slurp(t, filepath.Join(root, "scripts", "release-debs.sh"))
	choose := slurp(t, filepath.Join(root, "scripts", "release-os-debs.sh"))
	for _, want := range []string{">os-debs/packages.txt", ">os-debs/held.txt", `RELEASE_OS_HELD_ACCEPTED=`, `*" all "*`} {
		if !strings.Contains(choose, want) {
			t.Fatalf("release-os-debs.sh no longer holds %q, which the release page relies on", want)
		}
	}
	if !strings.Contains(gather, `"${RELEASE_OS_HELD_ACCEPTED:-}"`) {
		t.Fatal("release-debs.sh no longer passes RELEASE_OS_HELD_ACCEPTED to the set")
	}
	firstMatch(t, "internal/hostops/osupgrade.go", `name == "(apply-debs\.sh)" \|\| name == "packages\.txt"`)
	if slices.Contains(release.PanelKinds(), signv1.Kind_KIND_OS_DEBS) {
		t.Fatal("the panel file carries os_debs now: the release page says it does not")
	}
	for _, lang := range []string{"en", "fa"} {
		held := subsection(t, lang, "build-release", "packages", "held")
		for _, want := range []string{"`gather/os-debs/held.txt`", "`all`", `RELEASE_OS_HELD_ACCEPTED="<name> <name>" sh scripts/release-debs.sh gather --out gather`} {
			if !strings.Contains(held, want) {
				t.Errorf("%s: the steps for a held package lack %q", lang, want)
			}
		}
		set := pageSection(t, lang, "build-release", "os-debs")
		var copies []string
		for _, line := range strings.Split(set, "\n") {
			if strings.HasPrefix(line, "cp ") {
				copies = append(copies, line)
			}
		}
		if want := []string{
			"cp <node>/packaging/install/apply-debs.sh os-debs-set/",
			"cp gather/os-debs/packages.txt os-debs-set/",
			"cp gather/os-debs/*.deb os-debs-set/debs/",
		}; !slices.Equal(copies, want) {
			t.Errorf("%s: the folder of the set is filled by %q, want %q", lang, copies, want)
		}
		var ops struct {
			Kinds    map[string]string `json:"kinds"`
			Versions map[string]any    `json:"versions"`
		}
		if err := json.Unmarshal([]byte(slurp(t, filepath.Join(root, "packages", "i18n", "messages", lang, "ops.json"))), &ops); err != nil {
			t.Fatal(err)
		}
		button, _ := ops.Versions["fetch"].(string)
		if ops.Kinds["os_debs"] == "" || button == "" {
			t.Fatalf("%s: ops.json no longer names the os_debs card and its fetch button", lang)
		}
		for _, want := range []string{
			"./ctrlz-release build dir --kind os_debs --from os-debs-set --out os_debs\n",
			"./ctrlz-release pack --dir os_debs --root root.json --out os_debs-<version>.ctrlz\n",
			"sudo ctrlz os upgrade os_debs-<version>.ctrlz\n",
			"sudo ctrlz bundle import os_debs-<version>.ctrlz\n",
			"sudo ctrlz-node upgrade os <version>\n",
			"(/docs/tech/root-ceremony#sign-release)",
			ops.Kinds["os_debs"],
			strings.ReplaceAll(button, "{name}", "`<node>`"),
		} {
			if !strings.Contains(set, want) {
				t.Errorf("%s: the section of the system packages lacks %q", lang, want)
			}
		}
		if strings.Contains(set, "--out bundles/") {
			t.Errorf("%s: the set of system packages is packed into bundles/, which the panel build refuses", lang)
		}
		if !strings.Contains(pageSection(t, lang, "upgrade", "os"), "(/docs/tech/build-release#os-debs)") {
			t.Errorf("%s: the upgrade page asks for the file and does not say how it is made", lang)
		}
	}
}

// A resolver fix between two releases travels in a bundle of its own. Mutations caught: the paragraph that keeps Unbound out
// of the set of system packages dropped; a step of the bundle dropped or its kind renamed; the folder filled from the node
// debs and not from the set the gather step writes; the command the admin page prints renamed; the advertised node's refusal
// left unsaid; the three packages of the bundle changed in the builder.
func TestTechDocsBuildTheUnboundBundle(t *testing.T) {
	root := repoRoot(t)
	firstMatch(t, "scripts/release-debs.sh", `(mkdir -p unbound-debs)\n`)
	firstMatch(t, "scripts/release-debs.sh", `(list_set unbound-debs)\n`)
	packages := strings.Split(firstMatch(t, "internal/release/deb.go", `func unboundPackages\(\) \[\]string \{ return \[\]string\{(.+)\} \}`), ", ")
	firstMatch(t, "cmd/ctrlz-release/main.go", `("unbound": signv1\.Kind_KIND_UNBOUND)`)
	if slices.Contains(release.PanelKinds(), signv1.Kind_KIND_UNBOUND) {
		t.Fatal("the panel file carries unbound now: the release page says not to pack it into bundles/")
	}
	for _, lang := range []string{"en", "fa"} {
		note := pageSection(t, lang, "build-release", "os-debs")
		if !strings.Contains(note, "(#unbound)") {
			t.Errorf("%s: the set of system packages does not say where Unbound is", lang)
		}
		bundle := pageSection(t, lang, "build-release", "unbound")
		var copies []string
		for _, line := range strings.Split(bundle, "\n") {
			if line = strings.TrimSpace(line); strings.HasPrefix(line, "cp ") {
				copies = append(copies, line)
			}
		}
		if want := []string{
			"cp <node>/packaging/install/apply-debs.sh unbound-set/",
			"cp gather/unbound-debs/packages.txt unbound-set/",
			"cp gather/unbound-debs/*.deb unbound-set/debs/",
		}; !slices.Equal(copies, want) {
			t.Errorf("%s: the folder of the bundle is filled by %q, want %q", lang, copies, want)
		}
		var ops struct {
			Kinds    map[string]string `json:"kinds"`
			Versions map[string]any    `json:"versions"`
		}
		if err := json.Unmarshal([]byte(slurp(t, filepath.Join(root, "packages", "i18n", "messages", lang, "ops.json"))), &ops); err != nil {
			t.Fatal(err)
		}
		button, _ := ops.Versions["fetch"].(string)
		if ops.Kinds["unbound"] == "" || button == "" {
			t.Fatalf("%s: ops.json no longer names the unbound card and its fetch button", lang)
		}
		wants := []string{
			"./ctrlz-release build dir --kind unbound --from unbound-set --out unbound\n",
			"./ctrlz-release pack --dir unbound --root root.json --out unbound-<version>.ctrlz\n",
			"sudo ctrlz bundle import unbound-<version>.ctrlz\n",
			"sudo ctrlz-node upgrade unbound <version>\n",
			"(/docs/tech/root-ceremony#sign-release)",
			"`--serving`",
			ops.Kinds["unbound"],
			strings.ReplaceAll(button, "{name}", "`<node>`"),
		}
		for _, p := range packages {
			wants = append(wants, "`"+strings.Trim(p, `"`)+"`")
		}
		for _, want := range wants {
			if !strings.Contains(bundle, want) {
				t.Errorf("%s: the section of the Unbound bundle lacks %q", lang, want)
			}
		}
		if strings.Contains(bundle, "--out bundles/") {
			t.Errorf("%s: the Unbound bundle is packed into bundles/, which the panel build refuses", lang)
		}
	}
}

// The first services bundle needs no source (D100). Mutations caught: the base-only steps dropped or left without the check;
// the warning of the page again holding the services bundle back with filters and geoip, or not leading to the steps; the age
// limit of the base changing while the page keeps the old number.
func TestTechDocsBuildTheServicesBundleFromTheBaseAlone(t *testing.T) {
	days := strconv.Itoa(int(base.CheckedAgeLimit / (24 * time.Hour)))
	warning := regexp.MustCompile(`(?s)<Warning>(.*?)</Warning>`)
	for _, lang := range []string{"en", "fa"} {
		steps := subsection(t, lang, "build-release", "data", "base-only")
		for _, want := range []string{
			"./ctrlz-release catalog fetch --class services --base <service base folder> --base-only --out services-data\n",
			"./ctrlz-release catalog check --class services --base-only --dir services-data\n",
			"./ctrlz-release build dir --kind services --base-only --from services-data --out services --min-version <services version in use>\n",
			"`catalog_offline.key`", "`sudo ctrlz bundle import FILE`", " " + days + " ",
		} {
			if !strings.Contains(steps, want) {
				t.Errorf("%s: the steps of the services bundle from the base alone lack %q", lang, want)
			}
		}
		m := warning.FindStringSubmatch(techPage(t, lang, "build-release"))
		if m == nil {
			t.Fatalf("%s: the release page has no warning", lang)
		}
		for _, want := range []string{"`filters`", "`geoip`", "`nothing is announced`", "(#base-only)", "(#notices)"} {
			if !strings.Contains(m[1], want) {
				t.Errorf("%s: the warning of the release page lacks %q", lang, want)
			}
		}
	}
}

// THIRD_PARTY_NOTICES is written by hand, so the page is the only list of what goes in. Mutations caught: a command that
// lists the modules or packages dropped; a file of a bundled notice moved or removed from the source while the page still
// names it; a logo under another licence than CC0 added to the set and not to the page; a part that neither list shows
// (the Node.js runtime and the system packages of the images, the CA bundle, the font) dropped from the page.
func TestTechDocsSayWhatTheNoticesFileHolds(t *testing.T) {
	root := repoRoot(t)
	var logos []struct {
		Title   string `json:"title"`
		Licence string `json:"licence"`
	}
	if err := json.Unmarshal([]byte(slurp(t, filepath.Join(root, "packages", "icons", "logos", "manifest.json"))), &logos); err != nil {
		t.Fatal(err)
	}
	if len(logos) == 0 {
		t.Fatal("the logo manifest is empty")
	}
	files := []string{
		"packages/icons/flags/LICENSE", "internal/auth/pwstrength/persian/NOTICE.md", "internal/catalog/source/sources.yaml",
		"packages/icons/logos/manifest.json", "docs/licences", "cmd/ctrlz", "cmd/ctrlz-host",
		"docs/licences/dana.md",
	}
	for _, f := range files {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(f))); err != nil {
			t.Errorf("the release page names %s: %v", f, err)
		}
	}
	// What the release ships and no package list of Go or pnpm shows. The sources are read so that the page is tied to them.
	firstMatch(t, "deploy/docker/web.Dockerfile", `(?m)^FROM (node):`)
	firstMatch(t, "deploy/docker/Dockerfile", `(?m)^COPY --from=build (/etc/ssl/certs/ca-certificates\.crt) `)
	firstMatch(t, "packages/ui/src/providers/RootDocument.tsx", `import \{(dana)\} from`)
	for _, lang := range []string{"en", "fa"} {
		notices := pageSection(t, lang, "build-release", "notices")
		want := []string{
			"`THIRD_PARTY_NOTICES`", "./cmd/ctrlz ./cmd/ctrlz-host", "./cmd/ctrlz-node ./cmd/ctrlz-verify", "pnpm licenses list -r --prod",
			"`country-flag-icons`", "`world-atlas`", "`topojson-client`", "`jsqr`", "`catalog-data/NOTICES.md`", "Xray",
			"Node.js", "`dpkg-query -W`", "`ca-certificates`", "`docs/licences/dana.md`",
		}
		for _, f := range files[:5] {
			want = append(want, "`"+f+"`")
		}
		for _, l := range logos {
			if !strings.HasPrefix(l.Licence, "CC0") {
				want = append(want, l.Title)
			}
		}
		for _, w := range want {
			if !strings.Contains(notices, w) {
				t.Errorf("%s: the section of the notices file lacks %q", lang, w)
			}
		}
	}
}
