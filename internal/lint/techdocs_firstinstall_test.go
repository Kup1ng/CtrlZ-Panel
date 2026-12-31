package lint_test

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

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
