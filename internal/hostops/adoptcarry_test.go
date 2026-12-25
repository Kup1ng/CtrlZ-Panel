package hostops

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The names the check requires are the names gen-secrets.sh makes and the Compose file mounts. A name missing from the list would be
// carried without being looked for, and gen-secrets.sh would make a new one in the window; a name of nobody's would refuse the server.
// Mutations: dropping a name from AdoptSecretNames, or adding one to the script or the Compose file alone, fails here.
func TestAdoptSecretNames(t *testing.T) {
	listed := slices.Sorted(slices.Values(AdoptSecretNames()))

	// The 47 files of the server, as the lab builds them, and the one the release adds.
	m := regexp.MustCompile(`(?s)\nSECRET_NAMES='([^']*)'`).FindStringSubmatch(repoText(t, "scripts/adoptlab/old-host/files.sh"))
	if m == nil {
		t.Fatal("no SECRET_NAMES in files.sh")
	}
	server := append(strings.Fields(m[1]), "clickhouse_backup_password")
	slices.Sort(server)
	if !slices.Equal(listed, server) {
		t.Errorf("listed %v\nthe server and the one new name %v", listed, server)
	}

	script := repoText(t, "scripts/gen-secrets.sh")
	var made []string
	for _, m := range regexp.MustCompile(`(?m)^\s*gen_(?:key|pub) ([a-z0-9_]+)|^\s*f="\$dir/([a-z0-9_]+)"`).FindAllStringSubmatch(script, -1) {
		made = append(made, m[1]+m[2])
	}
	loop := regexp.MustCompile(`(?s)\nfor name in (.*?); do`).FindStringSubmatch(script)
	if loop == nil || len(made) < 10 {
		t.Fatalf("gen-secrets.sh was not read: %d names", len(made))
	}
	made = append(made, strings.Fields(strings.ReplaceAll(loop[1], "\\", " "))...)

	_, secrets, ok := strings.Cut(repoText(t, "deploy/compose/docker-compose.yml"), "\nsecrets:\n")
	if !ok {
		t.Fatal("the Compose file has no secrets section")
	}
	var mounted []string
	for _, line := range strings.Split(secrets, "\n") {
		if line != "" && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "#") {
			break
		}
		if m := regexp.MustCompile(`^  ([a-z0-9_]+):`).FindStringSubmatch(line); m != nil {
			mounted = append(mounted, m[1])
		}
	}
	if len(mounted) < 20 {
		t.Fatalf("only %d secrets were read from the Compose file", len(mounted))
	}
	for _, name := range append(made, mounted...) {
		if !slices.Contains(listed, name) {
			t.Errorf("%s is not in AdoptSecretNames", name)
		}
	}
	// A leftover is a name the script does not know; one that it makes again must be required like the rest.
	for _, name := range AdoptLeftoverSecrets() {
		if slices.Contains(made, name) || slices.Contains(mounted, name) {
			t.Errorf("%s is made or mounted and is listed as a leftover", name)
		}
	}
}
