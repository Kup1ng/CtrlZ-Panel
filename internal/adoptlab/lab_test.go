package adoptlab

import (
	"os"
	"strings"
	"testing"
)

// TestAdoptLab judges one group of the adopt job. It skips everywhere else: the evidence is of a run on a CI runner.
func TestAdoptLab(t *testing.T) {
	if os.Getenv("CTRLZ_ADOPTLAB") != "1" {
		t.Skip("CTRLZ_ADOPTLAB is not 1: this test judges the logs of scripts/adoptlab/run.sh, which only the adopt job makes")
	}
	dir, group := os.Getenv("CTRLZ_ADOPTLAB_LOGS"), os.Getenv("CTRLZ_ADOPTLAB_GROUP")
	if dir == "" || group == "" {
		t.Fatal("CTRLZ_ADOPTLAB=1 needs CTRLZ_ADOPTLAB_LOGS, the log directory of the run, and CTRLZ_ADOPTLAB_GROUP")
	}
	b, err := os.ReadFile(os.Getenv("CTRLZ_ADOPTLAB_SECRETS"))
	if err != nil {
		t.Fatal("CTRLZ_ADOPTLAB_SECRETS, the file of secret values the script knew, is not readable: without it the logs cannot be searched")
	}
	var secrets []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			secrets = append(secrets, l)
		}
	}
	for _, p := range judge(dir, group, secrets) {
		t.Error(p)
	}
}
