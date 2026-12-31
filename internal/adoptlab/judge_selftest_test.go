package adoptlab

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The judge is the only thing that can turn the adopt job red for what the run did, so it is held here to failing: evidence
// that passes, and then one change at a time that it must see.

// planted stands for a secret in the logs; it is shaped so that no scanner of the tree takes it for one.
const planted = "zzzzzzzzzzzz-planted-zzzzzzzzzzzz"

func snapshotText(newPanel bool, extra bool) string {
	var b strings.Builder
	for i, s := range services() {
		image, id := "old-image-"+s, fmt.Sprintf("old%02d", i)
		if newPanel {
			image, id = "ctrlz/"+s+":"+release, fmt.Sprintf("new%02d", i)
		}
		fmt.Fprintf(&b, "container %s %s %s running healthy\n", s, id, image)
	}
	for _, t := range []string{"a", "b"} {
		for _, table := range []string{"users", "sessions", "webauthn_credentials", "api_tokens", "profiles", "endpoints"} {
			fmt.Fprintf(&b, "count %s %s 1\n", t, table)
		}
		fmt.Fprintf(&b, "ch %s 100\n", t)
	}
	b.WriteString("count all tenants 2\ncount all nodes 2\n")
	if newPanel {
		b.WriteString("current /opt/ctrlz/releases/" + release + "\nnft inet ctrlz_panel\n")
	} else {
		b.WriteString("current none\nnft inet ctrlz\nnft inet ctrlz_panel\n")
		if extra {
			b.WriteString("oldnode " + extraNode + "\n")
		}
	}
	b.WriteString("unit ctrlz-firewall.service active\nunit ctrlz-firewall.timer active\nunit ctrlz-acme-renew.timer active\n" +
		"unit ctrlz-adopt-back.timer inactive\nunit ctrlz-adopt-job.service inactive\n")
	return b.String()
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// goodRun writes the logs of a group in which every case went as it must.
func goodRun(t *testing.T, group string) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "group"), group+"\n")
	cases, ok := wantCases(group)
	if !ok {
		t.Fatalf("no group %s", group)
	}
	for _, w := range cases {
		before, after := snapshotText(false, false), snapshotText(false, false)
		facts := map[string]string{}
		for k, v := range w.facts {
			facts[k] = v
		}
		if w.prepared {
			facts["prepare_exit"] = "0"
		}
		var f *adoptFile
		switch w.outcome {
		case refused:
			facts["start_exit"] = "9"
			writeFile(t, filepath.Join(dir, w.name, "start.out"), "refused "+w.word+": planted\nadopt start: refused (1); nothing was changed\n")
		case untouched, reverted:
			facts["start_exit"], facts["status_exit"] = "0", "1"
			f = &adoptFile{Result: "reverted", Code: w.code, Step: w.step, FinishedAt: "2026-12-24T00:00:00Z"}
			if w.outcome == reverted {
				f.StoppedAt = "2026-12-24T00:00:00Z"
			}
		case adopted:
			facts["start_exit"], facts["status_exit"] = "0", "0"
			facts["peers"] = strings.Join(nodeAddrs(), " ")
			after = snapshotText(true, false)
			f = &adoptFile{Result: "adopted", Release: release, FinishedAt: "2026-12-24T00:00:00Z"}
		case kept:
			facts["peers"] = strings.Join(nodeAddrs(), " ")
			before, after = snapshotText(true, false), snapshotText(true, false)
			f = &adoptFile{Result: "adopted", Release: release, FinishedAt: "2026-12-24T00:00:00Z", RemovedAt: "2026-12-24T00:00:00Z"}
		}
		if w.name == "kill-step4" {
			before, after = snapshotText(false, true), snapshotText(false, true)
		}
		var lines strings.Builder
		for k, v := range facts {
			fmt.Fprintf(&lines, "%s=%s\n", k, v)
		}
		writeFile(t, filepath.Join(dir, w.name, "before.txt"), before)
		writeFile(t, filepath.Join(dir, w.name, "after.txt"), after)
		writeFile(t, filepath.Join(dir, w.name, "facts.txt"), lines.String())
		writeFile(t, filepath.Join(dir, w.name, "done"), "")
		if len(w.journal) > 0 {
			writeFile(t, filepath.Join(dir, w.name, "journal.txt"), strings.Join(w.journal, "\n")+"\n")
		}
		if f != nil {
			b, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, w.name, "adopt.json"), string(b))
		}
	}
	return dir
}

func TestJudgePassesAGoodRun(t *testing.T) {
	for _, group := range []string{"clean", "faults-a", "faults-b"} {
		if found := judge(goodRun(t, group), group, []string{planted}); len(found) != 0 {
			t.Errorf("%s: a good run is refused:\n%s", group, strings.Join(found, "\n"))
		}
	}
}

// edit replaces old with new in one file of the logs, and fails the test when old is not there: a change that changed
// nothing would prove nothing.
func edit(t *testing.T, dir, file, old, new string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(file))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), old) {
		t.Fatalf("%s does not hold %q", file, old)
	}
	writeFile(t, path, strings.Replace(string(b), old, new, 1))
}

// TestJudgeSeesEveryBreak. Mutations it catches: any check of judge.go taken out, or made to pass on evidence that is not
// there.
func TestJudgeSeesEveryBreak(t *testing.T) {
	remove := func(file string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, filepath.FromSlash(file))); err != nil {
				t.Fatal(err)
			}
		}
	}
	change := func(file, old, new string) func(*testing.T, string) {
		return func(t *testing.T, dir string) { edit(t, dir, file, old, new) }
	}
	for _, c := range []struct {
		name, group string
		break_      func(*testing.T, string)
		says        string
	}{
		{"a case that did not end", "faults-a", remove("kill-step8/done"), "kill-step8: done was not written"},
		{"a case with no snapshot after", "faults-b", remove("disk-full/after.txt"), "disk-full: after.txt was not written"},
		{"the logs of another group", "clean", change("group", "clean", "faults-a"), "group:"},
		{"a container made anew where nothing may change", "faults-a", change("refused-env/after.txt", "old03", "old93"), "the container of clickhouse"},
		{"a refusal with another word", "faults-a", change("refused-secret/start.out", "refused secret_missing:", "refused disk:"), "did not refuse with secret_missing"},
		{"a refusal that started", "faults-a", change("refused-node/facts.txt", "start_exit=9", "start_exit=0"), "refused-node: start_exit"},
		{"an untouched run that stopped the old stack", "faults-a", change("kill-step2/adopt.json", `"stopped_at":""`, `"stopped_at":"x"`), "the old stack was stopped"},
		{"a reverted run that never stopped it", "faults-b", change("node-lost/adopt.json", `"stopped_at":"2026-12-24T00:00:00Z"`, `"stopped_at":""`), "never stopped"},
		{"another code", "faults-b", change("app-unhealthy/adopt.json", "services_unhealthy", "interrupted"), "app-unhealthy: the run ended at step"},
		{"a full disk with a third code", "faults-b", change("disk-full/adopt.json", "copy_failed", "data_failed"), "disk-full: the run ended at step"},
		{"a full disk whose cause is nowhere", "faults-b", change("disk-full/journal.txt", "step 5 failed (copy_failed)", ""), "disk-full: the journal does not say"},
		{"another step", "faults-a", change("kill-step5/adopt.json", `"step":5`, `"step":6`), "kill-step5: the run ended at step 6"},
		{"a tenant's rows lost", "faults-a", change("kill-step8/after.txt", "count b users 1", "count b users 0"), "count b users"},
		{"rows of ClickHouse twice", "faults-b", change("kill-step9/after.txt", "ch a 100", "ch a 200"), `ch a was "100" and is "200"`},
		{"a service that is down", "faults-b", change("back-broken/after.txt", "running healthy", "exited -"), "back-broken: the service admin"},
		{"the node file of the release left", "faults-b", change("app-unhealthy/after.txt", "current none", "current none\nnodefile present"), "node file of the release"},
		{"a `back` before the run that was answered with nothing", "faults-a", change("back-early/facts.txt", "cancelled=yes", "cancelled=no"), "back-early: cancelled"},
		{"the release left linked", "faults-a", change("migrate-fails/after.txt", "current none", "current /opt/ctrlz/releases/"+release), "linked as current"},
		{"the gate left loaded", "faults-a", change("kill-step4/after.txt", "nft inet ctrlz\n", "nft inet ctrlz\nnft inet ctrlz_gate\n"), "the gate of the run"},
		{"the old firewall gone", "faults-b", change("hang-deadline/after.txt", "nft inet ctrlz\n", ""), "the table inet ctrlz of the old firewall"},
		{"the certificate timer off", "faults-b", change("app-unhealthy/after.txt", "ctrlz-acme-renew.timer active", "ctrlz-acme-renew.timer inactive"), "ctrlz-acme-renew.timer"},
		{"a fault that never acted", "faults-b", change("back-broken/facts.txt", "fired=5", "fired=1"), "back-broken: fired"},
		{"a way back that was never tried again", "faults-b", change("back-broken/journal.txt", "step 5, which is tried again", ""), "the journal does not say"},
		{"a case with no journal", "faults-b", remove("back-broken/journal.txt"), "journal.txt was not written"},
		{"a probe that got through", "faults-a", change("kill-step4/facts.txt", "probe_443=dropped", "probe_443=open"), "probe_443"},
		{"the old firewall's extra node lost", "faults-a", change("kill-step4/after.txt", "oldnode "+extraNode+"\n", ""), "the node " + extraNode},
		{"a rehearsal that failed", "faults-a", change("kill-step4/facts.txt", "prepare_exit=0", "prepare_exit=9"), "kill-step4: prepare_exit"},
		{"an adopted panel on an old image", "clean", change("clean/after.txt", "ctrlz/hub:"+release, "ctrlz/panel:dev"), "the service hub runs the image"},
		{"a node that did not come back", "faults-b", change("kill-finish/facts.txt", "198.51.100.103", ""), "198.51.100.103 holds no connection"},
		{"a cleanup that left no mark", "clean", change("cleanup/adopt.json", `"removed_at":"2026-12-24T00:00:00Z"`, `"removed_at":""`), "no removed_at"},
		{"a second start that replaced a container", "clean", change("second-start/after.txt", "new00", "new90"), "the container of admin"},
		{"a clean run with the tool elsewhere", "clean", change("clean/facts.txt", "tool_at_place=yes", "tool_at_place=no"), "clean: tool_at_place"},
		{"a held inbox that took a file", "clean", change("held-inbox/facts.txt", "import_exit=1", "import_exit=0"), "held-inbox: import_exit"},
		{"a secret in a log", "clean", change("clean/facts.txt", "fifo=fifo", "fifo=fifo\nx="+planted), "holds a secret value"},
	} {
		dir := goodRun(t, c.group)
		c.break_(t, dir)
		found := strings.Join(judge(dir, c.group, []string{planted}), "\n")
		if !strings.Contains(found, c.says) {
			t.Errorf("%s: want a problem with %q, got:\n%s", c.name, c.says, found)
		}
		if strings.Contains(found, planted) {
			t.Errorf("%s: a problem shows the secret value", c.name)
		}
	}
}

// TestJudgeRefusesEmptyEvidence: two snapshots of a database that could not be read compare equal, and no secret list
// finds no secret.
func TestJudgeRefusesEmptyEvidence(t *testing.T) {
	dir := goodRun(t, "faults-a")
	edit(t, dir, "refused-env/before.txt", "count all tenants 2", "")
	edit(t, dir, "refused-env/after.txt", "count all tenants 2", "")
	found := strings.Join(judge(dir, "faults-a", nil), "\n")
	for _, says := range []string{"refused-env before: the database shows", "the list of secret values is empty"} {
		if !strings.Contains(found, says) {
			t.Errorf("want a problem with %q, got:\n%s", says, found)
		}
	}
}

// TestJudgeAndScriptNameTheSameCases. Mutation it catches: a case renamed or dropped in run.sh, which the job would only show
// after two hours of runner time.
func TestJudgeAndScriptNameTheSameCases(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "scripts", "adoptlab", "run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(b)
	for _, group := range []string{"clean", "faults-a", "faults-b"} {
		cases, _ := wantCases(group)
		_, body, found := strings.Cut(script, "\ngroup_"+strings.ReplaceAll(group, "-", "_")+"() {\n")
		body, _, closed := strings.Cut(body, "\n}\n")
		if !found || !closed {
			t.Fatalf("run.sh has no function of the group %s", group)
		}
		// Some cases have a function of their own, which the group calls by name.
		for _, call := range []string{"killed_prepare", "case_step4", "case_step8_view"} {
			if strings.Contains(body, "  "+call+"\n") {
				_, own, _ := strings.Cut(script, "\n"+call+"() {\n")
				own, _, _ = strings.Cut(own, "\n}\n")
				body += "\n" + own
			}
		}
		for _, w := range cases {
			if !strings.Contains(body, "  begin "+w.name+"\n") && !strings.Contains(body, "  refused "+w.name+" ") {
				t.Errorf("the group %s of run.sh does not run the case %s", group, w.name)
			}
		}
		if got := strings.Count(body, "  begin ") + strings.Count(body, "  refused "); got != len(cases) {
			t.Errorf("the group %s of run.sh runs %d cases, the judge knows %d", group, got, len(cases))
		}
	}
}
