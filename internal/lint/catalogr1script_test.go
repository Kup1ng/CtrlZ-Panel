package lint_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// scripts/catalog-r1.sh (p6-catalog 17.7) must keep no fetched list, also when a signal reaches the script alone: a shell holds a
// trap back while a foreground child runs, so a script that only traps keeps the lists until the fetch ends by itself. The test
// runs the real script in the shells of the host with a stand-in for `go`, whose "release tool" writes a file into its temporary
// directory, signals the script and goes on working. CombinedOutput returns when every holder of the pipe has ended, so no
// assertion here depends on how fast the runner is.
//
// Catches: the tool run in the foreground, a trap that ends the script and leaves the tool running, a work directory that stays,
// and an exit status of the tool that the script loses.
func TestCatalogR1ScriptStopsItsToolAndKeepsNoFile(t *testing.T) {
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "catalog-r1.sh"))
	// The tool's last act: a signalled case waits long enough for the script's TERM, and says so if none came.
	const linger = "i=0\nwhile [ \"$i\" -lt 100 ]; do sleep 0.1; i=$((i+1)); done\necho x > \"$marks/finished\""
	for _, sh := range ssShells(t) {
		for name, c := range map[string]struct {
			body    string
			code    int
			stopped bool
		}{
			"TERM to the script": {body: "kill -TERM \"$PPID\"\n" + linger, code: 143, stopped: true},
			"INT to the script":  {body: "kill -INT \"$PPID\"\n" + linger, code: 130, stopped: true},
			"the tool fails":     {body: "exit 7", code: 7},
			"the tool passes":    {body: "exit 0", code: 0},
		} {
			t.Run(filepath.Base(sh)+" "+name, func(t *testing.T) {
				bin, marks, tmp := t.TempDir(), t.TempDir(), t.TempDir()
				write := func(file, text string) {
					if err := os.WriteFile(filepath.Join(bin, file), []byte("#!/bin/sh\n"+text+"\n"), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				write("tool", "marks='"+filepath.ToSlash(marks)+"'\ntrap 'echo x > \"$marks/stopped\"; exit 143' TERM\n"+
					"echo a-list > \"$TMPDIR/fetched\" && echo x > \"$marks/ran\"\n"+c.body)
				// `go build -o OUT ./cmd/ctrlz-release`: OUT is the third argument.
				write("go", "cp '"+filepath.ToSlash(filepath.Join(bin, "tool"))+"' \"$3\" && chmod +x \"$3\"")
				path := bin + string(os.PathListSeparator)
				// Git's shell on Windows finds its tools beside itself.
				if strings.HasSuffix(strings.ToLower(sh), `\git\usr\bin\sh.exe`) {
					path += filepath.Dir(sh) + string(os.PathListSeparator)
				}
				cmd := exec.Command(sh, script)
				cmd.Env = append(os.Environ(), "PATH="+path+os.Getenv("PATH"), "GITHUB_ACTIONS=true", "TMPDIR="+filepath.ToSlash(tmp))
				out, err := cmd.CombinedOutput()
				code := 0
				var exit *exec.ExitError
				if errors.As(err, &exit) {
					code = exit.ExitCode()
				} else if err != nil {
					t.Fatal(err)
				}
				if code != c.code {
					t.Errorf("exit %d, want %d\n%s", code, c.code, out)
				}
				if !fileExists(filepath.Join(marks, "ran")) {
					t.Fatalf("the script did not run the tool, or gave it no temporary directory\n%s", out)
				}
				if got := fileExists(filepath.Join(marks, "stopped")); got != c.stopped {
					t.Errorf("the tool was stopped: %v, want %v\n%s", got, c.stopped, out)
				}
				if fileExists(filepath.Join(marks, "finished")) {
					t.Error("the script waited for the tool to end by itself")
				}
				left, err := os.ReadDir(tmp)
				if err != nil {
					t.Fatal(err)
				}
				if len(left) != 0 {
					t.Errorf("the script left %s behind", left[0].Name())
				}
			})
		}
	}
}
