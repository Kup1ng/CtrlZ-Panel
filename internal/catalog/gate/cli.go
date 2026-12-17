package gate

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// Env is what the command reads. The caller (internal/app) owns the file system, so this package opens nothing itself and a test
// passes a fake.
type Env struct {
	ReadFile func(path string) ([]byte, error)
	DirFS    func(path string) fs.FS
}

// Usage is the text of `ctrlz catalog gate`.
const Usage = `usage: ctrlz catalog gate --base DIR --now YYYY-MM-DD [--previous DIR] [--names FILE] [--brands FILE]
                          [--logos FILE] [--eval DIR] [--lab] [--require-all] [--json]
  --base      the directory base/ of a services bundle (p6-catalog.md 8.1)
  --previous  the base it replaces: its slugs and wire ids may not change
  --names     docs/research/control-d-service-names.json (S6)
  --brands    docs/research/consensus/iran-brands.json (S4)
  --logos     a JSON array of the logo slugs the manifest has (S10)
  --eval      a directory with held-out.txt and foreign.txt (S9)
  --require-all  a line that had nothing to read fails instead of being skipped
It exits 1 when a line fails and 2 when it cannot read its input.`

// Main runs `ctrlz catalog gate`. The report goes to out and the script redirects it to the workspace, so the command writes no file.
func Main(args []string, env Env, out, errOut io.Writer) int {
	fl := flag.NewFlagSet("gate", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	var (
		baseDir  = fl.String("base", "", "")
		prevDir  = fl.String("previous", "", "")
		namesF   = fl.String("names", "", "")
		brandsF  = fl.String("brands", "", "")
		logosF   = fl.String("logos", "", "")
		evalDir  = fl.String("eval", "", "")
		nowS     = fl.String("now", "", "")
		lab      = fl.Bool("lab", false, "")
		requires = fl.Bool("require-all", false, "")
		asJSON   = fl.Bool("json", false, "")
	)
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 || *baseDir == "" || *nowS == "" {
		fmt.Fprintln(errOut, Usage)
		return 2
	}
	now, err := time.Parse("2006-01-02", *nowS)
	if err != nil {
		fmt.Fprintln(errOut, "--now is not a date")
		return 2
	}
	fail := func(what string, err error) int {
		fmt.Fprintf(errOut, "gate: %s: %v\n", what, err)
		return 2
	}
	reg, err := source.Load()
	if err != nil {
		return fail("registry", err)
	}
	in := Input{Now: now, Lab: *lab, Before: -1, Registry: reg}
	if in.Base, err = loadBase(env, *baseDir); err != nil {
		return fail("base", err)
	}
	if *prevDir != "" {
		if in.Previous, err = loadBase(env, *prevDir); err != nil {
			return fail("previous base", err)
		}
	}
	if *namesF != "" {
		raw, err := env.ReadFile(*namesF)
		if err != nil {
			return fail("names", err)
		}
		if err := json.Unmarshal(raw, &in.Names); err != nil {
			return fail("names", errors.New("not a JSON object of lists"))
		}
	}
	if *brandsF != "" {
		raw, err := env.ReadFile(*brandsF)
		if err != nil {
			return fail("brands", err)
		}
		var doc struct {
			Services []struct {
				NameEN string `json:"name_en"`
			} `json:"services"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fail("brands", errors.New("not the shape of iran-brands.json"))
		}
		for _, s := range doc.Services {
			in.BrandNames = append(in.BrandNames, s.NameEN)
		}
	}
	if *logosF != "" {
		raw, err := env.ReadFile(*logosF)
		if err != nil {
			return fail("logos", err)
		}
		var l []string
		if err := json.Unmarshal(raw, &l); err != nil {
			return fail("logos", errors.New("not a JSON array of slugs"))
		}
		in.Logos = map[string]bool{}
		for _, s := range l {
			in.Logos[s] = true
		}
	}
	if *evalDir != "" {
		efs := env.DirFS(*evalDir)
		for name, dst := range map[string]*[]string{"held-out.txt": &in.Sample, "foreign.txt": &in.Foreign} {
			raw, err := fs.ReadFile(efs, name)
			if err != nil {
				return fail("eval", err)
			}
			l, err := nameLines(raw)
			if err != nil {
				return fail("eval "+name, err)
			}
			*dst = l
		}
	}
	rep := Run(in)
	if *requires && len(rep.Skipped) > 0 {
		for _, s := range rep.Skipped {
			rep.Lines = append(rep.Lines, check.Result{ID: s, Total: 1, Samples: []string{"nothing to read, and --require-all is set"}})
		}
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", " ")
		if err := enc.Encode(rep); err != nil {
			return fail("report", err)
		}
	} else {
		_, _ = io.WriteString(out, rep.Text())
	}
	if rep.Failed() {
		return 1
	}
	return 0
}

func loadBase(env Env, dir string) (*base.Base, error) {
	files, err := base.ReadFS(env.DirFS(dir))
	if err != nil {
		return nil, err
	}
	return base.Parse(files)
}

// nameLines reads a list file of the eval directory: a name a line, `#` comments. A line that is not a canonical name is an error: a
// held-out site that could never be matched would lower the share without a word.
func nameLines(raw []byte) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 4096), 4096)
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = strings.TrimSpace(l[:i])
		}
		if l == "" {
			continue
		}
		c, ok := check.Canonical(l)
		if !ok || c != l {
			return nil, fmt.Errorf("line %d is not a canonical name", n)
		}
		out = append(out, c)
	}
	return out, sc.Err()
}
