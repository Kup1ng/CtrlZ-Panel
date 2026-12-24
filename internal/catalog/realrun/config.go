package realrun

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

// Config is what a run needs.
type Config struct {
	// Registry is the embedded registry in the job; a test gives a small one.
	Registry *source.Registry
	// Approved are the ids the run may fetch (Approved() in the job). Nothing else of the registry is asked for.
	Approved []string
	// Getter is the one fetch client of the catalogue class, with the hosts of the registry.
	Getter fetch.Getter
	// Out takes the report, one `r1 ...` line per fact.
	Out io.Writer
	// Now is the clock of the date checks; nil reads the application clock.
	Now func() time.Time
	// WorkDir is where the temporary directory of the run is made; empty is the system's.
	WorkDir string
	// Base and Sample with Foreign switch on the lines of 8.7 that need the base and the eval files of the workspace. They are
	// never in the published repository, so the GitHub job runs without them (17.7).
	Base            *base.Base
	Sample, Foreign []string

	// printed are the hashes of the licence texts already in the report.
	printed map[string]bool
}

func (c *Config) check() error {
	if c.Registry == nil || c.Getter == nil || c.Out == nil || len(c.Approved) == 0 {
		return errors.New("realrun: the registry, the approved list, the client and the output are required")
	}
	if c.Now == nil {
		c.Now = appclock.Now
	}
	c.printed = map[string]bool{}
	return nil
}

// approved lists the approved sources of the registry that have something to fetch, in registry order.
func (c *Config) approved() []source.Source {
	var out []source.Source
	for _, s := range c.Registry.Sources() {
		if s.Online() && slices.Contains(c.Approved, s.ID) {
			out = append(out, s)
		}
	}
	return out
}

// line prints one fact of the report as `r1 <kind> key=value ...`. Every value is a constant of the registry, a number, a hash or a
// word of a closed list; text of an upstream file or answer never comes here (a licence text goes through printText).
func (c *Config) line(kind string, kv ...any) {
	var b strings.Builder
	b.WriteString("r1 " + kind)
	for i := 0; i+1 < len(kv); i += 2 {
		fmt.Fprintf(&b, " %v=%v", kv[i], kv[i+1])
	}
	c.write(b.String())
}

// write puts one line into the report. A report that cannot be written has nobody to tell, so the error is dropped.
func (c *Config) write(line string) {
	_, _ = io.WriteString(c.Out, line+"\n")
}

// peakMemory prints the high-water mark of the process's resident memory after a phase. It is the whole process so far, so a
// phase's own cost is the step up from the line before. Only Linux states it, which is where the job runs.
func (c *Config) peakMemory(after string) {
	b, err := os.ReadFile("/proc/self/status")
	if err == nil {
		for _, l := range bytes.Split(b, []byte("\n")) {
			if f := strings.Fields(string(l)); len(f) >= 2 && f[0] == "VmHWM:" {
				if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil {
					c.line("memory", "after", after, "peak_rss_bytes", kb*1024)
					return
				}
			}
		}
	}
	c.line("memory", "after", after, "peak_rss_bytes", "unknown")
}
