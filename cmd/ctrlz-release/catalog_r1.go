package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/gate"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/realrun"
)

const (
	r1Usage    = "usage: catalog r1 [--pins FILE] [--mode auto|licences|run] [--base DIR [--eval DIR]]"
	r1PinUsage = "usage: catalog r1-pin --log FILE [--pins FILE] [--accept ID=SHA256]... --out NEWFILE"
	// r1Refusal is also what scripts/catalog-r1.sh says.
	r1Refusal = "this run downloads the catalogue lists, which is allowed on GitHub Actions only (Plan.md D167 item 12)"
)

// catalogR1 is the real data run (p6-catalog 17.7). The job runs it with the committed pins: while nothing is pinned it prints the
// licence texts and their hashes for a person to pin, and once sources are pinned it fetches and judges them. It exits 1 when any
// source did not pass, after it has reported all of them.
func catalogR1(ctx context.Context, args []string, out io.Writer, now time.Time, d deps) error {
	fs0 := flags("catalog r1")
	mode := fs0.String("mode", "auto", "")
	pinsPath := fs0.String("pins", "", "")
	baseDir := fs0.String("base", "", "")
	evalDir := fs0.String("eval", "", "")
	if err := fs0.Parse(args); err != nil || fs0.NArg() != 0 || (*evalDir != "" && *baseDir == "") {
		return errors.New(r1Usage)
	}
	switch *mode {
	case "auto", "licences", "run":
	default:
		return errors.New(r1Usage)
	}
	// The script refuses too; this is for the built tool run by hand, which would otherwise fetch on any Linux machine.
	if d.inActions == nil || !d.inActions() {
		return errors.New("catalog r1: " + r1Refusal)
	}
	reg, err := d.registry()
	if err != nil {
		return err
	}
	if *pinsPath != "" {
		pins, err := readPins(*pinsPath)
		if err != nil {
			return err
		}
		if reg, err = realrun.Apply(reg, realrun.Approved(), pins); err != nil {
			return err
		}
	}
	get, err := d.getter(reg)
	if err != nil {
		return fmt.Errorf("the fetch client: %w", err)
	}
	cfg := realrun.Config{Registry: reg, Approved: realrun.Approved(), Getter: get, Out: out, Now: func() time.Time { return now }}
	if *baseDir != "" {
		files, err := base.ReadFS(os.DirFS(*baseDir))
		if err != nil {
			return fmt.Errorf("the base: %w", err)
		}
		if cfg.Base, err = base.Parse(files); err != nil {
			return fmt.Errorf("the base: %w", err)
		}
	}
	if *evalDir != "" {
		efs := os.DirFS(*evalDir)
		for name, dst := range map[string]*[]string{"held-out.txt": &cfg.Sample, "foreign.txt": &cfg.Foreign} {
			raw, err := fs.ReadFile(efs, name)
			if err != nil {
				return fmt.Errorf("eval: %w", err)
			}
			if *dst, err = gate.NameLines(raw); err != nil {
				return fmt.Errorf("eval %s: %w", name, err)
			}
		}
	}
	if *mode == "auto" {
		*mode = "licences"
		for _, s := range reg.Sources() {
			if s.Fetchable() {
				*mode = "run"
			}
		}
	}
	bad := 0
	if *mode == "licences" {
		if bad, err = realrun.Licences(ctx, cfg); err != nil {
			return err
		}
	} else {
		sum, err := realrun.Run(ctx, cfg)
		if err != nil {
			return err
		}
		bad = sum.Problems + sum.NotPinned
	}
	if bad > 0 {
		return fmt.Errorf("r1: %d problems; see the lines above", bad)
	}
	return nil
}

func readPins(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return realrun.ReadPinFile(b)
}

// accepted collects the `--accept id=sha256` flags.
type accepted map[string]string

func (a accepted) String() string { return "" }

func (a accepted) Set(v string) error {
	id, hash, ok := strings.Cut(v, "=")
	if !ok || id == "" || (a[id] != "" && a[id] != hash) {
		return errors.New("--accept is ID=SHA256, once a source")
	}
	a[id] = hash
	return nil
}

// catalogR1Pin writes the pins file: the pins it already holds and those of the log of a run, for approved sources only. A text the
// run could not take as the declared licence is pinned only when --accept names the source and the hash the log printed for it, so
// a person has to have looked. A source that holds another hash is refused: a changed licence is edited by hand. It writes a new
// file and never one it read, and it announces nothing to a panel.
func catalogR1Pin(args []string, out io.Writer, d deps) error {
	fs0 := flags("catalog r1-pin")
	logPath := fs0.String("log", "", "")
	pinsPath := fs0.String("pins", "", "")
	dst := fs0.String("out", "", "")
	accept := accepted{}
	fs0.Var(accept, "accept", "")
	if err := fs0.Parse(args); err != nil || *logPath == "" || *dst == "" || fs0.NArg() != 0 {
		return errors.New(r1PinUsage)
	}
	logText, err := os.ReadFile(*logPath)
	if err != nil {
		return err
	}
	log, err := realrun.ReadLog(bytes.NewReader(logText))
	if err != nil {
		return err
	}
	pins := map[string]string{}
	if *pinsPath != "" {
		if pins, err = readPins(*pinsPath); err != nil {
			return err
		}
	}
	add := log.Pins
	for id, hash := range accept {
		if log.Unpinnable[id] != hash {
			return fmt.Errorf("catalog r1-pin: the log has no r1-unpinnable line for %q with that hash", id)
		}
		add[id] = hash
	}
	if len(add) == 0 {
		return errors.New("catalog r1-pin: the log pins nothing; read the texts and use --accept for those that are the declared licence")
	}
	for id, hash := range add {
		if pins[id] != "" && pins[id] != hash {
			return fmt.Errorf("catalog r1-pin: %q is pinned with another licence hash", id)
		}
		pins[id] = hash
	}
	reg, err := d.registry()
	if err != nil {
		return err
	}
	// The file must apply to the registry before it is written, so that the job does not find that out.
	pinned, err := realrun.Apply(reg, realrun.Approved(), pins)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(realrun.PinFile(pins))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	for _, id := range realrun.Approved() {
		if s, ok := pinned.Get(id); ok && !s.Fetchable() {
			fmt.Fprintf(out, "not pinned: %s\n", id)
		}
	}
	fmt.Fprintf(out, "pinned %d sources\n", len(pins))
	return nil
}
