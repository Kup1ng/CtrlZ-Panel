package tenant

import (
	"context"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// Real is the Host of a tenant restore on a panel server. It owns no decision: the order and the refusals are Run's.
type Real struct {
	// LiveHost is the host of the running system; its scratch twin is made from it.
	LiveHost *restore.RealHost
	// Cfg is the restore configuration whose Host is the scratch twin (Real makes it in New); Plan and Lines are the point it recovers.
	Cfg   restore.Config
	Plan  restore.Plan
	Lines []catalog.Line
	// Audit sends the note through the running admin container (a tenant restore stops no service).
	Audit backup.AdminRecorder
}

// New makes the Host from the live one and the restore configuration of the point.
func New(live *restore.RealHost, cfg restore.Config, plan restore.Plan, lines []catalog.Line, audit backup.AdminRecorder) *Real {
	cfg.Host = live.ForScratch()
	return &Real{LiveHost: live, Cfg: cfg, Plan: plan, Lines: lines, Audit: audit}
}

func (r *Real) scratch() *restore.RealHost { return r.Cfg.Host.(*restore.RealHost) }

func (r *Real) Live(ctx context.Context, script string) (string, error) {
	return r.LiveHost.Live(ctx, script)
}

// RecoverScratch clears what an earlier run left, recovers the point and starts it.
func (r *Real) RecoverScratch(ctx context.Context) error {
	sc := r.scratch()
	// A dump that a killed run left holds a tenant's rows in plain text: the next run removes it before it starts (13.2 X6).
	if _, err := restore.SweepStageFiles(r.LiveHost.Ops, "", appclock.Now(), 0); err != nil {
		return err
	}
	if err := sc.ScratchStop(ctx); err != nil {
		return err
	}
	if err := r.Cfg.RecoverScratch(ctx, r.Plan, r.Lines); err != nil {
		return err
	}
	return sc.ScratchStart(ctx)
}

func (r *Real) ScratchRun(ctx context.Context, script string) (string, error) {
	return r.scratch().ScratchRun(ctx, script)
}
func (r *Real) ScratchDump(ctx context.Context) (string, error) { return r.scratch().ScratchDump(ctx) }
func (r *Real) ScratchStop(ctx context.Context) error           { return r.scratch().ScratchStop(ctx) }
func (r *Real) LoadStage(ctx context.Context, path string) error {
	return r.LiveHost.LoadFile(ctx, path)
}

func (r *Real) Note(ctx context.Context, fields map[string]string) error {
	return r.Audit.NoteErr(ctx, "tenant.restore", fields)
}

func (r *Real) Rotate(ctx context.Context, items []string, save func([]string) error) ([]string, error) {
	return r.LiveHost.RotateEndpoints(ctx, items, save)
}

var _ Host = (*Real)(nil)
