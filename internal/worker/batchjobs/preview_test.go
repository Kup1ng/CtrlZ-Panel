package batchjobs_test

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/batchjobs"
)

// The preview jobs of P5 9.1 in the runner of the batch jobs: the drain learns the kind, River runs it in its own queue with the
// runner, and the sweep frees the tenant's place when nothing can end the row.

// previewRun records the jobs it was given.
type previewRun struct {
	mu   sync.Mutex
	seen [][2]uuid.UUID
}

func (p *previewRun) Run(_ context.Context, tenant, job uuid.UUID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen = append(p.seen, [2]uuid.UUID{tenant, job})
}

func (p *previewRun) ran() [][2]uuid.UUID {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([][2]uuid.UUID(nil), p.seen...)
}

// previewFx is newFx with a runner that has a preview runner, and no job of the seed: each seeded tenant holds one queued preview job,
// which is its one place.
func previewFx(t *testing.T) (*fx, *previewRun) {
	t.Helper()
	f := newFx(t)
	f.exec(t, `DELETE FROM ctrlz.filter_preview_jobs`)
	f.exec(t, `DELETE FROM ctrlz.job_outbox`)
	pr := &previewRun{}
	r, err := batchjobs.New(batchjobs.Config{Store: f.worker, Env: f.env, Preview: pr, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Poll: 100 * time.Millisecond, Now: appclock.Func(func() time.Time { return f.now })})
	if err != nil {
		t.Fatal(err)
	}
	f.runner = r
	return f, pr
}

func (f *fx) queuePreview(t *testing.T, tenant, profile uuid.UUID) (uuid.UUID, error) {
	t.Helper()
	var id uuid.UUID
	err := f.tenant.WithTenant(f.ctx, tenant, store.TxOpts{}, func(tx store.Tx) (e error) {
		id, e = tx.PreviewCreate(profile, "ads-trackers", "strict", "balanced", 1, 1)
		return e
	})
	return id, err
}

func (f *fx) previewStatus(t *testing.T, id uuid.UUID) (status, errCode string) {
	t.Helper()
	var e *string
	f.scan(t, `SELECT status, error FROM ctrlz.filter_preview_jobs WHERE id = $1`, []any{id}, &status, &e)
	if e != nil {
		errCode = *e
	}
	return status, errCode
}

func (f *fx) agePreview(t *testing.T, id uuid.UUID, d time.Duration) {
	t.Helper()
	f.exec(t, `ALTER TABLE ctrlz.filter_preview_jobs DISABLE TRIGGER touch_updated_at`)
	f.exec(t, `UPDATE ctrlz.filter_preview_jobs SET created_at = $2, updated_at = $2 WHERE id = $1`, id, f.now.Add(-d))
	f.exec(t, `ALTER TABLE ctrlz.filter_preview_jobs ENABLE TRIGGER touch_updated_at`)
}

// TestAPreviewIsDrainedIntoItsOwnQueueAndRun: the outbox row of the api becomes a River job of the kind filter_preview, and the
// runner gets the tenant of the row and the id of the job; the other tenant's runner call never happens.
func TestAPreviewIsDrainedIntoItsOwnQueueAndRun(t *testing.T) {
	f, pr := previewFx(t)
	id, err := f.queuePreview(t, f.A.Tenant, f.A.Profile)
	if err != nil {
		t.Fatal(err)
	}
	var kind string
	f.scan(t, `SELECT kind FROM ctrlz.job_outbox WHERE tenant_id = $1`, []any{f.A.Tenant}, &kind)
	if kind != "filter_preview" {
		t.Fatalf("outbox kind %q", kind)
	}
	f.start(t)
	testwait.Until(t, 60*time.Second, "the runner to get the job", func() bool { return len(pr.ran()) > 0 })
	got := pr.ran()
	if len(got) != 1 || got[0] != [2]uuid.UUID{f.A.Tenant, id} {
		t.Fatalf("the runner got %v", got)
	}
	var left int
	f.scan(t, `SELECT count(*) FROM ctrlz.job_outbox`, nil, &left)
	if left != 0 {
		t.Fatalf("the drain left %d rows", left)
	}
	var queue, kindRiver string
	f.scan(t, `SELECT queue, kind FROM river.river_job WHERE args->>'job_id' = $1`, []any{id.String()}, &queue, &kindRiver)
	if queue != "preview" || kindRiver != "filter_preview" {
		t.Fatalf("River holds the job in queue %q as %q", queue, kindRiver)
	}
}

// TestATenantHasOneActivePreview: a second ask while one is queued or running is the conflict that the api answers as job_running, and
// another tenant's place is its own.
func TestATenantHasOneActivePreview(t *testing.T) {
	f, _ := previewFx(t)
	if _, err := f.queuePreview(t, f.A.Tenant, f.A.Profile); err != nil {
		t.Fatal(err)
	}
	if _, err := f.queuePreview(t, f.A.Tenant, f.A.Profile); err == nil {
		t.Fatal("a second job was queued")
	}
	if _, err := f.queuePreview(t, f.B.Tenant, f.B.Profile); err != nil {
		t.Fatalf("tenant B has a place of its own: %v", err)
	}
}

// TestTheSweepFreesThePlaceOfAKilledPreview: a queued or running preview older than 15 minutes with no outbox row and no River job
// becomes failed with `interrupted`; a young one, one that has an outbox row and one that is done are left as they are.
func TestTheSweepFreesThePlaceOfAKilledPreview(t *testing.T) {
	f, _ := previewFx(t)
	old, err := f.queuePreview(t, f.A.Tenant, f.A.Profile)
	if err != nil {
		t.Fatal(err)
	}
	young, err := f.queuePreview(t, f.B.Tenant, f.B.Profile)
	if err != nil {
		t.Fatal(err)
	}
	// The drain has taken both rows (River holds them in no run: the runner is not started), so no outbox row is left.
	f.exec(t, `DELETE FROM ctrlz.job_outbox`)
	f.exec(t, `UPDATE ctrlz.filter_preview_jobs SET status = 'running' WHERE id = $1`, old)
	f.agePreview(t, old, 20*time.Minute)
	f.agePreview(t, young, 5*time.Minute)
	if err := f.runner.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if s, e := f.previewStatus(t, old); s != "failed" || e != "interrupted" {
		t.Fatalf("the old job is %s %s", s, e)
	}
	if s, _ := f.previewStatus(t, young); s != "queued" {
		t.Fatalf("a young job is %s", s)
	}
	// The place is free: the tenant can ask again.
	if _, err := f.queuePreview(t, f.A.Tenant, f.A.Profile); err != nil {
		t.Fatalf("the place is still taken: %v", err)
	}
}

// TestTheSweepLeavesAPreviewThatHasAnOutboxRow: a row the drain has not taken yet is not stale, however old.
func TestTheSweepLeavesAPreviewThatHasAnOutboxRow(t *testing.T) {
	f, _ := previewFx(t)
	id, err := f.queuePreview(t, f.A.Tenant, f.A.Profile)
	if err != nil {
		t.Fatal(err)
	}
	f.agePreview(t, id, 40*time.Minute)
	if err := f.runner.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if s, _ := f.previewStatus(t, id); s != "queued" {
		t.Fatalf("a job the drain has not taken is %s", s)
	}
}

// TestTheSweepEndsAPreviewThatWaitedTooLong: a queued row that River holds (its outbox row is drained) and that has waited past
// PreviewQueueWait ends `timeout`, so a long queue never keeps the tenant's one place; a younger one waits on, and so does a
// running one, which belongs to its worker.
func TestTheSweepEndsAPreviewThatWaitedTooLong(t *testing.T) {
	f, _ := previewFx(t)
	waited, err := f.queuePreview(t, f.A.Tenant, f.A.Profile)
	if err != nil {
		t.Fatal(err)
	}
	young, err := f.queuePreview(t, f.B.Tenant, f.B.Profile)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, `DELETE FROM ctrlz.job_outbox`)
	f.agePreview(t, waited, batchjobs.PreviewQueueWait+time.Minute)
	f.agePreview(t, young, time.Minute)
	if err := f.runner.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if s, e := f.previewStatus(t, waited); s != "failed" || e != "timeout" {
		t.Fatalf("the job that waited is %s %s", s, e)
	}
	if s, _ := f.previewStatus(t, young); s != "queued" {
		t.Fatalf("a job that has not waited long is %s", s)
	}
	if _, err := f.queuePreview(t, f.A.Tenant, f.A.Profile); err != nil {
		t.Fatalf("the place is still taken: %v", err)
	}
}

// TestTheDrainTakesOnlyItsKinds: the drain takes only the two kinds of River jobs, and the welcome message of
// the seed stays for its own consumer.
func TestTheDrainTakesOnlyItsKinds(t *testing.T) {
	f, _ := previewFx(t)
	f.exec(t, `INSERT INTO ctrlz.job_outbox (tenant_id, kind) VALUES ($1, 'welcome')`, f.A.Tenant)
	if _, err := f.queuePreview(t, f.A.Tenant, f.A.Profile); err != nil {
		t.Fatal(err)
	}
	n, err := f.runner.Drain(f.ctx)
	if err != nil || n != 1 {
		t.Fatalf("drained %d rows, %v", n, err)
	}
	var left int
	f.scan(t, `SELECT count(*) FROM ctrlz.job_outbox WHERE kind = 'welcome'`, nil, &left)
	if left != 1 {
		t.Fatalf("%d welcome rows left", left)
	}
}
