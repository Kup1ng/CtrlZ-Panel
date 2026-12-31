package app

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
	"github.com/Kup1ng/CtrlZ-Panel/internal/locations"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/profiles"
	"github.com/Kup1ng/CtrlZ-Panel/internal/resolvguard"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/sms"
	"github.com/Kup1ng/CtrlZ-Panel/internal/sms/classify"
	"github.com/Kup1ng/CtrlZ-Panel/internal/sms/senders"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/adminjobs"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/adminops"
	workeranalytics "github.com/Kup1ng/CtrlZ-Panel/internal/worker/analytics"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/batchjobs"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/periodic"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/smssend"
	"github.com/Kup1ng/CtrlZ-Panel/internal/worker/sweep"

	"github.com/google/uuid"
)

// startWorker starts the three background loops of the worker role (spec 9.5,
// 7.4, 11.2): the SMS sender, the sweeps and the admin job runner. They share
// the worker's store and run until ctx ends. The returned function waits for
// them, bounded by wait, so a shutdown does not hang on a gateway call.
//
// A loop that fails to build stops the process: a worker that cannot send SMS or
// sweep is worse than one that is not running, because Compose would see it as
// healthy.
func startWorker(ctx context.Context, cfg Config, resolvConf string, rt *Runtime, st, compilerStore *store.Store, log *slog.Logger) (func(wait time.Duration), error) {
	// First, before any loop starts (the pools are already open, but nothing uses them yet): a worker whose names leave through the
	// host namespace must not run at all.
	if err := checkWorkerResolvers(cfg.Env, resolvConf); err != nil {
		return nil, err
	}
	if rt.Keys == nil {
		return nil, errors.New("worker: no key ring")
	}
	source := smssend.NewSource(st, rt.Keys, senders.Env{Name: string(cfg.Env), NoopFile: cfg.NoopSMSFile}, log)
	sender, err := smssend.New(smssend.Config{Store: st, Router: sms.NewRouter(source, classify.Routing{}, sms.WithLog(log)), Keys: rt.Keys, Log: log})
	if err != nil {
		return nil, err
	}
	sweeper, err := sweep.New(sweep.Config{Store: st, Log: log})
	if err != nil {
		return nil, err
	}
	jobs, err := adminjobs.New(adminjobs.Config{Store: st, Log: log})
	if err != nil {
		return nil, err
	}

	// The filter mode preview of P5 (9): the reader of the preview user, the artifacts the catalog tables are read from, and the runner the
	// batch jobs' River client runs in its own queue. All three or none: a half configuration stops the process, as the compiler's does.
	var previewRun batchjobs.PreviewRunner
	usePreview, err := previewWanted(cfg)
	if err != nil {
		return nil, err
	}
	if usePreview {
		previewRun, err = newPreview(cfg, st, log)
		if err != nil {
			return nil, err
		}
	}

	// The batch jobs of P2 (spec 3.5): the drain of job_outbox into River, the handler and the job sweep. The jobs run the code of
	// the routes, so the location catalog is the one the api reads.
	batch, err := batchjobs.New(batchjobs.Config{Store: st, Env: &profiles.Env{Catalog: locations.Store{}}, Log: log, Preview: previewRun})
	if err != nil {
		return nil, err
	}

	// The periodic jobs of P4 (8): DDNS, expired rules, counters, the schedule horizon, enrolment expiry and log pruning. A
	// malformed CTRLZ_DDNS_RESOLVER stops the process, like the compiler's half configuration below.
	resolver, err := periodic.NewResolver(cfg.DDNSResolver)
	if err != nil {
		return nil, err
	}
	pcfg := periodic.Config{Store: st, Log: log, Resolver: resolver}
	if cfg.ArtifactsDir != "" {
		blobs, err := compiler.NewDirArtifacts(cfg.ArtifactsDir)
		if err != nil {
			return nil, err
		}
		pcfg.Blobs = blobs
	}
	periodicJobs, err := periodic.New(pcfg)
	if err != nil {
		return nil, err
	}

	// The removal of analytics data and the end of accounts (P5 7.3, 7.4). The janitor needs ClickHouse for the nightly removal and
	// nothing but Postgres for the ten-minute account job, so a worker with no CTRLZ_CH_ADDR still runs the second.
	var chConn workeranalytics.CH
	if cfg.CHAddr != "" {
		chConn, err = workeranalytics.Connect(cfg.CHAddr, cfg.CHUser, string(cfg.CHPassword.Reveal()), nil)
		if err != nil {
			return nil, err
		}
	}
	janitor, err := workeranalytics.New(workeranalytics.Config{Store: workeranalytics.NewStore(st), CH: chConn, Log: log})
	if err != nil {
		return nil, err
	}

	// The compiler (P4 6): run under its lease with the compiler pool, and only when the role and the artifact directory are
	// both configured. A half configuration stops the process, so a worker that cannot compile is never healthy by mistake.
	loops := map[workerLoop]func(context.Context) error{
		loopSMS: sender.Run, loopSweep: sweeper.Run, loopAdminJobs: jobs.Run, loopBatchJobs: batch.Run, loopPeriodic: periodicJobs.Run, loopAnalytics: janitor.Run,
	}

	// The update engine of P6 (6.1 to 6.6), under its own lease so a second worker does nothing. No bundles directory, no engine.
	updateEngine, catalogChecks, err := newUpdates(cfg, st, log, resolver)
	if err != nil {
		return nil, err
	}
	if updateEngine != nil {
		loops[loopUpdates] = updateEngine.Run
	}
	if catalogChecks != nil {
		loops[loopCatalogChecks] = catalogChecks
	}
	// The certificate issuer (p6-ops 5.3, 5.10), under lease `acme`. No acme_key, no issuer.
	issuer, err := newACME(cfg, resolvConf, st, log)
	if err != nil {
		return nil, err
	}
	if issuer != nil {
		loops[loopACME] = issuer
	}
	// The watch over the backups and the upgrade (P7 9.5): a dead timer raises nothing, so the alerts come from here. It reads only the
	// two tables the host tool fills and needs no directory or key, so every worker runs it.
	backupWatch, err := adminops.New(adminops.Config{DB: adminops.PG{S: st}, Log: log})
	if err != nil {
		return nil, err
	}
	loops[loopBackupWatch] = backupWatch.Run
	// The node file of the host firewall (p6-ops 9.5, nodesfile.go).
	if nf := newNodesFile(cfg.Env, hostfw.Dir, st, log); nf != nil {
		loops[loopNodesFile] = nf.Run
	}
	if compilerStore != nil || cfg.ArtifactsDir != "" {
		if compilerStore == nil || cfg.ArtifactsDir == "" {
			return nil, errors.New("the compiler needs both CTRLZ_DB_COMPILER_PASSWORD_FILE and CTRLZ_ARTIFACTS_DIR")
		}
		arts, err := compiler.NewDirArtifacts(cfg.ArtifactsDir)
		if err != nil {
			return nil, err
		}
		comp, err := compiler.New(compiler.Config{Backend: compiler.NewDB(compilerStore), Artifacts: arts, Log: log, Holder: uuid.NewString()})
		if err != nil {
			return nil, err
		}
		loops[loopCompiler] = comp.Run
	}

	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for name, run := range loops {
		wg.Add(1)
		safego.Go(log, name, func() {
			// A panic of a loop ends nothing else: the loops share a process with the rows of the SMS queue
			// that a provider has accepted and that are not yet recorded (sms-r17-17).
			defer wg.Done()
			if err := run(ctx); err != nil && ctx.Err() == nil {
				log.Error("worker loop stopped", logattr.Enum("loop", name))
			}
		})
	}
	log.Info("worker loops started")
	return func(wait time.Duration) {
		cancel()
		done := make(chan struct{})
		safego.Go(log, loopStop, func() { wg.Wait(); close(done) })
		select {
		case <-done:
		case <-time.After(wait):
			log.Warn("worker loops did not stop in time")
		}
	}, nil
}

// workerLoop names a background loop for the log: a closed type, so a log line can
// carry it (rule closed-values-in-logs).
type workerLoop string

const (
	loopSMS       workerLoop = "sms"
	loopSweep     workerLoop = "sweep"
	loopAdminJobs workerLoop = "admin_jobs"
	loopBatchJobs workerLoop = "batch_jobs"
	loopCompiler  workerLoop = "compiler"
	loopPeriodic  workerLoop = "periodic"
	loopAnalytics workerLoop = "analytics"
	loopUpdates   workerLoop = "updates"
	// loopBackupWatch is the 5-minute look at ops_status and ops_runs (P7 9.5).
	loopBackupWatch workerLoop = "backup_watch"
	// loopCatalogChecks is the daily domain checks of the catalogue (p6-catalog 8.5): up to an hour long, so not a step of the update engine.
	loopCatalogChecks workerLoop = "catalog_checks"
	// loopNodesFile writes the node file of the host firewall (p6-ops 9.5).
	loopNodesFile workerLoop = "nodes_file"
	// loopACME is the certificate issuer (p6-ops 5).
	loopACME workerLoop = "acme"
	loopStop workerLoop = "stop" // the goroutine that waits for the loops at shutdown
)

// Valid reports membership.
func (l workerLoop) Valid() bool {
	return l == loopSMS || l == loopSweep || l == loopAdminJobs || l == loopBatchJobs || l == loopCompiler || l == loopPeriodic || l == loopAnalytics || l == loopUpdates || l == loopBackupWatch || l == loopCatalogChecks || l == loopNodesFile || l == loopACME || l == loopStop
}

// resolvConfPath is the file Docker writes the worker's forwarding targets into (see resolvguard). startWorker takes the path as an
// argument, not as a package variable, so a test can point it at a file of its own without package-level mutable state.
const resolvConfPath = "/etc/resolv.conf"

// previewWanted says whether the worker runs the filter mode preview. The preview password is what asks for it: CTRLZ_CH_ADDR is shared
// with the janitor (P5 7.3), so an address with no preview secret is a janitor-only worker and must start, while a preview secret
// with no address or no artifacts directory is a half configuration and stops the process.
func previewWanted(cfg Config) (bool, error) {
	if cfg.CHPreviewPassword.IsZero() {
		return false, nil
	}
	if cfg.CHAddr == "" || cfg.ArtifactsDir == "" {
		return false, errors.New("the preview needs CTRLZ_CH_ADDR, CTRLZ_CH_PREVIEW_PASSWORD_FILE and CTRLZ_ARTIFACTS_DIR")
	}
	return true, nil
}

// checkWorkerResolvers refuses a production worker whose DNS would be forwarded from the host namespace or to a loopback
// address: the one path past the firewall table that Compose cannot see (p6-ops 9.5). Dev and test runs keep the machine's own
// resolver, which is the point of those runs.
func checkWorkerResolvers(env Env, path string) error {
	if env != EnvProduction {
		return nil
	}
	return resolvguard.Check(path)
}
