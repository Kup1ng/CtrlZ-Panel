package hostops

// The dress rehearsal of p7-panel-convert 5.2. Two databases are made one after the other in the same scratch container, each migrated
// by the release's own one-off:
//
//  1. an empty one, made by the release's first-start hook, which is what a clean install has;
//  2. the live database, brought over through pipes, then `bootstrap-repair` and `migrate` as the window runs them.
//
// Their schemas must be equal but for rights the live side lacks (internal/adoptschema). The empty one is first: a release that does
// not start or migrate fails before any tenant's row is copied.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adoptschema"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

// adoptRehearsalLimit is the longest `bootstrap-repair` and `migrate` may take on the copy: the window repeats exactly these two and is
// planned with their time (6.3 step 8).
const adoptRehearsalLimit = 120 * time.Second

// adoptCountNames are the counts of 8 check 4, in the order of the verb scratch-counts.
func adoptCountNames() []string {
	return []string{"tenants", "users", "endpoints", "profiles", "nodes", "sessions", "passkeys", "API tokens"}
}

// adoptScratchRun is what one rehearsal runs.
type adoptScratchRun struct {
	release           string // the unpacked release
	postgres, migrate string // its images
	env               string // the standard input of scratch-env
}

// adoptRehearsed is what one rehearsal found.
type adoptRehearsed struct {
	live, clean   adoptschema.Dump
	before, after []int64
	took          time.Duration
}

// adoptMigrateDetail keeps what the script lets out of a failed migration: the file, and the tenants of the D82 gate.
func adoptMigrateDetail(out string) string {
	var file string
	var tenants []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "failed-migration "); ok {
			file = v
		}
		if v, ok := strings.CutPrefix(line, "d82-tenant "); ok {
			tenants = append(tenants, v)
		}
	}
	s := "the migration failed"
	if file != "" {
		s += " at " + file
	}
	if len(tenants) > 0 {
		s += "; D82 would end Plain DNS for these tenants: tell them, then name each in D82_ACK_TENANTS of .env: " + strings.Join(tenants, ",")
	}
	return s
}

func parseAdoptCounts(out string) ([]int64, bool) {
	f := strings.Split(strings.TrimSpace(out), "|")
	if len(f) != len(adoptCountNames()) {
		return nil, false
	}
	n := make([]int64, len(f))
	for i, v := range f {
		var err error
		if n[i], err = strconv.ParseInt(v, 10, 64); err != nil || n[i] < 0 {
			return nil, false
		}
	}
	return n, true
}

// adoptSchemaRead says a dump is one of a Ctrl Z database. Two empty answers would compare as equal, so a verb that printed nothing
// must not pass for a schema.
func adoptSchemaRead(d adoptschema.Dump) bool {
	return strings.Contains(d.Schema, "CREATE TABLE ctrlz.tenants ") && strings.Contains(d.Roles, "CREATE ROLE ctrlz_tenant;")
}

// adoptSteps runs verbs one after the other until one fails; the later ones are then left out.
type adoptSteps struct {
	ctx     context.Context
	scratch adoptScratch
	stdout  string // of the last verb that ran
	err     error  // the text of a refusal: it holds no row and no secret
}

func (s *adoptSteps) do(what string, limit time.Duration, stdin io.Reader, args ...string) bool {
	if s.err != nil {
		return false
	}
	var err error
	if s.stdout, err = s.scratch.verb(s.ctx, limit, stdin, args...); err != nil {
		s.err = errors.New(what)
		return false
	}
	return true
}

func (s *adoptSteps) migrate(run adoptScratchRun) {
	if s.err == nil && !s.do("the migration failed", 7*time.Minute, nil, "scratch-migrate", run.migrate, run.release) {
		s.err = errors.New(adoptMigrateDetail(s.stdout))
	}
}

func (s *adoptSteps) dump(d *adoptschema.Dump) {
	if s.do("the schema was not dumped", 3*time.Minute, nil, "scratch-dump") {
		d.Schema = s.stdout
	}
	if s.do("the roles were not dumped", 2*time.Minute, nil, "scratch-roles") {
		d.Roles = s.stdout
	}
	if s.err == nil && !adoptSchemaRead(*d) {
		s.err = errors.New("the dump of the scratch database is not one of a Ctrl Z database")
	}
}

func (s *adoptSteps) counts(n *[]int64) {
	if s.do("the rows were not counted", 2*time.Minute, nil, "scratch-counts") {
		var ok bool
		if *n, ok = parseAdoptCounts(s.stdout); !ok {
			s.err = errors.New("the rows were not counted")
		}
	}
}

// runScratch is the rehearsal itself, with the timer of scratch armed already. It removes nothing: the caller does, whatever this
// answers.
func (p *adoptPrepare) runScratch(ctx context.Context, scratch adoptScratch, run adoptScratchRun) (adoptRehearsed, error) {
	var out adoptRehearsed
	if err := p.runClean(ctx, scratch, run, &out); err != nil {
		return out, err
	}
	// Tenant data comes in now, so the timer and the tool's own limit start over: the whole 20 minutes are for the copy.
	if err := scratch.arm(ctx); err != nil {
		return out, fmt.Errorf("the timer was not armed again: %w", err)
	}
	return out, p.runCopy(ctx, scratch, run, &out)
}

// runClean makes the database a clean install has.
func (p *adoptPrepare) runClean(parent context.Context, scratch adoptScratch, run adoptScratchRun, out *adoptRehearsed) error {
	ctx, cancel := context.WithTimeout(parent, adoptScratchWork)
	defer cancel()
	s := &adoptSteps{ctx: ctx, scratch: scratch}
	p.say("rehearsal: an empty database of the release")
	s.do("the scratch was not made", time.Minute, nil, "scratch-make")
	s.do("the scratch was not configured", time.Minute, strings.NewReader(run.env), "scratch-env")
	s.do("the database of the release did not start", 4*time.Minute, nil, "scratch-db", "clean", run.postgres, run.release)
	s.migrate(run)
	s.dump(&out.clean)
	s.do("the empty database was not removed", 5*time.Minute, nil, "scratch-db-remove")
	return s.err
}

// runCopy brings the live database over and migrates it as the window will.
func (p *adoptPrepare) runCopy(parent context.Context, scratch adoptScratch, run adoptScratchRun, out *adoptRehearsed) error {
	ctx, cancel := context.WithTimeout(parent, adoptScratchWork)
	defer cancel()
	s := &adoptSteps{ctx: ctx, scratch: scratch}
	p.say("rehearsal: the live database, migrated")
	s.do("the database of the release did not start", 4*time.Minute, nil, "scratch-db", "copy", run.postgres, run.release)
	s.do("the live database was not copied", 14*time.Minute, nil, "scratch-load")
	s.counts(&out.before)
	start := p.env.Now()
	s.do("bootstrap-repair failed", 3*time.Minute, nil, "scratch-repair")
	s.migrate(run)
	out.took = p.env.Now().Sub(start)
	s.counts(&out.after)
	s.dump(&out.live)
	return s.err
}

// rehearse is step 5 of 5.1: it runs the rehearsal, takes the scratch away and judges what it found.
func (p *adoptPrepare) rehearse(ctx context.Context) bool {
	pg, perr := release.ServiceImage(p.kept.Dir, "postgres", p.kept.Name)
	mig, merr := release.ServiceImage(p.kept.Dir, "migrate", p.kept.Name)
	if perr != nil || merr != nil {
		p.r.refuse(AdoptRehearsalFailed, "the release names no image of the database or of the migration")
		return false
	}
	vals, _, _, err := readDotEnv(filepath.Join(p.env.Paths.Opt, "deploy", "compose", ".env"))
	if err != nil {
		p.r.refuse(AdoptRehearsalFailed, "the live .env does not read")
		return false
	}
	env, err := adoptScratchEnv(p.kept.Dir, vals)
	if err != nil {
		p.r.refuse(AdoptRehearsalFailed, err.Error())
		return false
	}

	scratch := newAdoptScratch(p.env.Run, p.env.Guard, p.env.Uptime)
	var out adoptRehearsed
	aerr := scratch.arm(ctx)
	if aerr == nil {
		out, err = p.runScratch(ctx, scratch, adoptScratchRun{release: p.kept.Dir, postgres: pg, migrate: mig, env: env})
	}
	// No defer: a tool that dies leaves this to the timer. A tool that is told to stop still takes its copy away, so the removal
	// does not end with the command's context.
	if rerr := scratch.remove(context.WithoutCancel(ctx)); rerr != nil {
		p.r.refuse(AdoptScratchLeft, "the scratch of the rehearsal was not removed: "+rerr.Error()+
			"; it holds a copy of the database: run `adopt prepare` again once docker answers")
		return false
	}
	if aerr != nil {
		p.r.refuse(AdoptScratchUnarmed, "the timer that would remove the scratch was not armed, so nothing was made: "+aerr.Error())
		return false
	}
	if err != nil {
		p.r.refuse(AdoptRehearsalFailed, err.Error())
		return false
	}
	p.judge(out)
	return len(p.r.Refused) == 0
}

// judge is the verdict of 5.2 over a rehearsal that ran to its end. Everything that does not hold is reported, not the first alone.
func (p *adoptPrepare) judge(out adoptRehearsed) {
	p.took = out.took
	if out.took > adoptRehearsalLimit {
		p.r.refuse(AdoptRehearsalSlow, fmt.Sprintf("bootstrap-repair and migrate took %d s on the copy; the window has room for %d s",
			int(out.took.Seconds()), int(adoptRehearsalLimit.Seconds())))
	}
	for i, name := range adoptCountNames() {
		if out.before[i] != out.after[i] {
			p.r.refuse(AdoptCounts, fmt.Sprintf("the migration changed the number of %s from %d to %d", name, out.before[i], out.after[i]))
		}
	}
	diff := adoptschema.Compare(out.live, out.clean)
	const shown = 40
	for i, line := range diff.Refused {
		if i == shown {
			p.r.refuse(AdoptSchemaDrift, fmt.Sprintf("and %d more", len(diff.Refused)-shown))
			break
		}
		p.r.refuse(AdoptSchemaDrift, line)
	}
	p.r.Drift, p.r.DriftSHA256 = diff.Lacking, ""
	if len(diff.Lacking) > 0 {
		p.r.DriftSHA256 = diff.Hash()
		if p.accept != p.r.DriftSHA256 {
			p.r.refuse(AdoptDriftUnaccepted, fmt.Sprintf("the live database lacks %d rights a clean one has; read the list, then run `adopt prepare` with --accept-drift %s",
				len(diff.Lacking), p.r.DriftSHA256))
		}
	} else if p.accept != "" {
		p.r.note("--accept-drift was given and the live database lacks no right")
	}
	p.schema = adoptschema.Hash(out.live)
}

// adoptInterpolation is a whole value of a Compose environment entry that is one variable, with or without a default.
var adoptInterpolation = regexp.MustCompile(`^\$\{([A-Z][A-Z0-9_]*)(?:(:?-)([^${}]*))?\}$`)

// adoptScratchEnv is what the scratch database and the migration get of this host: the CTRLZ_ settings of the release's database
// service, as Compose would fill them from the .env that becomes compose.env, and D82_ACK_TENANTS. The bootstrap sets role limits and
// timeouts from them, so a rehearsal with other values would compare two databases the window never makes.
func adoptScratchEnv(releaseDir string, dotEnv map[string]string) (string, error) {
	b, err := readCapped(filepath.Join(releaseDir, "deploy", "compose", "docker-compose.yml"), 4<<20)
	if err != nil {
		return "", errors.New("the release's Compose file does not read")
	}
	var doc struct {
		Services map[string]struct {
			Environment yaml.Node `yaml:"environment"`
		} `yaml:"services"`
	}
	if yaml.Unmarshal(b, &doc) != nil {
		return "", errors.New("the release's Compose file does not parse")
	}
	set := map[string]string{}
	node := doc.Services["postgres"].Environment
	if node.Decode(&set) != nil || set["CTRLZ_DB_NAME"] == "" {
		return "", errors.New("the database service of the release has no settings the tool can read")
	}
	var lines []string
	for k, v := range set {
		if !strings.HasPrefix(k, "CTRLZ_") {
			continue
		}
		if m := adoptInterpolation.FindStringSubmatch(v); m != nil {
			have, ok := dotEnv[m[1]]
			// `:-` takes the default for an empty value too, `-` only for a missing one.
			if !ok || (have == "" && m[2] == ":-") {
				have = m[3]
			}
			v = have
		} else if strings.Contains(v, "$") {
			return "", errors.New("the setting " + k + " of the database service is of a shape the tool can not fill")
		}
		lines = append(lines, k+"="+v)
	}
	slices.Sort(lines)
	lines = append(lines, "D82_ACK_TENANTS="+dotEnv["D82_ACK_TENANTS"])
	return strings.Join(lines, "\n") + "\n", nil
}
