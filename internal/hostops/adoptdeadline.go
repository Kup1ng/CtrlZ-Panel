package hostops

// The deadline of an adopt run (P7 panel conversion 6.1, 6.5): a timer that starts the way back ten minutes after it was armed. Its time is
// a point since boot and not a span from the timer's start. systemd 255 (Ubuntu 24.04) keeps no next elapse across a daemon-reload and
// counts an OnActiveSec span from the reload again (timer_coldplug), and the run reloads: ApplyHost does in the host takeover. A deadline
// that moves is one that a run which hangs after its last reload reaches late.

import (
	"context"
	"errors"
	"fmt"

	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// adoptDeadline is how long a run has from the moment it is armed.
	adoptDeadline = 10 * time.Minute
	// uptimeFile holds the time since boot. It is the clock of OnBootSec but for the time a host was suspended, which a server is not.
	uptimeFile = "/proc/uptime"
)

// RenderAdoptDeadline is the deadline timer of run. at is the time since boot it elapses at, in whole seconds. The run stands in the file
// so that a second call for the same run keeps the point. run is empty for the units of `prepare`, which nothing starts.
func RenderAdoptDeadline(run string, at time.Duration) string {
	return `# The deadline of an adopt run (P7 panel conversion 6.1, 6.5): the way back starts ten minutes after it was armed, whatever the run is doing.
# The time is a point since boot: a span from the start of the timer is counted again at every daemon-reload, and the run reloads. A step
# of the wall clock does not move it, and the timer is not enabled, so a reboot does not start it.
# run: ` + run + `
[Unit]
Description=Ctrl Z panel adopt: the deadline of the run

[Timer]
OnBootSec=` + strconv.FormatInt(int64(at/time.Second), 10) + `s
AccuracySec=1s
Unit=` + AdoptBackUnit + `
`
}

// AdoptDeadlinePoint is the point a deadline armed now elapses at, rounded up to a whole second.
func AdoptDeadlinePoint() (time.Duration, error) { return AdoptGuard{}.deadlinePoint() }

func (g AdoptGuard) deadlinePoint() (time.Duration, error) {
	read := g.uptime
	if read == nil {
		read = func() (time.Duration, error) { return readUptime(uptimeFile) }
	}
	now, err := read()
	if err != nil {
		return 0, fmt.Errorf("reading the time since boot: %w", err)
	}
	return (now + adoptDeadline + time.Second - 1).Truncate(time.Second), nil
}

// readUptime reads the first field of /proc/uptime, seconds with a fraction.
func readUptime(file string) (time.Duration, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0, errors.New("hostops: the uptime file is empty")
	}
	s, err := strconv.ParseFloat(fields[0], 64)
	// The upper end is far beyond any host and keeps the conversion below inside a Duration.
	if err != nil || !(s > 0 && s < 1e9) {
		return 0, errors.New("hostops: the uptime file holds no time since boot")
	}
	return time.Duration(s * float64(time.Second)), nil
}

// writtenDeadline reads the run and the point of the deadline timer on the disk. ok is false unless the file is byte for byte the one
// RenderAdoptDeadline writes for them.
func (g AdoptGuard) writtenDeadline() (run string, at time.Duration, ok bool) {
	b, err := os.ReadFile(g.Paths.unit(AdoptDeadlineUnit))
	if err != nil {
		return "", 0, false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, found := strings.CutPrefix(l, "# run: "); found {
			run = v
		}
		if v, found := strings.CutPrefix(l, "OnBootSec="); found {
			n, err := strconv.ParseInt(strings.TrimSuffix(v, "s"), 10, 64)
			if err != nil {
				return "", 0, false
			}
			at = time.Duration(n) * time.Second
		}
	}
	return run, at, RenderAdoptDeadline(run, at) == string(b)
}

// deadlineFor is the point the timer of run is written with: the one that is on the disk for this run already, so that no second call moves
// it, and ten minutes from now otherwise. A point more than ten minutes ahead was written before a reboot and is not kept; one that has
// passed is kept, and a timer started with it fires at once.
func (g AdoptGuard) deadlineFor(run string) (time.Duration, error) {
	latest, err := g.deadlinePoint()
	if err != nil {
		return 0, err
	}
	if r, at, ok := g.writtenDeadline(); ok && r == run && at <= latest {
		return at, nil
	}
	return latest, nil
}

// DeadlineWaiting is nil when the deadline timer waits for the point its file names. A timer that elapsed stays "active", so the sub state
// is asked too. The next elapse is compared with the file, because systemd may hold another one: from a file it has not read again, or on
// a host where it does not count OnBootSec from the start of the uptime clock (a container).
func (g AdoptGuard) DeadlineWaiting(ctx context.Context) error {
	no := func(why string) error { return fmt.Errorf("%w: %s", ErrAdoptNotArmed, why) }
	out, err := g.call(ctx, "read the deadline", "systemctl", "show", AdoptDeadlineUnit,
		"--property=ActiveState", "--property=SubState", "--property=NextElapseUSecMonotonic")
	if err != nil {
		return fmt.Errorf("%w: the deadline can not be read: %w", ErrAdoptNotArmed, err)
	}
	p := unitProperties(out)
	if p["ActiveState"] != "active" || p["SubState"] != "waiting" {
		return no("the deadline timer is not waiting")
	}
	_, at, ok := g.writtenDeadline()
	if !ok {
		return no("the file of the deadline timer is not one of this tool")
	}
	next, ok := parseSpan(p["NextElapseUSecMonotonic"])
	if !ok || (next-at).Abs() >= time.Second {
		return no("the deadline timer does not wait for the time its file names")
	}
	return nil
}

// spanUnit is the length of a unit that systemd writes a time span with (format_timespan), 0 for a word that is none.
func spanUnit(name string) time.Duration {
	switch name {
	case "y":
		return 31557600 * time.Second
	case "month":
		return 2629800 * time.Second
	case "w":
		return 7 * 24 * time.Hour
	case "d":
		return 24 * time.Hour
	case "h":
		return time.Hour
	case "min":
		return time.Minute
	case "s":
		return time.Second
	case "ms":
		return time.Millisecond
	case "us":
		return time.Microsecond
	}
	return 0
}

// parseSpan reads a span as `systemctl show` prints it, such as "1w 2d 3h 4min 5.5s". "infinity", "0" and an empty value are none.
func parseSpan(s string) (time.Duration, bool) {
	var sum time.Duration
	parts := strings.Fields(s)
	for _, p := range parts {
		i := strings.IndexFunc(p, func(r rune) bool { return r != '.' && (r < '0' || r > '9') })
		if i <= 0 {
			return 0, false
		}
		n, err := strconv.ParseFloat(p[:i], 64)
		unit := spanUnit(p[i:])
		if err != nil || unit == 0 {
			return 0, false
		}
		sum += time.Duration(n * float64(unit))
	}
	return sum, len(parts) > 0
}
