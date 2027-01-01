package hostops

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

type healthRig struct {
	now     time.Time
	compose []string // answers of `health`, one per try; the last repeats
	tries   int
	ready   error
	status  map[string]int
	lease   bool
	pin     []byte
	spki    []byte
	gets    []string
}

type healthComposer struct{ r *healthRig }

func (c healthComposer) Do(_ context.Context, verb string, _ ...string) ([]byte, error) {
	if verb != "health" {
		return nil, errors.New("unexpected verb " + verb)
	}
	i := c.r.tries
	if i >= len(c.r.compose) {
		i = len(c.r.compose) - 1
	}
	c.r.tries++
	return []byte(c.r.compose[i]), nil
}

func (r *healthRig) env() HealthEnv {
	return HealthEnv{
		Compose: healthComposer{r}, Ready: func(context.Context) error { return r.ready },
		Hosts: func() (string, string, error) { return "panel.example", "admin.example", nil },
		GET: func(_ context.Context, host string) (int, error) {
			r.gets = append(r.gets, host)
			return r.status[host], nil
		},
		LeaseLive: func(context.Context) (bool, error) { return r.lease, nil },
		HubPin:    func(context.Context) ([]byte, error) { return r.pin, nil },
		HubSPKI:   func(context.Context) ([]byte, error) { return r.spki, nil },
		Now:       func() time.Time { return r.now },
		Sleep:     func(d time.Duration) { r.now = r.now.Add(d) },
		Within:    120 * time.Second, Every: 5 * time.Second,
	}
}

const goodHealth = "api running healthy 0\nadmin running healthy 0\npostgres running healthy 0\nmigrate exited 0\ncaddy-init exited 0\n"

func goodRig() *healthRig {
	return &healthRig{now: time.Unix(1000, 0), compose: []string{goodHealth}, status: map[string]int{"panel.example": 200, "admin.example": 302},
		lease: true, pin: []byte("pin"), spki: []byte("pin")}
}

// The end test of an upgrade (10.9 item 4 step 6): each of the five checks is judged on its own, and a check that fails for the whole
// window is named. Each row names the mutation it catches.
func TestCheckServicesJudgesEachProbe(t *testing.T) {
	ctx := context.Background()
	if err := CheckServices(ctx, goodRig().env()); err != nil {
		t.Fatalf("a healthy stack: %v", err)
	}
	for name, c := range map[string]struct {
		mut  func(*healthRig)
		want []string
	}{
		// Mutation: counting "starting" or an empty health as healthy.
		"a service that is starting": {func(r *healthRig) { r.compose = []string{"api running starting 0\n"} }, []string{"services"}},
		// Mutation: judging only the state and not the exit code of a one-shot service.
		"a one-shot that failed":  {func(r *healthRig) { r.compose = []string{goodHealth + "migrate-analytics exited 1\n"} }, []string{"services"}},
		"a service that restarts": {func(r *healthRig) { r.compose = []string{"hub restarting 1\n"} }, []string{"services"}},
		"no service at all":       {func(r *healthRig) { r.compose = []string{""} }, []string{"services"}},
		// Mutation: dropping the readyz check.
		"readyz": {func(r *healthRig) { r.ready = errors.New("503") }, []string{"ready"}},
		// Mutation: accepting 5xx from the host, or reading only the panel host.
		"a 502 from the panel host": {func(r *healthRig) { r.status["panel.example"] = 502 }, []string{"https"}},
		"a 500 from the admin host": {func(r *healthRig) { r.status["admin.example"] = 500 }, []string{"https"}},
		// Mutation: not reading the lease.
		"an expired lease": {func(r *healthRig) { r.lease = false }, []string{"compiler"}},
		// Mutation: comparing nothing, or the pin with itself.
		"another hub key": {func(r *healthRig) { r.spki = []byte("other") }, []string{"hub"}},
		"two checks":      {func(r *healthRig) { r.lease = false; r.ready = errors.New("x") }, []string{"ready", "compiler"}},
	} {
		r := goodRig()
		c.mut(r)
		err := CheckServices(ctx, r.env())
		var hf *HealthFailure
		if !errors.As(err, &hf) || !reflect.DeepEqual(hf.Checks, c.want) {
			t.Errorf("%s: %v, want the checks %v", name, err, c.want)
		}
		if r.now.Sub(time.Unix(1000, 0)) < 120*time.Second {
			t.Errorf("%s: gave up after %v, before the window", name, r.now.Sub(time.Unix(1000, 0)))
		}
	}
}

// A service that is a few seconds late is not a failure; the https, ready, compiler and hub checks that passed once are not asked again (it
// must not fail the run later). The stack alone is read again at the end, which TestCheckServicesReadsTheStackAgainAtTheEnd holds.
func TestCheckServicesWaitsForALateServiceAndKeepsEachSuccess(t *testing.T) {
	r := goodRig()
	r.compose = []string{"api running starting 0\n", "api running starting 0\n", goodHealth}
	if err := CheckServices(context.Background(), r.env()); err != nil {
		t.Fatalf("a late service: %v", err)
	}
	if len(r.gets) != 2 {
		t.Errorf("the host check was asked %d times, want once for each host", len(r.gets))
	}
	if r.tries != 3 {
		t.Errorf("health was read %d times, want 3", r.tries)
	}
}

func TestParseComposeHealthWords(t *testing.T) {
	for in, want := range map[string]int{
		"api running healthy 0\n":                0,
		"web running  0\n":                       0,
		"api running unhealthy 0\n":              1,
		"migrate exited 0\n":                     0,
		"migrate exited 137\n":                   1,
		"hub created\n":                          1,
		"hub\n":                                  1,
		"\n\n":                                   1,
		"a running healthy 0\nb exited 3\n\n":    1,
		strings.Repeat("a running healthy\n", 3): 0,
	} {
		if got := len(ParseComposeHealth([]byte(in))); got != want {
			t.Errorf("%q: %d bad, want %d", in, got, want)
		}
	}
}

// "The containers are healthy at the end" (10.4 step 6, 10.9 item 4): the stack passed in the first round, a container died while the slow
// lease check was still pending, and the end test must see it. One success is enough for the other checks, not for the stack.
// Mutation: dropping the last read of `services` passes this run and writes release.upgraded over a dead api.
func TestCheckServicesReadsTheStackAgainAtTheEnd(t *testing.T) {
	r := goodRig()
	r.compose = []string{goodHealth, "api restarting 1\n"}
	rounds := 0
	env := r.env()
	env.LeaseLive = func(context.Context) (bool, error) { rounds++; return rounds >= 3, nil }
	err := CheckServices(context.Background(), env)
	var hf *HealthFailure
	if !errors.As(err, &hf) || !reflect.DeepEqual(hf.Checks, []string{"services"}) {
		t.Fatalf("a stack that died while the lease was pending: %v", err)
	}
	if r.now.Sub(time.Unix(1000, 0)) < 120*time.Second {
		t.Errorf("gave up after %v, before the window", r.now.Sub(time.Unix(1000, 0)))
	}
	// A container that flapped and came back is not a failure: the last read is good.
	r2 := goodRig()
	r2.compose = []string{goodHealth, "api restarting 1\n", goodHealth}
	rounds2 := 0
	env2 := r2.env()
	env2.LeaseLive = func(context.Context) (bool, error) { rounds2++; return rounds2 >= 3, nil }
	if err := CheckServices(context.Background(), env2); err != nil {
		t.Errorf("a flap that recovered: %v", err)
	}
	// The https, ready, compiler and hub checks keep their one success.
	if len(r2.gets) != 2 {
		t.Errorf("the host check was asked %d times, want once for each host", len(r2.gets))
	}
}

// JR3-SEC-2: https never passes (the very case --skip-end-test exists for), `services` passed in round 1 and a container began restarting afterwards. The failure
// must name `services` as well, so that a restore never closes over a stack that is partly down; the same for `ready`.
// Mutation: dropping the re-read at the end of a failed window names only https, which the skip accepts.
func TestCheckServicesNamesAStackThatFailedAfterTheFirstRoundWhenAnotherCheckNeverPasses(t *testing.T) {
	r := goodRig()
	r.compose = []string{goodHealth, "api restarting 1\n"}
	r.status["panel.example"] = 502
	var readyCalls int
	env := r.env()
	env.Ready = func(context.Context) error {
		readyCalls++
		if readyCalls > 1 {
			return errors.New("503")
		}
		return nil
	}
	err := CheckServices(context.Background(), env)
	var hf *HealthFailure
	if !errors.As(err, &hf) || !reflect.DeepEqual(hf.Checks, []string{"services", "ready", "https"}) {
		t.Fatalf("%v", err)
	}
}
