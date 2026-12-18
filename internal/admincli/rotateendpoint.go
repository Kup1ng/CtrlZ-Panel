package admincli

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/endpoints"
)

// RunRotateEndpoint is `ctrlz rotate-endpoint TENANT ID...` (p3-endpoints 8.1, p7-admin-ops 9.6 step 10 and 9.9). A restore gives an Endpoint that
// comes back a random identity that nobody holds, and the host runs this in the api container, which holds the key of the DoH token, to give
// each one the working identity of the rotation of 8.1: a new resolver id and token, the share and download links ended, `endpoint_set`
// marked. The old values stop working at once. It prints one word for each Endpoint and never the new identity, which only the tenant sees,
// in the Resolver view. A run that stopped in between is repeated with the same arguments: a second rotation is a harmless new identity for an
// Endpoint nobody has set up. It returns the process exit code.
func RunRotateEndpoint(ctx context.Context, args []string, env Env) int {
	env = env.withDefaults()
	return finish(env, runRotateEndpoint(ctx, env, args))
}

// maxRotate bounds one call: a tenant restore brings back a tenant's own Endpoints, and a full restore lists the Endpoints that the facts do not
// have; 1,000 is far above both and keeps the command line of the host short.
const maxRotate = 1000

func runRotateEndpoint(ctx context.Context, env Env, args []string) error {
	fs := newFlags(env, "rotate-endpoint")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 2 || len(pos) > 1+maxRotate {
		return usageErr("rotate-endpoint needs the tenant id and at least one Endpoint id")
	}
	tenant, err := uuid.Parse(pos[0])
	if err != nil || tenant == uuid.Nil {
		return usageErr("rotate-endpoint: the tenant id is not a UUID")
	}
	// Not made with make: the seal-context lint judges a variable by every value it is given, and a made slice is a fixed one to it. The
	// ids come from the arguments below, and the count is already bounded by maxRotate.
	var ids []uuid.UUID
	seen := map[uuid.UUID]bool{}
	for _, s := range pos[1:] {
		id, err := uuid.Parse(s)
		if err != nil || id == uuid.Nil {
			return usageErr("rotate-endpoint: an Endpoint id is not a UUID")
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	t, err := env.OpenUser(ctx)
	if err != nil {
		return err
	}
	if t.Close != nil {
		defer t.Close()
	}
	ep := &endpoints.Env{Keys: t.Keys, Clock: env.Now}
	var failed, missing int
	for _, id := range ids {
		found, err := ep.RotateSystem(ctx, t.Store, tenant, id)
		switch {
		case err != nil:
			// No error text: it may come from a driver and name a value. The Endpoint is named and the run goes on, so one bad row
			// does not leave the others with the identity nobody holds.
			failed++
			fmt.Fprintf(env.Stdout, "failed %s\n", id)
		case !found:
			missing++
			fmt.Fprintf(env.Stdout, "missing %s\n", id)
		default:
			fmt.Fprintf(env.Stdout, "rotated %s\n", id)
		}
	}
	if failed > 0 || missing > 0 {
		return errors.New("some Endpoints were not rotated")
	}
	return nil
}
