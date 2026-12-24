package hub

import (
	"context"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubnodes"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// RestartStore is the one read of restore_state that the hub makes (p7-admin-ops 9.8): whether the log waits for the compiler's restart. *store.Store has
// it; each pool the gates use is asked on its own connections (GetHead on the transfer pool, a new Control stream on the pool of the checks at open,
// p4-nodes 5.7).
type RestartStore interface {
	HubLogRestartWanted(ctx context.Context) (bool, error)
}

var _ RestartStore = (*store.Store)(nil)

// restartGate is what hubxfer.Restart and hubctl.Config.Restart are given. It keeps nothing: the flag is read on each call, because a node asks for its
// head every few seconds and a Control stream opens rarely, and a memory of the flag would be a second place for it to be wrong.
type restartGate struct{ st RestartStore }

func (g restartGate) LogRestartWanted(ctx context.Context) (bool, error) {
	return g.st.HubLogRestartWanted(ctx)
}

// openGate is the restart gate of a new Control stream. It is a check at open like the node row's (SC 8a.11 L3), so it is read on the pool of those
// checks and under their bound. It was read on the control pool, which later checks of open streams, the feed and the config builds keep busy:
// while that pool was full every new stream was refused, and a restarting peer could not come back as an observer. The bound keeps a statement
// that hangs from holding one of the two connections a check at open has.
type openGate struct{ g restartGate }

func (o openGate) LogRestartWanted(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, hubnodes.OpenTimeout)
	defer cancel()
	return o.g.LogRestartWanted(ctx)
}

// gateOf is the gate of a store that can say, and false for one that cannot (a test double of a pool): a hub built on it has no gate, as before 9.8.
func gateOf(st any) (restartGate, bool) {
	if r, ok := st.(RestartStore); ok {
		return restartGate{r}, true
	}
	return restartGate{}, false
}

// logHead is the highest entry of the log the hub has read, for the alert of a node that is ahead of it (9.8). Zero is an empty log, and a log the
// hub has not read yet looks the same: neither is a head a node can be judged against.
func (h *Hub) logHead() (uint64, bool) {
	seq := h.Roll.Latest()
	return seq, seq != 0
}
