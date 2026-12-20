package hub

import (
	"context"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// RestartStore is the one read of restore_state that the hub makes (p7-admin-ops 9.8): whether the log waits for the compiler's restart. *store.Store has
// it; each pool the gates use is asked on its own connections (GetHead on the transfer pool, the Control stream on the control pool, p4-nodes 5.7).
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
