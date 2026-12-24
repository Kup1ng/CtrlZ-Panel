package hubctl_test

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubview"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// hashed replaces the log with entries at these sequences, all of the chain named by the tag.
func (r *followRig) hashed(tag byte, seqs ...uint64) {
	r.st.mu.Lock()
	defer r.st.mu.Unlock()
	r.st.log = nil
	for _, s := range seqs {
		h := []byte{byte(s), tag}
		if s == 1 {
			h = []byte{1, 0} // the entry both chains share
		}
		r.st.log = append(r.st.log, store.HubLogHead{Seq: s, Class: "policy", Hash: h})
	}
}

// A log that was rolled back and written on again reaches the hub's sequence with another entry. The state does not clear by the
// number alone: neither when the head is at that sequence nor when it has grown past it.
func TestALogThatGrowsBackWithAnotherEntryStaysStuck(t *testing.T) {
	r := newFollowRig(t)
	r.hashed(0, 1, 2)
	r.start()
	r.hashed(0, 1)
	r.head()
	r.want(hubctl.LogStuck, 2)

	r.hashed(7, 1, 2)
	r.poll()
	r.head()
	r.want(hubctl.LogStuck, 2) // Mutation: the head at the hub's seq is following, whatever its hash.

	r.hashed(7, 1, 2, 3)
	r.bErr[3], r.rErr = hubview.ErrForked, hubview.ErrForked // what the view answers for that chain
	r.poll()
	r.head()
	r.want(hubctl.LogStuck, 2) // Mutation: ErrForked is taken for a database error, or for an entry to skip.

	r.hashed(0, 1, 2)
	r.head()
	r.want(hubctl.LogFollowing, 2) // Mutation: stuck never ends.

	// The same without the tick having seen the log lower.
	r = newFollowRig(t)
	r.hashed(0, 1, 2)
	r.start()
	r.hashed(7, 1, 2)
	r.head()
	r.want(hubctl.LogStuck, 2) // Mutation: the hash is noted only when the head is lower.

	// And the view refuses the next entry of another chain while the hub is still following: no tick has judged the head, so
	// the poll alone has to tell the fork from a read that failed.
	r = newFollowRig(t)
	r.hashed(0, 1, 2)
	r.start()
	r.hashed(0, 1, 2, 3)
	r.bErr[3], r.rErr = hubview.ErrForked, hubview.ErrForked
	r.poll()
	r.want(hubctl.LogStuck, 2) // Mutation: the poll takes ErrForked for a database error and goes on following.
}
