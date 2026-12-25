package audit

import "github.com/google/uuid"

// The admin event of the node upgrade target (p7-admin-ops 10.3). It sits in a file of its own so that P7 adds events without touching the P1,
// P4 or P6 lists. A row names the node by id and the version asked for: no address, no file name, no bundle hash.

// NodeTarget records that `ctrlz-admin node-target` set the version a node was asked to run, or cleared it. Version is 0 when cleared.
type NodeTarget struct {
	Node    uuid.UUID `json:"-"`
	Version int64     `json:"version"`
	Cleared bool      `json:"cleared"`
}

func (NodeTarget) Action() string   { return "node.target" }
func (e NodeTarget) Target() string { return idTarget("node", e.Node) }
func (NodeTarget) adminEvent()      {}
