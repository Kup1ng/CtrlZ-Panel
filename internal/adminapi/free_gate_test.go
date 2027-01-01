package adminapi

import (
	"testing"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// The gate of the free DNS switch (SC 5.2b, Mixed versions): an active node that reports a version below the first release that serves
// free DNS on its own address, or none, or one that does not parse, blocks turning it on.
func TestOutdatedNodesAreTheOnesBelowTheFreeAddressRelease(t *testing.T) {
	ok1, ok2 := uuid.New(), uuid.New()
	nodes := []store.NodeVersion{
		{ID: ok1, Name: "a", Version: wire.MinFreeIPNodeVersion},
		{ID: uuid.New(), Name: "old", Version: "1.10.0"},
		{ID: uuid.New(), Name: "silent", Version: ""},
		{ID: uuid.New(), Name: "dev", Version: "dev"},
		{ID: uuid.New(), Name: "pre", Version: wire.MinFreeIPNodeVersion + "-rc1"},
		{ID: ok2, Name: "b", Version: "9.0.0"},
	}
	got := outdatedNodes(nodes)
	if len(got) != 4 {
		t.Fatalf("%d nodes block the switch, want 4: %v", len(got), got)
	}
	for _, n := range got {
		if n.ID == ok1 || n.ID == ok2 {
			t.Errorf("%s blocks the switch with a D82 version", n.Name)
		}
	}
	if len(outdatedNodes(nil)) != 0 {
		t.Error("no active nodes blocks nothing")
	}
}
