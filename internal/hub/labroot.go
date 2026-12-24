package hub

import "github.com/Kup1ng/CtrlZ-Panel/internal/trust"

// LabRootKeyIDs are the key ids (hex) of the lab test root that the node repository's lab builds sign
// bundles with (internal/labroot/denylist.go there). A production hub refuses a root.json that holds
// one: a bundle signed by a key that is in a public repository is a bundle anyone could have signed.
// The list lives in internal/trust, where the offline tool and the host tool judge a root by it too
// (p6-ops 4.2), so there is one copy of it in this repository.
func LabRootKeyIDs() []string { return trust.LabKeyIDs() }
