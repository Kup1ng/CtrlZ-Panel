package trust

import (
	"encoding/hex"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// LabKeyIDs are the key ids (hex) of the lab test root that the Node repository's lab builds sign
// bundles with (internal/labroot/denylist.go there). Its seeds are public, so a bundle or a root
// signed by one of these keys is one anyone could have made: a production tool refuses a root that
// holds one. The hub's DenyRootKeys list is this list (internal/hub/labroot.go).
func LabKeyIDs() []string {
	return []string{
		"cf82bcd033514fc6c7b980d3ab6128a7",
		"04c2182bdebeca0f396bdbdb6ee007fc",
		"d8ce6f14114d1bb4a7a5412076ced473",
		"e60873949b8b28485209f37b9c93713d",
		"2eb7d8a7d0326cd2511aa67a0dcb2e22",
	}
}

// CheckNotLab refuses a root that holds a lab key, unless allowLab is set (a lab build of the host tool, which
// installs the lab root on the VMs of the offline run, p6-ops 11.6).
func CheckNotLab(r *signv1.Root, allowLab bool) error {
	if allowLab {
		return nil
	}
	deny := map[string]bool{}
	for _, id := range LabKeyIDs() {
		deny[id] = true
	}
	for _, k := range r.GetKeys() {
		if deny[hex.EncodeToString(k.GetKeyId())] {
			return ErrLabKey
		}
	}
	return nil
}
