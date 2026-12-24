package mobileconfig

import (
	"crypto/x509"
	"fmt"

	"github.com/Kup1ng/CtrlZ-Shared/appleprofile"
)

// BuildBlockRoot writes the profile that installs an account's block page root (docs/specs/p4b-proxy.md 10.3): one
// com.apple.security.root payload, removable, named "Ctrl Z Block Page". The identifiers derive from the account hash alone
// (appleprofile.IdentifyBlockRoot), so a new root of the same account replaces the profile on the device and does not add a
// second one. It is unsigned, like the DNS profile, and the panel says so beside the download.
func BuildBlockRoot(accountHash, der []byte) (Result, error) {
	id, err := appleprofile.IdentifyBlockRoot(accountHash)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrInput, err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil || !c.IsCA {
		return Result{}, bad("the block root is not a CA certificate")
	}
	p := newPlist()
	p.openDict()
	p.key("PayloadContent")
	p.openArray()
	p.openDict()
	p.key("PayloadContent")
	p.data(der)
	p.key("PayloadDescription")
	p.str("Root certificate of your Ctrl Z pages: your block page, and the page that says a location is down. Install it only from the Ctrl Z panel.")
	p.key("PayloadDisplayName")
	p.str("Ctrl Z Block Page")
	p.key("PayloadIdentifier")
	p.str(id.RootIdentifier)
	p.key("PayloadType")
	p.str("com.apple.security.root")
	p.key("PayloadUUID")
	p.str(id.RootUUID)
	p.key("PayloadVersion")
	p.integer(1)
	p.closeDict()
	p.closeArray()
	// Both descriptions name both uses: they are all a person sees on the install screen before consenting to the root.
	p.key("PayloadDescription")
	p.str("Lets this device show the pages of your Ctrl Z account over HTTPS: your block page, and the page that says a location is down.")
	p.key("PayloadDisplayName")
	p.str("Ctrl Z Block Page")
	p.key("PayloadIdentifier")
	p.str(id.PayloadIdentifier)
	p.key("PayloadOrganization")
	p.str(organization)
	p.key("PayloadRemovalDisallowed")
	p.boolean(false)
	p.key("PayloadType")
	p.str("Configuration")
	p.key("PayloadUUID")
	p.str(id.PayloadUUID)
	p.key("PayloadVersion")
	p.integer(1)
	p.closeDict()
	data, err := p.finish()
	if err != nil {
		return Result{}, err
	}
	return Result{Data: data, FileName: "ctrlz-block-root.mobileconfig", Warnings: []Warning{WarnUnsigned}}, nil
}
