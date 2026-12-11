package app

import (
	"errors"
	"fmt"

	"github.com/Kup1ng/CtrlZ-Panel/internal/acme"
	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi"
	"github.com/Kup1ng/CtrlZ-Panel/internal/bundleroot"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// OpsConfig is the admin's view of the P6 operations files (p6-ops 3.3, 10.1):
//
//	CTRLZ_INBOX_DIR            where an uploaded bundle waits for the worker (the one read-write mount of the admin)
//	CTRLZ_ACME_KEY_PUB_FILE    the public half of acme_key; an EAB value is sealed to it and the admin cannot open it again
//
// Each is optional on its own: without the inbox the upload routes answer service_unavailable, and without the key PUT /settings/acme refuses an
// EAB value the same way. The trust directory the admin reads for GET /trust is CTRLZ_TRUST_DIR, which the install command already needs.
type OpsConfig struct {
	InboxDir       string
	ACMEKeyPubFile string
}

func loadOpsConfig(role Role, getenv Getenv, c *Config) error {
	o := OpsConfig{InboxDir: getenv("CTRLZ_INBOX_DIR"), ACMEKeyPubFile: getenv("CTRLZ_ACME_KEY_PUB_FILE")}
	if role != RoleAdmin {
		// The worker reads CTRLZ_INBOX_DIR too, as the other end of the upload (config.go: the update engine takes a bundle from the inbox the
		// admin wrote). It keeps its own copy there, so this file neither reads nor refuses it for that role; every other role refuses it.
		if o.ACMEKeyPubFile != "" {
			return errors.New("CTRLZ_ACME_KEY_PUB_FILE is for the admin only")
		}
		if o.InboxDir != "" && role != RoleWorker {
			return errors.New("CTRLZ_INBOX_DIR is for the admin and the worker only")
		}
		return nil
	}
	c.Ops = o
	return nil
}

// opsDeps fills the admin's P6 fields. A key file that is not an X25519 public key stops the start, so a wrong mount shows at deploy time.
func opsDeps(cfg Config, d *adminapi.Deps) error {
	d.InboxDir = cfg.Ops.InboxDir
	if cfg.Install.Enabled() {
		d.Trust = bundleroot.New(cfg.Install.TrustDir)
	}
	if cfg.Ops.ACMEKeyPubFile != "" {
		s, err := secret.FromFile(cfg.Ops.ACMEKeyPubFile)
		if err != nil {
			return err
		}
		sealer, err := acme.NewPublicSealer([]byte(s.Reveal()))
		if err != nil {
			return fmt.Errorf("CTRLZ_ACME_KEY_PUB_FILE: %w", err)
		}
		d.EABSealer = sealer
	}
	return nil
}
