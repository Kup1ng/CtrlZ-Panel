package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/acme"
	"github.com/Kup1ng/CtrlZ-Panel/internal/acme/acmestore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/resolvguard"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// newACME builds the certificate issuer's loop (p6-ops 5.10 item 4), or returns nil when this worker is given no acme_key: a
// dev or test run, or a panel host without the layout of 3.3. With the key the two intake public keys are needed, since an
// issued private key is stored sealed to one of them; a half configuration and a file that cannot be read or parsed stop the
// process, so a worker that can never issue is not healthy by mistake.
//
// Starting the loop asks no CA anything: the issuer waits for the owner's switch and for the accepted terms (5.10 item 5).
func newACME(cfg Config, resolvConf string, st *store.Store, log *slog.Logger) (func(context.Context) error, error) {
	if cfg.ACMEKeyFile == "" {
		log.Info("no certificate issuer: CTRLZ_ACME_KEY_FILE is not set")
		return nil, nil
	}
	intake, err := newIntake(cfg)
	if err != nil {
		return nil, err
	}
	if intake == nil {
		return nil, errors.New("CTRLZ_ACME_KEY_FILE needs CTRLZ_WILDCARD_INTAKE_PUB_FILE and CTRLZ_WEB_INTAKE_PUB_FILE")
	}
	key, err := secret.FromFile(cfg.ACMEKeyFile)
	if err != nil {
		return nil, err
	}
	sealer, err := acme.NewSealer([]byte(key.Reveal()))
	if err != nil {
		return nil, fmt.Errorf("CTRLZ_ACME_KEY_FILE: %w", err)
	}
	proxy, err := egressProxy(cfg)
	if err != nil {
		return nil, err
	}
	// The ACME class client: the hosts of the CA presets and no other, the address rule, and the proxy of the other fetches.
	client, err := fetch.New(fetch.Config{Class: fetch.ClassACME, Proxy: proxy})
	if err != nil {
		return nil, err
	}
	ca, err := acme.NewLegoConnector(client.HTTPClient())
	if err != nil {
		return nil, err
	}
	db := &acmestore.PG{
		S: st, Now: appclock.Now, Holder: uuid.NewString(), Log: log,
		// The names the api and the admin answer on, without a port: what the admin's certificate cards fall back to.
		PanelHost: httpx.HostName(cfg.PanelHost), AdminHost: httpx.HostName(cfg.AdminHost),
	}
	issuer, err := acme.New(acme.Config{
		Store: db, Connector: ca, Sealer: sealer, WildcardIntake: intake.Wildcard, WebIntake: intake.Web,
		// The container's own name servers, which checkWorkerResolvers has already judged.
		CAA: &acme.DNSResolver{Servers: resolvguard.Nameservers(resolvConf)},
		Now: appclock.Now, Log: log,
	})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		acme.Run(ctx, issuer, db, func(err error) {
			if ctx.Err() == nil {
				// The class alone: a pass's error can carry a name of the network or a value.
				log.Warn("certificate issuer pass failed", logattr.Enum("err", acmeErrClass(err)))
			}
		})
		return nil
	}, nil
}

func acmeErrClass(err error) logattr.ErrClass {
	switch {
	case errors.Is(err, store.ErrConnection):
		return logattr.ErrConnection
	case errors.Is(err, store.ErrRetry):
		return logattr.ErrRetry
	case errors.Is(err, context.DeadlineExceeded):
		return logattr.ErrTimeout
	}
	return logattr.ErrOther
}
