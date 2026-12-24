package adminapi_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"os"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi"
	"github.com/Kup1ng/CtrlZ-Panel/internal/domainapply"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The real apply step for the tests of package adminapi (routes_p4_settings_apply_test.go says why it is handed over here): the
// first run, the rename of the .env and the commit, with no step replaced by a fake.
func init() {
	adminapi.HostApplyPass = func(ctx context.Context, src *store.Store, envFile, tlsDir string, webKey []byte, roots *x509.CertPool) error {
		var out bytes.Buffer
		in := domainapply.Inputs{Source: src, EnvFile: envFile, TLSDir: tlsDir, WebKey: secret.NewBytes(webKey), Now: time.Now().UTC(), Roots: roots, Out: &out, Log: io.Discard}
		if err := domainapply.Apply(ctx, in); err != nil {
			return err
		}
		if err := os.WriteFile(envFile, out.Bytes(), 0o600); err != nil {
			return err
		}
		return domainapply.Commit(ctx, in)
	}
	adminapi.HostCertsPass = func(ctx context.Context, src *store.Store, envFile, tlsDir string, webKey []byte, roots *x509.CertPool) error {
		in := domainapply.Inputs{Source: src, EnvFile: envFile, TLSDir: tlsDir, WebKey: secret.NewBytes(webKey), Now: time.Now().UTC(), Roots: roots, Out: io.Discard, Log: io.Discard}
		if _, err := domainapply.CertsOnly(ctx, in); err != nil {
			return err
		}
		return domainapply.CertsCommit(ctx, in)
	}
}
