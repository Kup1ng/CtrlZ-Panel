package domainapply

import (
	"context"
	"errors"
	"fmt"

	"github.com/Kup1ng/CtrlZ-Panel/internal/app"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// runCerts is the three calls of --certs-only (certsonly.go). The first prints `changed` or `unchanged` on the standard output
// and nothing else there, because the script reads it; the others print nothing there.
func runCerts(ctx context.Context, env Env, mode string) error {
	envFile, tlsDir := env.Getenv(varEnvFile), env.Getenv(varTLSDir)
	if envFile == "" {
		return errors.New(varEnvFile + " is not set")
	}
	if tlsDir == "" {
		return errors.New(varTLSDir + " is not set")
	}
	if mode == "--certs-restore" {
		return CertsRestore(Inputs{EnvFile: envFile, TLSDir: tlsDir})
	}
	keyFile := env.Getenv(varKeyFile)
	if keyFile == "" {
		return errors.New(varKeyFile + " is not set")
	}
	webKey, err := secret.FromFile(keyFile)
	if err != nil {
		return fmt.Errorf("read web_intake_key: %w", err)
	}
	src := env.Source
	if src == nil {
		st, err := app.ConnectDomainApply(ctx, app.Getenv(env.Getenv))
		if err != nil {
			return err
		}
		defer st.Close()
		src = st
	}
	in := Inputs{Source: src, EnvFile: envFile, TLSDir: tlsDir, WebKey: secret.TakeBytes([]byte(webKey.Reveal())), Now: env.Now(), Out: env.Stdout, Log: env.Stderr}
	if mode == "--certs-commit" {
		return CertsCommit(ctx, in)
	}
	changed, err := CertsOnly(ctx, in)
	if err != nil {
		return err
	}
	word := "unchanged"
	if changed {
		word = "changed"
	}
	_, err = fmt.Fprintln(env.Stdout, word)
	return err
}
