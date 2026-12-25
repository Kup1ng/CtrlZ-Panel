package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The command-line tools (internal/admincli) start the same way a service does:
// the same environment, the same secret files, the same key rings. They differ
// in two ways. They hold one database connection, because a command does one
// thing at a time, and they say nothing through slog: their output is the
// command's output (spec 10.1).

// discardLog is the logger the tools hand to code that logs. Command output
// never goes through slog, so a one-time password cannot reach `docker logs`.
func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

// ConnectAdmin loads the admin role's configuration, keys and hasher from the
// environment and opens a one-connection store as ctrlz_admin. It runs in the
// admin service (`docker compose exec admin ctrlz-admin ...`) and in a one-off
// of admin-cli, which has the secrets and variables a command reads and no more,
// so what this function starts to read has to be added to both in the Compose file.
func ConnectAdmin(ctx context.Context, getenv Getenv) (Config, *Runtime, *store.Store, error) {
	cfg, err := LoadConfig(RoleAdmin, getenv)
	if err != nil {
		return Config{}, nil, nil, fmt.Errorf("config: %w", err)
	}
	if cfg.DBHost == "" {
		return Config{}, nil, nil, errors.New("config: CTRLZ_DB_HOST is not set")
	}
	cfg.DBMaxConns = 1
	rt, err := newRuntime(cfg, discardLog(), true)
	if err != nil {
		return Config{}, nil, nil, err
	}
	st, err := store.Open(ctx, cfg.storeConfig(store.RoleAdmin, cfg.DBPassword))
	if err != nil {
		return Config{}, nil, nil, fmt.Errorf("database: %w", err)
	}
	return cfg, rt, st, nil
}

// ConnectRekey loads what the one-shot key tool needs: the key tool database
// role (ctrlz_keytool, db-r4-3) and the user_totp key domain, and nothing else.
// The long-running worker
// holds the ciphertext rights but not this key; this container is the one place
// the role meets it (spec 8.4).
func ConnectRekey(ctx context.Context, getenv Getenv) (Config, *keyring.Ring, *store.Store, error) {
	cfg, err := LoadConfig(RoleWorker, getenv)
	if err != nil {
		return Config{}, nil, nil, fmt.Errorf("config: %w", err)
	}
	if cfg.DBHost == "" {
		return Config{}, nil, nil, errors.New("config: CTRLZ_DB_HOST is not set")
	}
	cfg.DBMaxConns = 1
	var ring *keyring.Ring
	switch {
	case cfg.KEKDir != "":
		ring, err = keyring.Load(cfg.KEKDir, keyring.DomainUserTOTP)
	case cfg.Env == EnvTest:
		ring, err = keyring.NewEphemeral(keyring.DomainUserTOTP)
	default:
		err = errors.New("CTRLZ_KEK_DIR is not set (only CTRLZ_ENV=test may run without key files)")
	}
	if err != nil {
		return Config{}, nil, nil, fmt.Errorf("keys: %w", err)
	}
	st, err := store.Open(ctx, cfg.storeConfig(store.RoleKeytool, cfg.DBPassword))
	if err != nil {
		return Config{}, nil, nil, fmt.Errorf("database: %w", err)
	}
	return cfg, ring, st, nil
}

// ConnectDomainApply opens a one-connection store as ctrlz_domain_apply for `ctrlz domain-apply` (p4-nodes 10.4). It
// loads the database variables every role has and nothing else: the key that opens the sealed certificate keys is a file of
// its own, read by the command.
func ConnectDomainApply(ctx context.Context, getenv Getenv) (*store.Store, error) {
	cfg, err := LoadConfig(RoleWorker, getenv)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if cfg.DBHost == "" {
		return nil, errors.New("config: CTRLZ_DB_HOST is not set")
	}
	cfg.DBMaxConns = 1
	cfg.Role = "domain-apply" // only the application_name of the connection
	st, err := store.Open(ctx, cfg.storeConfig(store.RoleDomainApply, cfg.DBPassword))
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	return st, nil
}

// ConnectUser opens what `ctrlz unlock-user` needs (p7-admin-ops 5.8): the api role's configuration and keys, because the throttle keys of a
// tenant's users are MACs under auth_mac, which only the api container holds, and a one-connection store as ctrlz_tenant, the role that reads
// the account in WithTenant and writes its audit row. It is run in the api container, so it sees the secret files the api sees.
func ConnectUser(ctx context.Context, getenv Getenv) (Config, *keyring.Ring, *store.Store, error) {
	cfg, err := LoadConfig(RoleAPI, getenv)
	if err != nil {
		return Config{}, nil, nil, fmt.Errorf("config: %w", err)
	}
	if cfg.DBHost == "" {
		return Config{}, nil, nil, errors.New("config: CTRLZ_DB_HOST is not set")
	}
	cfg.DBMaxConns = 1
	rt, err := newRuntime(cfg, discardLog(), true)
	if err != nil {
		return Config{}, nil, nil, err
	}
	st, err := store.Open(ctx, cfg.storeConfig(store.RoleTenant, cfg.DBPassword))
	if err != nil {
		return Config{}, nil, nil, fmt.Errorf("database: %w", err)
	}
	return cfg, rt.Keys, st, nil
}
