package backup

import (
	"errors"
	"os"
	"path/filepath"
)

// Where the pull account's pieces are on the server (9.5). The account's home, the gate script and authorized_keys belong to root, so
// the account cannot change the command that its key is limited to: in a home of its own it could move `.ssh` aside and write another.
// The one directory it owns is state/, where the gate writes the ack file. The verb pull-account of host-backup.sh makes them.
const (
	DefaultPullHome = "/var/lib/ctrlz-pull"
	DefaultPullAck  = DefaultPullHome + "/state/ack"
	DefaultGate     = "/usr/local/lib/ctrlz/pull-gate.sh"
)

// AllowPullOptions are the inputs of `backup allow-pull --from ADDRESS --key FILE`.
type AllowPullOptions struct {
	Home string // the home of ctrlz-pull; it must exist, since PullAccount makes it
	Gate string // where the gate script is put
	From string // the address (or prefix) the off-site machine connects from
	Key  string // the text of its public key
}

// AllowPull installs the forced command and writes the account's one authorized_keys line (9.5): restrict, from= the machine's
// address, command= the gate. Run again it replaces both, so a changed key or address is one more run. The key text and the address
// are judged by AuthorizedKeyLine; nothing is written when either is refused.
func AllowPull(o AllowPullOptions) error {
	if o.Home == "" {
		o.Home = DefaultPullHome
	}
	if o.Gate == "" {
		o.Gate = DefaultGate
	}
	line, err := AuthorizedKeyLine(o.From, o.Key, o.Gate)
	if err != nil {
		return err
	}
	if st, err := os.Stat(o.Home); err != nil || !st.IsDir() {
		return errors.New("backup: the home of the account ctrlz-pull does not exist; the account is not made")
	}
	// The account runs the gate and sshd reads authorized_keys as the account, so each mode is set and not left to the umask of
	// whoever made the directory or runs this.
	if err := openDir(filepath.Dir(o.Gate)); err != nil {
		return err
	}
	if err := writeReadable(o.Gate, PullGateScript(), 0o755); err != nil {
		return err
	}
	ssh := filepath.Join(o.Home, ".ssh")
	if err := openDir(ssh); err != nil {
		return err
	}
	return writeReadable(filepath.Join(ssh, "authorized_keys"), []byte(line+"\n"), 0o644)
}

func openDir(p string) error {
	if err := os.MkdirAll(p, 0o755); err != nil {
		return err
	}
	return os.Chmod(p, 0o755)
}

func writeReadable(p string, data []byte, mode os.FileMode) error {
	if err := writeFileAtomic(p, data, mode); err != nil {
		return err
	}
	return os.Chmod(p, mode)
}
