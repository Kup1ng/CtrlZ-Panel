package pull

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// script is pull.sh: the one place the rsync and ssh command lines are written.
//
//go:embed pull.sh
var scripts embed.FS

// Script is the text of pull.sh. It is read from an embed.FS and not held in a package-level variable, which would be mutable state.
func Script() string {
	b, err := scripts.ReadFile("pull.sh")
	if err != nil {
		panic("pull: embedded pull.sh: " + err.Error()) // the embed directive fails the build when the file is missing
	}
	return string(b)
}

// RsyncRemote is the real transport: rsync and ssh, run by `sh` through a hostops.Runner (the one seam by which the host tool starts
// a program). The account on the server is `ctrlz-pull`, whose forced command is the gate of package backup.
type RsyncRemote struct {
	Run        hostops.Runner
	Host       string // the server's name or address
	Key        string // the private key file of the pull machine
	KnownHosts string // a known_hosts file of its own, with the server's key: the host key is pinned, never learned
}

var (
	hostRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)
	pathRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,200}$`)
	relRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
)

func (r RsyncRemote) args(verb string, rest ...string) ([]string, error) {
	if !hostRe.MatchString(r.Host) || strings.HasPrefix(r.Host, "-") {
		return nil, errors.New("pull: the server name is not a host name or an address")
	}
	if !pathRe.MatchString(r.Key) || !pathRe.MatchString(r.KnownHosts) {
		return nil, errors.New("pull: the key and known_hosts paths must be absolute paths of plain names")
	}
	out := []string{"-c", Script(), "pull.sh", verb, r.Host, r.Key, r.KnownHosts}
	return append(out, rest...), nil
}

// FetchCatalog implements Remote.
func (r RsyncRemote) FetchCatalog(ctx context.Context, dir string) error {
	if !pathRe.MatchString(dir) {
		return errors.New("pull: the directory is not a plain absolute path")
	}
	a, err := r.args("catalog", dir)
	if err != nil {
		return err
	}
	_, err = r.Run.Run(ctx, "sh", a...)
	return wrap("catalog", err)
}

// FetchObjects implements Remote. The names go on standard input, one a line, each judged here.
func (r RsyncRemote) FetchObjects(ctx context.Context, rels []string, dir string, maxSize int64) error {
	if !pathRe.MatchString(dir) || maxSize < 1 {
		return errors.New("pull: the directory or the size limit is not usable")
	}
	var list strings.Builder
	for _, p := range rels {
		if !relRe.MatchString(p) || strings.Contains(p, "..") {
			return errors.New("pull: an object name is not a plain relative path")
		}
		list.WriteString(p + "\n")
	}
	a, err := r.args("objects", dir, strconv.FormatInt(maxSize, 10))
	if err != nil {
		return err
	}
	_, err = r.Run.RunStdin(ctx, strings.NewReader(list.String()), "sh", a...)
	return wrap("objects", err)
}

// Ack implements Remote.
func (r RsyncRemote) Ack(ctx context.Context, n int64, hash string) error {
	if n < 1 || len(hash) != 64 {
		return errors.New("pull: not an ack")
	}
	a, err := r.args("ack", strconv.FormatInt(n, 10), hash)
	if err != nil {
		return err
	}
	_, err = r.Run.Run(ctx, "sh", a...)
	return wrap("ack", err)
}

// wrap says which verb failed and nothing of what the program printed, which can quote the server's words.
func wrap(verb string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("pull: %s failed (%d)", verb, hostops.ExitCode(err))
}
