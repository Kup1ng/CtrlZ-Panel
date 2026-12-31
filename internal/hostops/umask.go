package hostops

// StandardUmask sets the umask 022 and returns the call that puts the old one back. Every file the host tool writes names its own mode,
// and some of those modes are how another account reads it: the repository's files are 0640 for the group ctrlz-pull (p7-admin-ops 9.4).
// Under the umask 077 of a hardened root shell a typed `backup` or `restore` wrote them 0600, and the off-site machine could not fetch
// what that run had made. 022 is the umask of Ubuntu's root and of a systemd unit, so a run by hand then writes what a timer writes.
func StandardUmask() (restore func()) {
	old := osUmask(0o022)
	return func() { osUmask(old) }
}
