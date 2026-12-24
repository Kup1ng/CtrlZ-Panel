//go:build !unix

package hostops

// Where there is no O_NOFOLLOW the flags are zero. The panel host is Linux only; this keeps the package building on a developer's machine,
// and os.Root already keeps a link from leaving the inbox.
const (
	bundleImpNoFollow = 0
	bundleImpNonBlock = 0
)
