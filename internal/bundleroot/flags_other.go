//go:build !unix

package bundleroot

// openExtra is zero where there is no O_NOFOLLOW. The panel runs on Linux only; this is for a developer's machine, and os.Root already
// keeps a link from leaving the directory.
const openExtra = 0
