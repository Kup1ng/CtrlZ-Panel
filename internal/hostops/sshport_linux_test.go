package hostops

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// What `sshd -T` prints is OpenSSH's to say, so the parser is held to the real one, over a configuration and a host key of this test's
// own. No daemon starts and nothing of the machine's sshd is read. Mutation: a line or an address form the parser does not take.
func TestParseSSHDPortsOfARealSSHD(t *testing.T) {
	if _, err := os.Stat("/usr/sbin/sshd"); errors.Is(err, os.ErrNotExist) {
		t.Skip("no sshd on this machine")
	}
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, config := filepath.Join(dir, "host_key"), filepath.Join(dir, "sshd_config")
	writeAt(t, hostKey, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})))
	writeAt(t, config, "Port 22\nPort 2222\nListenAddress 0.0.0.0\nListenAddress ::\nListenAddress 127.0.0.1:2022\n")
	// sshd takes its first argument only as an absolute path, which is why internal/hostexec names it so.
	out, err := exec.CommandContext(context.Background(), "/usr/sbin/sshd", "-T", "-f", config, "-h", hostKey).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && os.Geteuid() == 0 {
			t.Skipf("sshd -T as root needs /run/sshd: %s", ee.Stderr)
		}
		t.Fatalf("sshd -T: %v", err)
	}
	ports, seen := ParseSSHDPorts(string(out))
	if !seen || !slices.Equal(ports, []int{22, 2222}) {
		t.Fatalf("ports %v (%v) of:\n%s", ports, seen, out)
	}
}
