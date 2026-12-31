package main

import (
	"fmt"
	"net/netip"
	"syscall"
)

// rawSocket is an IPPROTO_RAW socket: the kernel sends the IPv4 header it is given, the source address included. It needs
// CAP_NET_RAW, which the lab's host has (vmlab.sh runs as root).
type rawSocket struct{ fd int }

func openRaw() (sender, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return nil, fmt.Errorf("a raw socket needs root: %w", err)
	}
	return rawSocket{fd: fd}, nil
}

func (r rawSocket) send(dst netip.Addr, packet []byte) error {
	return syscall.Sendto(r.fd, packet, 0, &syscall.SockaddrInet4{Addr: dst.As4()})
}

func (r rawSocket) close() { _ = syscall.Close(r.fd) }
