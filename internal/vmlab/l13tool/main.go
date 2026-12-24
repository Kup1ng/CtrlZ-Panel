// Command l13tool is the traffic of the end-to-end case of SC 8a.11 L13 in the VM lab (p6-ops 11.6). It is a lab tool: no
// product code imports it, and it is never part of a release.
//
//	l13tool load     the real test sources, on the client machine: UDP queries, the TCP retry of each TC=1 on a connection of
//	                 its own that is held until the node closes it, and direct TCP queries. One row per query.
//	l13tool spoof    the packets that claim another machine's address, on the lab's host (raw sockets, root): UDP queries, TCP
//	                 SYNs, or captured QUIC Initials.
//	l13tool capture  a UDP sink that keeps the first datagrams of each QUIC connection the DoQ and DoH3 probe opens, for
//	                 `spoof --mode udp` to send again. So the lab has real Initials and no code of its own for QUIC.
//
// Why Go and not Python as the other client tools: the client machine has no package to install, a raw socket needs exact
// bytes, and this half of the lab is then compiled, vetted and tested on every change and not only on a KVM runner.
package main

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const usage = "usage: l13tool load|spoof|capture [options]"

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "load":
		err = cmdLoad(args[1:], stdin, stdout, stderr)
	case "spoof":
		err = cmdSpoof(args[1:], stdin, stdout)
	case "capture":
		err = cmdCapture(args[1:], stdout)
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if errors.Is(err, errUsage) {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "l13tool %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

var errUsage = errors.New("bad command line")

// fromStdin is the value of a flag, or for "-" what standard input holds: the name of the test Endpoint carries its resolver
// ID, and a command line is read by every process of the machine and logged by sudo.
func fromStdin(v string, stdin io.Reader) (string, error) {
	if v != "-" {
		return v, nil
	}
	b, err := io.ReadAll(io.LimitReader(stdin, 64<<10))
	if err != nil {
		return "", fmt.Errorf("standard input: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// addrList reads "a,b,c" where an item is an address or a range of the last byte ("11.77.0.100-199").
func addrList(s string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, item := range strings.Split(s, ",") {
		first, last, isRange := strings.Cut(strings.TrimSpace(item), "-")
		a, err := netip.ParseAddr(first)
		if err != nil || !a.Is4() {
			return nil, fmt.Errorf("%q is not an IPv4 address", first)
		}
		end := int(a.As4()[3])
		if isRange {
			if end, err = strconv.Atoi(last); err != nil || end < int(a.As4()[3]) || end > 255 {
				return nil, fmt.Errorf("%q is not a range of the last byte", item)
			}
		}
		for b := int(a.As4()[3]); b <= end; b++ {
			x := a.As4()
			x[3] = byte(b)
			out = append(out, netip.AddrFrom4(x))
		}
	}
	return out, nil
}

// portList reads "53,853,443".
func portList(s string) ([]uint16, error) {
	var out []uint16
	for _, item := range strings.Split(s, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(item), 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("%q is not a port", item)
		}
		out = append(out, uint16(n))
	}
	return out, nil
}
