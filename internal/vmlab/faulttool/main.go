// Command faulttool is what the VM lab plays in its scenarios (p6-ops 11.6.1, SC 8a.10):
// the authoritative DNS the lab's nodes recurse against, and the clients that ask a node over every listener, once every few
// seconds, and write what came back. It is a lab tool: it is in no release, does no work for a customer and judges nothing.
//
//	faulttool addrs < root.hints                                    the root server addresses, one a line
//	faulttool authority --suffix NAME --answer IPV4 [--dead-zone NAME --dead-base IPV4 --dead-count N] [--signed LIST] < root.hints
//	                                                                answer as the root on those addresses, port 53
//	faulttool anchors --signed LIST                                 the DS of each name the authority signs (signed.go)
//	faulttool burst < plan.json                                     new names past a rate limit, counted by rcode
//	faulttool exit --listen ADDR                                    the SOCKS server a redirected connection ends at
//	faulttool reach < plan.json                                     one TLS connection, and what answered it
//	faulttool through < plan.json                                   one question, and what each address of its answer does
//	faulttool relay --listen ADDR --target ADDR --control FILE      on a node: delay or hold the panel's path
//	faulttool clients [--interval 2s] [--timeout 3s] [--held-timeout 2s] [--for 30m] [--once] < plan.json >> series.tsv
//
// Everything it reads about an Endpoint comes on standard input. It opens one file, the relay's mode, and writes none: what
// the dead zone, the exit and the relay count goes to standard output, one line at a time, and the script redirects it.
// The plan holds the server name and the DoH path of each
// Endpoint, which identify it, and a command line is readable by every process of the machine. No error and no row of the
// output holds either.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

const usage = "usage: faulttool addrs|anchors|authority|burst|clients|exit|reach|relay|through [flags] (see the head of main.go)"

// run is main without the process: the tests call it with buffers and a context they cancel.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "addrs":
		err = cmdAddrs(args[1:], stdin, stdout)
	case "anchors":
		err = cmdAnchors(args[1:], stdout)
	case "authority":
		err = cmdAuthority(ctx, args[1:], stdin, stdout)
	case "burst":
		err = cmdBurst(ctx, args[1:], stdin, stdout)
	case "exit":
		err = cmdExit(ctx, args[1:], stdout)
	case "reach":
		err = cmdReach(ctx, args[1:], stdin, stdout)
	case "relay":
		err = cmdRelay(ctx, args[1:], stdout)
	case "through":
		err = cmdThrough(ctx, args[1:], stdin, stdout)
	case "clients":
		err = cmdClients(ctx, args[1:], stdin, stdout)
	default:
		err = errUsage
	}
	switch {
	case errors.Is(err, errUsage):
		fmt.Fprintln(stderr, usage)
		return 2
	case err != nil:
		fmt.Fprintln(stderr, "faulttool: "+err.Error())
		return 1
	}
	return 0
}

var errUsage = errors.New("usage")

// parse reads flags without ever echoing a value it rejects.
func parse(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	return nil
}

func cmdAddrs(args []string, stdin io.Reader, stdout io.Writer) error {
	if err := parse(flag.NewFlagSet("addrs", flag.ContinueOnError), args); err != nil {
		return err
	}
	roots, err := readHints(stdin)
	if err != nil {
		return err
	}
	for _, a := range roots.addresses() {
		fmt.Fprintln(stdout, a)
	}
	return nil
}

func cmdAuthority(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("authority", flag.ContinueOnError)
	suffix := fs.String("suffix", "", "the zone whose every name has an address")
	answer := fs.String("answer", "", "that address (IPv4)")
	deadName := fs.String("dead-zone", "", "a zone whose name servers all refuse")
	deadBase := fs.String("dead-base", "", "the first of their addresses (IPv4)")
	deadCount := fs.Int("dead-count", 0, "how many there are")
	signed := fs.String("signed", "", "names answered with signatures, comma separated")
	if err := parse(fs, args); err != nil || *suffix == "" || *answer == "" {
		return errUsage
	}
	roots, err := readHints(stdin)
	if err != nil {
		return err
	}
	a, err := newAuthority(roots, *suffix, *answer)
	if err != nil {
		return err
	}
	if *signed != "" {
		if a.signed, err = signedZones(*signed); err != nil {
			return err
		}
	}
	addrs := roots.addresses()
	if *deadName != "" {
		// One line for each question the servers of the dead zone get.
		if a.dead, err = newDeadZone(*deadName, *deadBase, *deadCount, stdout); err != nil {
			return err
		}
		addrs = append(addrs, a.dead.addrs...)
	}
	return a.serve(ctx, addrs, "53", nil)
}

// maxPlan bounds what is read as a plan: a few dozen streams and one CA certificate.
const maxPlan = 1 << 20

func cmdClients(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("clients", flag.ContinueOnError)
	interval := fs.Duration("interval", 2*time.Second, "between two questions of a stream")
	timeout := fs.Duration("timeout", 3*time.Second, "for one question")
	howLong := fs.Duration("for", 30*time.Minute, "stop by itself after this long")
	held := fs.Duration("held-timeout", heldTimeout, "for one question of a held connection")
	once := fs.Bool("once", false, "ask every stream one time and stop")
	if err := parse(fs, args); err != nil || *interval <= 0 || *timeout <= 0 || *howLong <= 0 || *held <= 0 {
		return errUsage
	}
	var p plan
	if err := json.NewDecoder(io.LimitReader(stdin, maxPlan)).Decode(&p); err != nil {
		return errors.New("the plan is not the JSON it should be")
	}
	asker, err := newAsker(p, *timeout)
	if err != nil {
		return err
	}
	asker.held, asker.once = *held, *once
	ctx, cancel := context.WithTimeout(ctx, *howLong)
	defer cancel()
	return asker.loop(ctx, p.Streams, *interval, stdout)
}
