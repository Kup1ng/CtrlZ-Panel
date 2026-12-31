package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
)

// visit is one client run: a handshake for name with these roots and, when it verifies, a request.
func visit(t *testing.T, addr, name string, roots *x509.CertPool) {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: " + name + "\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	for {
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}

// serve run as a script runs it, then mark, record and verdict over what it wrote, with Go's client standing for curl. The
// real clients are the job ostrust's to run. Mutations: the event of a request or of a failed handshake not written; a
// handshake failure filed under no name; the mark ignored (a case then reads the one before it); a case sent to the port
// of another chain; the events of a visit by address, which sends no name, filed under the empty name.
func TestTheServerTellsAnOpenedPageFromARefusedOne(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	e, out := testEnv(runnerEnv())
	done := make(chan int, 1)
	safego.Go(slog.New(slog.DiscardHandler), unitServe, func() { done <- run([]string{"serve", "-dir", dir, "-max", "2m"}, e) })
	ready := false
	for i := 0; i < 1000 && !ready; i++ {
		_, err := os.Stat(filepath.Join(dir, readyFile))
		ready = err == nil
		if !ready {
			select {
			case code := <-done:
				t.Fatalf("serve ended %d", code)
			default:
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !ready {
		t.Fatal("serve never got ready")
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// ports is the port of each case, as the scripts read it.
	ports := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(read(casesFile))), "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 4 {
			t.Fatalf("a line of the case table has %d fields: %q", len(f), l)
		}
		ports[f[0]] = f[3]
	}
	addr := ipHost + ":" + ports["before-install"]
	installed := x509.NewCertPool()
	if !installed.AppendCertsFromPEM(read("ctrlz-block-root.pem")) {
		t.Fatal("no root in the .pem")
	}
	mine := func(args ...string) string {
		t.Helper()
		c, buf := testEnv(runnerEnv())
		if code := run(args, c); code != exitOK {
			t.Fatalf("%v ended %d: %s", args, code, buf)
		}
		return strings.TrimSpace(buf.String())
	}
	check := func(id, host string, roots *x509.CertPool, want outcome) {
		t.Helper()
		since := mine("mark", "-dir", dir)
		visit(t, ipHost+":"+ports[id], host, roots)
		got := mine("record", "-dir", dir, "-client", "curl", "-version", "test", "-case", id, "-since", since, "-wait", "10s")
		if !strings.Contains(got, ": "+string(want)+": ") {
			t.Errorf("%s: want %s, got %s", id, want, got)
		}
	}
	for _, c := range cases() {
		roots := installed
		if c.phase == phaseBefore || c.phase == phaseRemoved {
			roots = x509.NewCertPool()
		}
		if c.phase != phaseNote {
			check(c.id, c.host, roots, c.want)
		}
	}
	// Nobody at the port: that is no refusal.
	since := mine("mark", "-dir", dir)
	got := mine("record", "-dir", dir, "-client", "curl", "-case", "before-install", "-since", since, "-exit", "7", "-log", "")
	if !strings.Contains(got, ": "+string(unreached)+": ") {
		t.Errorf("a client that never arrived: %s", got)
	}
	// A name the run has no certificate for is the server's failure and not the client's refusal.
	since = mine("mark", "-dir", dir)
	visit(t, addr, "other.test", installed)
	n, err := strconv.Atoi(since)
	if err != nil {
		t.Fatal(err)
	}
	var events []event
	for i := 0; i < 1000; i++ {
		all, err := readEvents(dir)
		if err != nil {
			t.Fatal(err)
		}
		events = all[n:]
		if len(events) >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if o, detail := classify("curl", "other.test", events, -1, ""); o != noPage {
		t.Errorf("a name with no certificate: %s, %s", o, detail)
	}
	if b := read(eventsFile); strings.Contains(string(b), "PRIVATE") {
		t.Error("a key in the events")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range entries {
		if strings.Contains(string(read(en.Name())), "PRIVATE KEY") {
			t.Errorf("%s holds a private key", en.Name())
		}
	}
	// The events file is open until serve ends, and a directory with an open file stays on Windows.
	if err := os.WriteFile(filepath.Join(dir, stopFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != exitOK {
		t.Errorf("serve ended %d: %s", code, out)
	}
	mine("clean", "-dir", dir)
}

// A client that drops one connection to a name and asks for the page on another has opened it. The events are written here
// as a browser's two connections would leave them, the second one after record has seen the first fail. Mutations: record
// settling on the first failed handshake of a client that still runs (the excluded and expired cases would then pass for a
// browser that showed the forged page); record waiting out its whole -wait after a failure.
func TestARequestAfterAFailedHandshakeStillOpensThePage(t *testing.T) {
	dir := t.TempDir()
	events := filepath.Join(dir, eventsFile)
	write := func(path, content string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(content); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, resultsFile), "")
	write(events, "hello\t"+panelHost+"\t\ntlserr\t"+panelHost+"\tEOF\n")
	record := func() string {
		t.Helper()
		e, out := testEnv(runnerEnv())
		if code := run([]string{"record", "-dir", dir, "-client", "chrome", "-case", "excluded-panel", "-since", "0", "-wait", "2m"}, e); code != exitOK {
			t.Fatalf("record ended %d: %s", code, out)
		}
		return out.String()
	}
	late := make(chan error, 1)
	safego.Go(slog.New(slog.DiscardHandler), unitServe, func() {
		time.Sleep(afterFailure / 3)
		f, err := os.OpenFile(events, os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			late <- err
			return
		}
		_, err = f.WriteString("hello\t" + panelHost + "\t\nget\t" + panelHost + "\t\n")
		late <- errors.Join(err, f.Close())
	})
	if got := record(); !strings.Contains(got, ": "+string(opened)+": ") {
		t.Errorf("a page asked for after a dropped connection: %s", got)
	}
	if err := <-late; err != nil {
		t.Fatal(err)
	}
	// With no request after it the failure is the verdict, long before the two minutes of -wait.
	if err := os.WriteFile(events, []byte("hello\t"+panelHost+"\t\ntlserr\t"+panelHost+"\tEOF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if got := record(); !strings.Contains(got, ": "+string(refused)+": ") {
		t.Errorf("a dropped connection and nothing after it: %s", got)
	}
	if d := time.Since(start); d < afterFailure || d > time.Minute {
		t.Errorf("record settled after %s", d)
	}
}
