package main

// The server of a run and the files it leaves for the scripts. It listens on 127.0.0.1 only, on one port for each chain it
// serves (pki.go), and it writes down one event for each greeting, each failed handshake and each request, which is what
// the cases are judged by (judge.go). It never writes a request line or a header.

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
)

// The files of a run, in its directory.
const (
	markerFile   = "ostrust.marker" // clean removes only a directory that holds it
	eventsFile   = "events.log"
	resultsFile  = "results.tsv"
	casesFile    = "cases.tsv"
	hostsFile    = "hosts"
	rulesFile    = "resolver-rules"
	prefsFile    = "user.js"
	rootNameFile = "root.cn"
	readyFile    = "ready" // written last
	stopFile     = "stop"  // made by whoever wants serve to end
)

// hostMark ends every line a run adds to the hosts file, so the scripts can take exactly those out again.
const hostMark = "# ostrust"

// page is the block page of the run.
const page = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Blocked</title></head><body><h1>ctrlz-ostrust-block-page</h1><p>This address is blocked.</p></body></html>`

type unit string

const unitServe unit = "ostrust_serve"

func (u unit) Valid() bool { return u == unitServe }

// recorder appends events. os.File allows concurrent writes, and each event is one write.
type recorder struct {
	w io.Writer
	// greeted is the server name each connection asked for, by its remote address: the server's error log names only that.
	greeted sync.Map
}

func (r *recorder) event(kind, name, detail string) {
	// A failed write loses an event, which makes its case fail: nothing to do here.
	_, _ = io.WriteString(r.w, kind+"\t"+oneLine(name)+"\t"+oneLine(detail)+"\n")
}

// oneLine keeps a value on its line of a tab-separated file.
func oneLine(s string) string {
	s = strings.Map(func(c rune) rune {
		if c < ' ' || c == 0x7f {
			return ' '
		}
		return c
	}, s)
	if len(s) > 300 {
		s = s[:300]
	}
	return strings.TrimSpace(s)
}

// Write takes the lines of the server's error log and keeps the failed handshakes, under the name the client asked for.
func (r *recorder) Write(p []byte) (int, error) {
	const prefix = "http: TLS handshake error from "
	line := strings.TrimSpace(string(p))
	if rest, ok := strings.CutPrefix(line, prefix); ok {
		addr, why, _ := strings.Cut(rest, ": ")
		name, _ := r.greeted.Load(addr)
		s, _ := name.(string)
		r.event("tlserr", s, why)
	}
	return len(p), nil
}

// newServer is the server of one listener: the main one serves the chain of the name each client asks for, every other one
// its own chain whatever it is asked.
func newServer(m material, via string, rec *recorder) *http.Server {
	// A client that visits an address sends no server name, so its events are filed under the address.
	asked := func(name string) string {
		if name == "" && (via == viaIP || via == viaCNIP) {
			return ipHost
		}
		return name
	}
	return &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			name := ""
			if req.TLS != nil {
				name = asked(req.TLS.ServerName)
			}
			rec.event("get", name, "")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			// Each check is a connection of its own.
			w.Header().Set("Connection", "close")
			_, _ = io.WriteString(w, page)
		}),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// A resumed session skips the certificate, which is the thing under test.
			SessionTicketsDisabled: true,
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				rec.greeted.Store(hello.Conn.RemoteAddr().String(), asked(hello.ServerName))
				rec.event("hello", asked(hello.ServerName), "")
				c, ok := m.other[via]
				if via == viaMain {
					c, ok = m.leaves[hello.ServerName]
				}
				if !ok {
					// The words must not read as a client refusing (serverSawRejection).
					return nil, errors.New("unknown name")
				}
				return c, nil
			},
		},
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       10 * time.Second,
		ErrorLog:          log.New(rec, "", 0),
	}
}

// resolverRules sends the names of a run to this machine and every other name nowhere, so a browser cannot leave it. The
// rule for every other name takes addresses too, so the address of the run is excluded from it.
func resolverRules() string {
	var b []string
	for _, h := range dnsNames() {
		b = append(b, "MAP "+h+" "+ipHost)
	}
	return strings.Join(append(b, "MAP * ~NOTFOUND", "EXCLUDE "+ipHost), ", ")
}

// dnsNames are the names of the cases without the address, which needs no line in a hosts file and no rule of its own.
func dnsNames() []string {
	return slices.DeleteFunc(hostNames(), func(h string) bool { return h == ipHost })
}

// firefoxPrefs keeps a fresh Firefox profile off the network: its own calls go to a dead port of this machine. Nothing here
// touches which certificates it trusts, which is what the case is about.
func firefoxPrefs() string {
	prefs := [][2]string{
		{"app.update.disabledForTesting", "true"},
		{"app.normandy.enabled", "false"},
		{"browser.shell.checkDefaultBrowser", "false"},
		{"browser.safebrowsing.malware.enabled", "false"},
		{"browser.safebrowsing.phishing.enabled", "false"},
		{"datareporting.policy.dataSubmissionEnabled", "false"},
		{"extensions.update.enabled", "false"},
		{"network.captive-portal-service.enabled", "false"},
		{"network.connectivity-service.enabled", "false"},
		{"network.trr.mode", "5"},
		{"services.settings.server", `"data:,"`},
		{"network.proxy.type", "1"},
		{"network.proxy.http", `"127.0.0.1"`},
		{"network.proxy.http_port", "9"},
		{"network.proxy.ssl", `"127.0.0.1"`},
		{"network.proxy.ssl_port", "9"},
		{"network.proxy.no_proxies_on", `"` + strings.Join(hostNames(), ", ") + `"`},
	}
	var b strings.Builder
	for _, p := range prefs {
		fmt.Fprintf(&b, "user_pref(%q, %s);\n", p[0], p[1])
	}
	return b.String()
}

// runFiles are the files a script reads, by name: what a user downloads and what the clients need to be run with. ports is
// the port of each listener.
func runFiles(m material, ports map[string]string) (map[string]string, error) {
	root, err := x509.ParseCertificate(m.rootDER)
	if err != nil {
		return nil, fmt.Errorf("root: %w", err)
	}
	var cs, hosts strings.Builder
	for _, c := range cases() {
		port, ok := ports[c.via]
		if !ok {
			return nil, fmt.Errorf("case %s: no listener %q", c.id, c.via)
		}
		fmt.Fprintf(&cs, "%s\t%s\t%s\t%s\n", c.id, c.phase, c.host, port)
	}
	for _, h := range dnsNames() {
		fmt.Fprintf(&hosts, "%s %s %s\n", ipHost, h, hostMark)
	}
	out := map[string]string{
		casesFile:    cs.String(),
		hostsFile:    hosts.String(),
		rulesFile:    resolverRules() + "\n",
		prefsFile:    firefoxPrefs(),
		rootNameFile: root.Subject.CommonName + "\n",
		resultsFile:  "",
	}
	for _, f := range m.files {
		out[f.Name] = string(f.Data)
	}
	return out, nil
}

func cmdServe(args []string, e env) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	dir := fs.String("dir", "", "a directory that does not exist yet")
	// Longer than the longest job of ostrust.yml, so that a slow run never loses its server halfway.
	life := fs.Duration("max", 45*time.Minute, "stop by itself after this long, should the script die")
	if err := parse(fs, args, e, dir); err != nil {
		return err
	}
	// Mkdir and not MkdirAll: a directory that is there is not this run's, and clean removes it whole.
	if err := os.Mkdir(*dir, 0o700); err != nil {
		return err
	}
	write := func(name, content string) error {
		return os.WriteFile(filepath.Join(*dir, name), []byte(content), 0o644)
	}
	if err := write(markerFile, "ostrust\n"); err != nil {
		return err
	}
	m, err := issue(e.now())
	if err != nil {
		return err
	}
	events, err := os.OpenFile(filepath.Join(*dir, eventsFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer events.Close()
	// One listener for each chain. All are open before the scripts read a port.
	vias := []string{viaMain}
	for via := range m.other {
		vias = append(vias, via)
	}
	done := make(chan error, len(vias))
	ports := map[string]string{}
	var servers []*http.Server
	closeAll := func() error {
		var errs []error
		for _, srv := range servers {
			errs = append(errs, srv.Close())
		}
		return errors.Join(errs...)
	}
	// A listener that fails ends the run: the others are closed with it.
	defer func() { _ = closeAll() }()
	logger := slog.New(slog.NewTextHandler(e.stderr, nil))
	for _, via := range vias {
		ln, err := net.Listen("tcp", ipHost+":0")
		if err != nil {
			return err
		}
		// The number alone: the lint of network keys takes the text of any address for a client's.
		addr, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			return errors.Join(errors.New("serve: the listener has no TCP address"), ln.Close())
		}
		ports[via] = strconv.Itoa(addr.Port)
		srv := newServer(m, via, &recorder{w: events})
		servers = append(servers, srv)
		safego.Go(logger, unitServe, func() { done <- srv.ServeTLS(ln, "", "") })
	}
	files, err := runFiles(m, ports)
	if err != nil {
		return err
	}
	for name, content := range files {
		if err := write(name, content); err != nil {
			return err
		}
	}
	if err := write(readyFile, "ready\n"); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "ostrust: serving the block page on %d ports of %s\n", len(servers), ipHost)
	end := time.After(*life)
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return fmt.Errorf("the server stopped: %w", err)
		case <-end:
			return closeAll()
		case <-tick.C:
			if _, err := os.ReadFile(filepath.Join(*dir, stopFile)); err == nil {
				return closeAll()
			}
		}
	}
}

// cmdClean removes a run's directory, and nothing that serve did not make.
func cmdClean(args []string, e env) error {
	fs := flag.NewFlagSet("clean", flag.ContinueOnError)
	dir := fs.String("dir", "", "the directory of a run")
	if err := parse(fs, args, e, dir); err != nil {
		return err
	}
	if _, err := os.ReadFile(filepath.Join(*dir, markerFile)); err != nil {
		return errors.New("clean: not the directory of a run, so nothing is removed")
	}
	return os.RemoveAll(*dir)
}
