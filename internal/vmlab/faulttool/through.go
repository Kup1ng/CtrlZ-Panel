package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// `through` is one question and then what each address of its answer does with a connection for the name, as a browser uses
// an answer (p6-ops 11.6.1, scenario nodesfirst). A node that answers a name with a location names its own proxy and, while
// the pair's link is good, its peer's: a tool that read the first address alone would never see the second one.
//
// Each row is ROUND<TAB>RCODE<TAB>ADDR<TAB>LISTED<TAB>PORT<TAB>RESULT<TAB>MS. LISTED is the place of the address in the
// answer, 0 for one that was only asked to be tried. PORT and RESULT are - for an address that is recorded and not tried. MS
// is the time from the answer to the result. The plan holds an Endpoint's server name, so it comes on standard input.

type throughPlan struct {
	CA string `json:"ca"` // the certificates of the zone's CA, PEM, for dot
	// Proto is how the name is asked: tcp (identified by Source), dot (identified by SNI), or empty to ask nothing and only
	// try the addresses of Connect, which is a connection with no grant.
	Proto  string `json:"proto"`
	Server string `json:"server"` // the address of the node asked
	SNI    string `json:"sni"`
	Source string `json:"source"` // the address the question and every connection are sent from
	Name   string `json:"name"`
	// Connect are addresses tried beside those of the answer.
	Connect []string `json:"connect"`
	// Listed tries every address of the answer too.
	Listed bool `json:"listed"`
	TLS    bool `json:"tls"`  // try port 443: the words of reach
	HTTP   bool `json:"http"` // try port 80: page, HTTPnnn, closed or timeout
	// Title is what the block page shows: a 403 that holds it is the word page.
	Title string `json:"title"`
	// LimitMS is how long a result that is not the wanted one (served, page) is tried again; 0 tries once.
	LimitMS int `json:"limit_ms"`
	// AgainMS asks the same name again that long after the first round, 0 once.
	AgainMS int `json:"again_ms"`
}

// The words of port 80 beside HTTPnnn.
const (
	pageShown = "page" // status 403 with the block page's title
	// Ctrl Z's own page in place of the tenant's: for the first hour after ctrlz-dns starts, a node shows it to every blocked
	// name, because a device may still hold the address of another tenant whose Grant the restart removed (p4b-proxy 4.1).
	pageDefault = "default"
	pageNone    = "-"
)

const (
	// throughTry bounds one connection, so that a limit of a few seconds holds more than one try.
	throughTry = 2 * time.Second
	// throughPause is between two tries of a result that was not the wanted one.
	throughPause = 200 * time.Millisecond
	throughAsk   = 4 * time.Second
	maxPage      = 64 << 10
)

func cmdThrough(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	if err := parse(flag.NewFlagSet("through", flag.ContinueOnError), args); err != nil {
		return err
	}
	var p throughPlan
	if err := json.NewDecoder(io.LimitReader(stdin, maxPlan)).Decode(&p); err != nil {
		return errors.New("the plan is not the JSON it should be")
	}
	return through(ctx, p, throughPorts, stdout)
}

// throughPorts are the ports of a node; the tests listen elsewhere.
func throughPorts(what string) string {
	switch what {
	case "tcp":
		return "53"
	case "dot":
		return "853"
	case "http":
		return "80"
	}
	return "443"
}

func (p throughPlan) check() error {
	switch {
	case p.Proto != "" && p.Proto != "tcp" && p.Proto != "dot":
		return errors.New("the plan asks over a protocol this tool does not speak")
	case p.Proto != "" && (p.Server == "" || p.Name == ""):
		return errors.New("the plan asks a question with no server or no name")
	case p.Proto == "dot" && (p.SNI == "" || p.CA == ""):
		return errors.New("the plan asks over DoT with no server name or no CA")
	case p.Proto == "" && len(p.Connect) == 0:
		return errors.New("the plan asks nothing and connects nowhere")
	case p.Name == "":
		return errors.New("the plan has no name to connect for")
	}
	return nil
}

func through(ctx context.Context, p throughPlan, port func(string) string, out io.Writer) error {
	if err := p.check(); err != nil {
		return err
	}
	rounds := 1
	if p.AgainMS > 0 && p.Proto != "" {
		rounds = 2
	}
	for round := 1; round <= rounds; round++ {
		if round > 1 {
			select {
			case <-time.After(time.Duration(p.AgainMS) * time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		rcode, listed := "-", []string(nil)
		if p.Proto != "" {
			rcode, listed = p.ask(ctx, port)
		}
		answered := time.Now()
		targets := slices.Clone(listed)
		for _, a := range p.Connect {
			if !slices.Contains(listed, a) {
				targets = append(targets, a)
			}
		}
		if len(targets) == 0 {
			targets = []string{"-"}
		}
		for _, addr := range targets {
			place := slices.Index(listed, addr) + 1
			tried := false
			// An address of the answer is tried when the plan says so, or when it is one of those to be tried anyway.
			try := addr != "-" && (place == 0 || p.Listed || slices.Contains(p.Connect, addr))
			write := func(portName, result string, took time.Duration) error {
				tried = true
				_, err := fmt.Fprintf(out, "%d\t%s\t%s\t%d\t%s\t%s\t%d\n", round, rcode, addr, place, portName, result, took.Milliseconds())
				return err
			}
			if try && p.TLS {
				result, took := p.until(ctx, answered, reachServed, func(ctx context.Context) string {
					return reach(ctx, reachPlan{Address: net.JoinHostPort(addr, port("tls")), Source: p.Source, SNI: p.Name}, throughTry)
				})
				if err := write("443", result, took); err != nil {
					return err
				}
			}
			if try && p.HTTP {
				result, took := p.until(ctx, answered, pageShown, func(ctx context.Context) string {
					return p.page(ctx, net.JoinHostPort(addr, port("http")))
				})
				if err := write("80", result, took); err != nil {
					return err
				}
			}
			if !tried {
				if err := write("-", pageNone, 0); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// until tries once, and again while the result is not the wanted one and the limit, counted from the answer, is not over.
// The time returned is that of the result.
func (p throughPlan) until(ctx context.Context, from time.Time, wanted string, try func(context.Context) string) (string, time.Duration) {
	limit := time.Duration(p.LimitMS) * time.Millisecond
	for {
		result := try(ctx)
		took := time.Since(from)
		// The default page is final too: the tenant's own one is an hour away.
		if result == wanted || result == pageDefault || took+throughPause >= limit || ctx.Err() != nil {
			return result, took
		}
		select {
		case <-time.After(throughPause):
		case <-ctx.Done():
		}
	}
}

// ask asks the name once and returns the rcode and every A record of the answer, in its order. A question with no answer is
// the rcode FAIL: its error can hold the server name and is never written.
func (p throughPlan) ask(ctx context.Context, port func(string) string) (string, []string) {
	ctx, cancel := context.WithTimeout(ctx, throughAsk)
	defer cancel()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(p.Name), dns.TypeA)
	c := &dns.Client{Net: "tcp", Dialer: dialer("tcp", p.Source), Timeout: throughAsk}
	if p.Proto == "dot" {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(p.CA)) {
			return "FAIL", nil
		}
		c.Net, c.TLSConfig = "tcp-tls", &tls.Config{ServerName: p.SNI, RootCAs: roots, NextProtos: []string{"dot"}, MinVersion: tls.VersionTLS12}
	}
	r, _, err := c.ExchangeContext(ctx, q, net.JoinHostPort(p.Server, port(p.Proto)))
	if err != nil {
		return "FAIL", nil
	}
	var addrs []string
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			addrs = append(addrs, a.A.String())
		}
	}
	return dns.RcodeToString[r.Rcode], addrs
}

// defaultTitles are the titles of the default block page in Persian and English, the same in both releases of the Node.
// A request with no Accept-Language, as this one, gets the Persian one.
func defaultTitles() []string {
	return []string{"این نشانی مسدود شده است", "This address is blocked"}
}

// page asks the front page of the name over plain HTTP at addr, as a browser that was given the address does.
func (p throughPlan) page(ctx context.Context, addr string) string {
	ctx, cancel := context.WithTimeout(ctx, throughTry)
	defer cancel()
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer("tcp", p.Source).DialContext(ctx, network, addr)
		}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+p.Name+"/", nil)
	if err != nil {
		return reachClosed
	}
	// A redirect is the answer to judge and not one to follow.
	res, err := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			return reachTimeout
		}
		return reachClosed
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxPage))
	if err == nil && res.StatusCode == http.StatusForbidden && p.Title != "" && strings.Contains(string(body), p.Title) {
		return pageShown
	}
	if err == nil && res.StatusCode == http.StatusForbidden && slices.ContainsFunc(defaultTitles(), func(title string) bool {
		return strings.Contains(string(body), "<title>"+title+"</title>")
	}) {
		return pageDefault
	}
	return "HTTP" + strconv.Itoa(res.StatusCode)
}
