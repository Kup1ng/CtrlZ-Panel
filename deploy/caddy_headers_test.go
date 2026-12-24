package deploy_test

// What the request header limits of the front door are worth, judged by the pinned Caddy with the committed
// Caddyfile (CONTAINERS-1, DOS-1). The overall limit is a setting of the Go server inside Caddy and the cookie limit a
// rule whose place among the handlers decides what it saves, so reading the file proves little: only the server says what
// it refuses, what it advertises, how many streams one connection gets and whether it waits for a body first.
//
// The attack it ends: HTTP/2 lets a client name a 4 KB cookie field once and repeat it for one byte each, Go joins
// the repeats into one new string per request, and the web handle keeps the request until its body has arrived. At
// the 1 MB limit that stood before, one connection held about a quarter of a gigabyte from under 1 MB of upload. The
// cookie field is the only one Go joins, so it has a limit of its own, answered with no body.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

const (
	// headerLimit is max_header_size 48KB of the Caddyfile (Caddy's KB is 1000 bytes). Go advertises the HTTP/2 header
	// list limit as that plus ten fields' worth of overhead.
	headerLimit   = 48_000
	headerListMax = headerLimit + 10*32
	// streamCeiling is what the memory of one connection is worked out with (Caddyfile comment). The pinned Caddy has no
	// setting for it, so a bump that raised Go's number would change that sum without a line of this repository changing.
	streamCeiling = 250
	// cookieLimit is the cookie_cap snippet of the Caddyfile: the longest Cookie field the edge passes on.
	cookieLimit = 16_000
	// crumb is one header field of the attack: it fits the 4096 byte HPACK table of a connection, so every repeat
	// after the first is one byte on the wire.
	crumbValue = 4000
)

// crumbCost is what one repeated field counts in the header list: name + value + 32.
func crumbCost(name string) int { return len(name) + len("a=") + crumbValue + 32 }

// The paths the fake upstream answers with a large file that does not compress to nothing: a page, a file of the build
// and an answer of the API (caddy_renders_test.go). The claim page is the edge's own file.
const (
	heldPage  = "/fa/held"
	heldFile  = "/_next/static/held.js"
	heldAPI   = "/api/held"
	claimPath = "/c/aaaaaaaaaaaaaaaaaaaaaaaaaa"
	claimHost = "verify.localhost"
	// heldSize is over what a connection with no window takes, also after compression: the text is random enough that
	// an encoder keeps most of it.
	heldSize = 300 << 10
)

// heldText is heldSize bytes of base64 of a hash chain: what a minified chunk is to an encoder, or worse.
func heldText() []byte {
	out := make([]byte, 0, heldSize+64)
	block := sha256.Sum256([]byte("ctrlz held answer"))
	for len(out) < heldSize {
		out = base64.StdEncoding.AppendEncode(out, block[:])
		block = sha256.Sum256(block[:])
	}
	return out[:heldSize]
}

// echoCaddyfile is the fake upstream: the web apps and both Go services in one Caddy, which answers with what arrived,
// so a test can tell that a long header reached the far side whole. Its own limit is far above the edge's. A held path
// is a real file, so that its answer has a Content-Length, as a chunk of the build does.
func echoCaddyfile() string {
	return `{
	admin off
	auto_https off
	servers {
		max_header_size 1MB
	}
}

:3000, :8080, :8081 {
	# A sign-in whose body never ends is not answered: it is read whole before the backend, which is not there, is dialled.
	handle /api/v1/auth/login {
		reverse_proxy 127.0.0.1:9 {
			request_buffers 64KB
		}
	}
	@held path ` + heldPage + ` ` + heldFile + ` ` + heldAPI + `
	handle @held {
		root * /srv
		rewrite * /held.js
		file_server
	}
	handle {
		respond "{http.request.method} {http.request.uri.path}|cookie={http.request.header.Cookie}|ticket={http.request.header.X-Ctrlz-Ticket}|stepup={http.request.header.X-Ctrlz-Step-Up}|tree={http.request.header.Next-Router-State-Tree}|" 200
	}
}
`
}

type edgeLab struct {
	name string
	addr string
}

// newEdgeLab starts the fake upstream under the four names the Caddyfile dials and the committed Caddyfile in front
// of it, as the Compose file mounts it. edgeFlags are more flags of `docker run` for the edge alone.
func newEdgeLab(t *testing.T, edgeFlags ...string) *edgeLab {
	t.Helper()
	return newEdgeLabOn(t, nil, edgeFlags...)
}

// newEdgeLabOn is newEdgeLab with more flags of `docker network create`: the address range of the network decides which
// source address the edge sees for what the test sends.
func newEdgeLabOn(t *testing.T, networkFlags []string, edgeFlags ...string) *edgeLab {
	t.Helper()
	if testing.Short() {
		t.Skip("-short: container tests skipped")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for this test (use -short to skip)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	l := &edgeLab{name: "ctrlz-hdr-test-" + suffix}
	network := "ctrlz-hdr-net-" + suffix
	run := func(args ...string) string {
		out, err := deploy.Docker(ctx, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	start := func(flags []string) {
		out, err := deploy.DockerRun(ctx, deploy.Image("CADDY_IMAGE"), flags).CombinedOutput()
		if err != nil {
			t.Fatalf("docker run: %v\n%s", err, out)
		}
	}
	run(append(append([]string{"network", "create"}, networkFlags...), network)...)
	t.Cleanup(func() {
		_ = deploy.Docker(context.Background(), "rm", "-f", l.name, l.name+"-up").Run()
		_ = deploy.Docker(context.Background(), "network", "rm", network).Run()
	})

	echo := filepath.Join(t.TempDir(), "Caddyfile")
	if err := os.WriteFile(echo, []byte(echoCaddyfile()), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := t.TempDir()
	if err := os.WriteFile(filepath.Join(srv, "held.js"), heldText(), 0o644); err != nil {
		t.Fatal(err)
	}
	start([]string{"-d", "--name", l.name + "-up", "--network", network,
		"--network-alias", "web-panel", "--network-alias", "web-admin", "--network-alias", "api", "--network-alias", "admin",
		"-v", echo + ":/etc/caddy/Caddyfile:ro", "-v", srv + ":/srv:ro"})

	caddyfile, err := filepath.Abs(filepath.Join("compose", "caddy", "Caddyfile"))
	if err != nil {
		t.Fatal(err)
	}
	start(append([]string{"-d", "--name", l.name, "--network", network,
		"-v", caddyfile + ":/etc/caddy/Caddyfile:ro", "-v", filepath.Join(filepath.Dir(caddyfile), "claim") + ":/etc/caddy/claim:ro",
		"-p", "127.0.0.1::443"}, edgeFlags...))
	// The edge's log says why it did not come up or why it refused; it holds no URI and no header (quiet_log).
	t.Cleanup(func() { // registered after the removal above, so it runs before it
		if t.Failed() {
			out, _ := deploy.Docker(context.Background(), "logs", "--tail", "60", l.name).CombinedOutput()
			t.Logf("edge log:\n%s", out)
		}
	})
	port := run("port", l.name, "443/tcp")
	l.addr = "127.0.0.1:" + port[strings.LastIndex(port, ":")+1:]

	// Ready means both sites answer through their proxies: certificates issued and the upstream listening. A test may give the admin
	// site another name.
	adminHost := "admin.localhost"
	for _, flag := range edgeFlags {
		if name, ok := strings.CutPrefix(flag, "CTRLZ_ADMIN_HOST="); ok {
			adminHost = name
		}
	}
	for _, host := range []string{"panel.localhost", adminHost} {
		client := l.client(t, host, false)
		testwait.UntilEvery(t, 90*time.Second, 500*time.Millisecond, "the edge to answer for "+host, func() bool {
			for _, path := range []string{"/api/v1/auth/config", "/fa/login"} {
				resp, err := client.Get("https://" + host + path)
				if err != nil {
					return false
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					return false
				}
			}
			return true
		})
	}
	return l
}

// client is an ordinary Go client for one site over one protocol: what a browser does, down to the cookie field being
// split into one HPACK field per cookie on HTTP/2.
func (l *edgeLab) client(t *testing.T, host string, h2 bool) *http.Client {
	t.Helper()
	protocols := new(http.Protocols)
	if h2 {
		protocols.SetHTTP2(true)
	} else {
		protocols.SetHTTP1(true)
	}
	transport := &http.Transport{
		Protocols:       protocols,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host}, // Caddy's own private CA
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, l.addr)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// rawH2 is one HTTP/2 connection written frame by frame. Go's client refuses to send a header list over the limit the
// server advertised, so the requests that the server must refuse cannot be made with it.
type rawH2 struct {
	conn     *tls.Conn
	framer   *http2.Framer
	block    bytes.Buffer
	encoder  *hpack.Encoder
	settings map[http2.SettingID]uint32
}

func dialRawH2(addr, host string, offer ...http2.Setting) (*rawH2, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr,
		&tls.Config{InsecureSkipVerify: true, ServerName: host, NextProtos: []string{"h2"}}) // Caddy's own private CA
	if err != nil {
		return nil, err
	}
	c := &rawH2{conn: conn, framer: http2.NewFramer(conn, conn), settings: map[http2.SettingID]uint32{}}
	c.encoder = hpack.NewEncoder(&c.block)
	c.framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if got := conn.ConnectionState().NegotiatedProtocol; got != "h2" {
		conn.Close()
		return nil, fmt.Errorf("negotiated %q, not h2", got)
	}
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		conn.Close()
		return nil, err
	}
	if err := c.framer.WriteSettings(offer...); err != nil {
		conn.Close()
		return nil, err
	}
	for {
		frame, err := c.framer.ReadFrame()
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("waiting for the server settings: %w", err)
		}
		if s, ok := frame.(*http2.SettingsFrame); ok && !s.IsAck() {
			_ = s.ForeachSetting(func(v http2.Setting) error { c.settings[v.ID] = v.Val; return nil })
			if err := c.framer.WriteSettingsAck(); err != nil {
				conn.Close()
				return nil, err
			}
			return c, nil
		}
	}
}

// request writes one header block on stream id and answers its size on the wire. endStream false leaves the body to
// come, which the attack never sends.
func (c *rawH2) request(id uint32, endStream bool, fields []hpack.HeaderField) (int, error) {
	c.block.Reset()
	for _, f := range fields {
		if err := c.encoder.WriteField(f); err != nil {
			return 0, err
		}
	}
	block := c.block.Bytes()
	const frameMax = 16384
	for first := true; first || len(block) > 0; first = false {
		n := min(len(block), frameMax)
		var err error
		if first {
			err = c.framer.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block[:n], EndStream: endStream, EndHeaders: n == len(block)})
		} else {
			err = c.framer.WriteContinuation(id, n == len(block), block[:n])
		}
		if err != nil {
			return 0, err
		}
		block = block[n:]
	}
	return c.block.Len(), nil
}

// status reads until the response headers of stream id.
func (c *rawH2) status(id uint32) (int, error) {
	for {
		frame, err := c.framer.ReadFrame()
		if err != nil {
			return 0, err
		}
		switch f := frame.(type) {
		case *http2.MetaHeadersFrame:
			if f.StreamID == id {
				return strconv.Atoi(f.PseudoValue("status"))
			}
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := c.framer.WriteSettingsAck(); err != nil {
					return 0, err
				}
			}
		case *http2.RSTStreamFrame:
			if f.StreamID == id {
				return 0, fmt.Errorf("the stream was reset with %v before an answer", f.ErrCode)
			}
		case *http2.GoAwayFrame:
			return 0, errors.New("the server closed the connection with " + f.ErrCode.String())
		}
	}
}

// crumbs is a request whose header field `name` is one value repeated: n x crumbCost(name) bytes of header list.
func crumbs(method, host, path, name string, n int, extra ...hpack.HeaderField) []hpack.HeaderField {
	fields := []hpack.HeaderField{
		{Name: ":method", Value: method}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: host}, {Name: ":path", Value: path},
	}
	fields = append(fields, extra...)
	for range n {
		fields = append(fields, hpack.HeaderField{Name: name, Value: "a=" + strings.Repeat("x", crumbValue)})
	}
	return fields
}

// manyFields is a request with `values` distinct empty header fields and a Trailer field of `names` distinct names, the
// shape whose memory follows the count and not the bytes. valuePad and namePad lengthen every name.
func manyFields(method, host, path string, values, valuePad, names, namePad int, extra ...hpack.HeaderField) []hpack.HeaderField {
	fields := []hpack.HeaderField{
		{Name: ":method", Value: method}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: host}, {Name: ":path", Value: path},
	}
	fields = append(fields, extra...)
	for i := range values {
		fields = append(fields, hpack.HeaderField{Name: fmt.Sprintf("x%03d%s", i, strings.Repeat("y", valuePad))})
	}
	if names > 0 {
		list := make([]string, names)
		for i := range list {
			list[i] = fmt.Sprintf("t%03d%s", i, strings.Repeat("y", namePad))
		}
		fields = append(fields, hpack.HeaderField{Name: "trailer", Value: strings.Join(list, ",")})
	}
	return fields
}

// send dials, sends one request and answers its status and its wire size.
func (l *edgeLab) send(t *testing.T, host string, endStream bool, fields []hpack.HeaderField) (status, wire int) {
	t.Helper()
	c, err := dialRawH2(l.addr, host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.conn.Close()
	wire, err = c.request(1, endStream, fields)
	if err != nil {
		t.Fatal(err)
	}
	status, err = c.status(1)
	if err != nil {
		t.Fatalf("no answer to a request of %d bytes on the wire: %v. An edge that accepted it holds it for the body and answers nothing here.", wire, err)
	}
	return status, wire
}

// TestCaddyHeaderLimit runs the pinned Caddy with the committed Caddyfile. Mutations it catches: max_header_size
// raised (the 12-field request is accepted), lowered to 32KB or removed, which is Caddy's 16 KiB (the advertised
// limit, the 11-field request and the 40,000 character tree fail), a Caddy bump that gives a connection more streams,
// the cookie limit removed, changed or counted in characters, a handle that stopped importing it (its request is answered
// by the upstream, or held for its body), and a Caddy bump whose Go does not limit the number of header values or of
// Trailer names, on which the memory of a request depends.
func TestCaddyHeaderLimit(t *testing.T) {
	l := newEdgeLab(t)
	const panel, admin = "panel.localhost", "admin.localhost"

	t.Run("one connection is offered 48KB of headers and 250 streams", func(t *testing.T) {
		c, err := dialRawH2(l.addr, panel)
		if err != nil {
			t.Fatal(err)
		}
		defer c.conn.Close()
		if got := c.settings[http2.SettingMaxHeaderListSize]; got != headerListMax {
			t.Errorf("SETTINGS_MAX_HEADER_LIST_SIZE is %d, want %d", got, headerListMax)
		}
		streams, ok := c.settings[http2.SettingMaxConcurrentStreams]
		if !ok || streams == 0 || streams > streamCeiling {
			t.Errorf("SETTINGS_MAX_CONCURRENT_STREAMS is %d (sent: %v), want at most %d: work out the memory of a connection again (Caddyfile)", streams, ok, streamCeiling)
		}
	})

	t.Run("repeated fields under the header limit pass", func(t *testing.T) {
		const n = 11
		if n*crumbCost("x-crumb") >= headerListMax-1000 {
			t.Fatalf("%d fields are %d bytes, too close to the limit of %d for this case", n, n*crumbCost("x-crumb"), headerListMax)
		}
		status, wire := l.send(t, panel, true, crumbs("GET", panel, "/api/v1/auth/config", "x-crumb", n))
		if status != http.StatusOK {
			t.Errorf("status %d for %d bytes of header list, want 200", status, n*crumbCost("x-crumb"))
		}
		// The point of the attack, and so of this test: the repeats cost a byte each.
		if wire > crumbValue+1000 {
			t.Errorf("the block is %d bytes on the wire: the fields were not repeated by index, so this test does not send what an attacker sends", wire)
		}
	})

	t.Run("one repeated field more than the header limit holds is refused", func(t *testing.T) {
		const n = 12
		if n*crumbCost("x-crumb") <= headerListMax {
			t.Fatalf("%d fields are %d bytes, not over the limit of %d", n, n*crumbCost("x-crumb"), headerListMax)
		}
		if status, _ := l.send(t, panel, true, crumbs("GET", panel, "/api/v1/auth/config", "x-crumb", n)); status != http.StatusRequestHeaderFieldsTooLarge {
			t.Errorf("status %d for %d bytes of header list, want 431", status, n*crumbCost("x-crumb"))
		}
	})

	t.Run("the attack shape is answered at once and not held for its body", func(t *testing.T) {
		status, wire := l.send(t, panel, false, crumbs("POST", panel, "/fa/login", "cookie", 40, hpack.HeaderField{Name: "content-length", Value: "9999"}))
		if status != http.StatusRequestHeaderFieldsTooLarge {
			t.Errorf("status %d for a %d byte block that decodes to %d bytes, want 431", status, wire, 40*crumbCost("cookie"))
		}
	})

	// The memory of a connection is worked out from these two counts (the Caddyfile at max_header_size). They belong to
	// the Go inside the pinned image and not to a line of this repository: without them a request holds as many as 48 KB
	// can name, several times as much. A trailer name counts against its own budget, so both are asked apart.
	t.Run("a request takes no more than 500 header values and 500 trailer names", func(t *testing.T) {
		accept := hpack.HeaderField{Name: "accept", Value: "text/html"}
		for _, c := range []struct {
			name          string
			values, names int
			want          int
		}{
			{"450 headers and 480 trailer names pass", 450, 480, http.StatusOK},
			{"520 headers are refused", 520, 0, http.StatusRequestHeaderFieldsTooLarge},
			{"520 trailer names are refused", 0, 520, http.StatusRequestHeaderFieldsTooLarge},
		} {
			t.Run(c.name, func(t *testing.T) {
				// The claim page: no upstream of this lab with limits of its own is behind it.
				if status, _ := l.send(t, claimHost, true, manyFields("GET", claimHost, claimPath, c.values, 0, c.names, 0, accept)); status != c.want {
					t.Errorf("status %d, want %d", status, c.want)
				}
			})
		}
	})

	// A header may hold any byte above 0x7F, and a limit that counts characters takes four of them as one: these crumbs
	// are 5,000 characters and 20,000 bytes.
	t.Run("the cookie limit counts bytes and not characters", func(t *testing.T) {
		const n = 5
		value := "a=" + strings.Repeat("\U00010348", 1000)
		if size, runes := n*len(value), n*len([]rune(value))+2*n; size <= cookieLimit || runes >= cookieLimit || n*(len("cookie")+len(value)+32) >= headerListMax-1000 {
			t.Fatalf("%d crumbs are %d bytes and %d characters: not between the limits", n, size, runes)
		}
		fields := manyFields("GET", panel, "/fa/login", 0, 0, 0, 0)
		for range n {
			fields = append(fields, hpack.HeaderField{Name: "cookie", Value: value})
		}
		if status, _ := l.send(t, panel, true, fields); status != http.StatusRequestHeaderFieldsTooLarge {
			t.Errorf("status %d for a cookie of %d bytes, want 431", status, n*len(value))
		}
	})

	// Under the header limit, so only the cookie limit answers these. Every handle that waits for a body or writes one.
	t.Run("a cookie over its limit is answered at once by every handle", func(t *testing.T) {
		const n = 11
		if n*crumbCost("cookie") >= headerListMax-1000 || n*crumbValue <= cookieLimit {
			t.Fatalf("%d crumbs are not between the two limits", n)
		}
		length := hpack.HeaderField{Name: "content-length", Value: "100"}
		for _, c := range []struct {
			name, method, host, path string
			body                     bool
		}{
			{"the panel's pages", "POST", panel, "/fa/login", true},
			{"the panel's API", "POST", panel, "/api/v1/auth/login", true},
			{"the Apple profile link", "POST", panel, "/p/aaaa", true},
			{"the admin's pages", "POST", admin, "/fa/login", true},
			{"the admin's API", "POST", admin, "/api/v1/auth/login", true},
			{"the claim press", "POST", claimHost, "/api/v1/public/claim-link", true},
			{"the claim command text", "GET", claimHost, claimPath, false},
			{"the claim page", "GET", claimHost, claimPath, false},
		} {
			t.Run(c.name, func(t *testing.T) {
				var extra []hpack.HeaderField
				if c.body {
					extra = append(extra, length)
				}
				if c.name == "the claim page" {
					extra = append(extra, hpack.HeaderField{Name: "accept", Value: "text/html"})
				}
				if status, _ := l.send(t, c.host, !c.body, crumbs(c.method, c.host, c.path, "cookie", n, extra...)); status != http.StatusRequestHeaderFieldsTooLarge {
					t.Errorf("status %d, want 431", status)
				}
			})
		}
	})

	// The edge of the limit, and what the answer looks like: the headers spec expects the hardening headers on the 431
	// of a 20 KB cookie (gate-r19-2).
	for _, proto := range []struct {
		name string
		h2   bool
	}{{"HTTP/2", true}, {"HTTP/1.1", false}} {
		t.Run("a cookie of exactly the limit passes and one byte more does not over "+proto.name, func(t *testing.T) {
			client := l.client(t, panel, proto.h2)
			fits := "a=" + strings.Repeat("x", cookieLimit-2)
			resp, body := doProduct(t, client, "GET", panel, "/fa/login", map[string]string{"Cookie": fits}, 0)
			if resp.StatusCode != http.StatusOK || !strings.Contains(body, "cookie="+fits+"|") {
				t.Errorf("a cookie of %d bytes: status %d, want 200 with the cookie whole at the upstream", len(fits), resp.StatusCode)
			}
			resp, body = doProduct(t, client, "GET", panel, "/fa/login", map[string]string{"Cookie": fits + "x"}, 0)
			if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge || body != "" {
				t.Errorf("one byte more: status %d and %d bytes, want an empty 431", resp.StatusCode, len(body))
			}
			for name, want := range map[string]string{
				"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
				"Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
			} {
				if got := resp.Header.Get(name); got != want {
					t.Errorf("%s of the 431 is %q, want %q", name, got, want)
				}
			}
		})
	}

	t.Run("one long header over HTTP/1.1 is refused", func(t *testing.T) {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", l.addr,
			&tls.Config{InsecureSkipVerify: true, ServerName: panel, NextProtos: []string{"http/1.1"}}) // Caddy's own private CA
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
			t.Fatal(err)
		}
		// Over the 52,096 bytes Go reads for a head at this limit. The server may answer and close before the whole
		// request is written, so a write error is not the verdict: the status line is.
		_, _ = io.WriteString(conn, "GET /fa/login HTTP/1.1\r\nHost: panel.localhost\r\nX-Long: a="+strings.Repeat("x", 60_000)+"\r\n\r\n")
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatalf("no status line: %v", err)
		}
		if !strings.HasPrefix(line, "HTTP/1.1 431 ") {
			t.Errorf("status line %q, want 431", strings.TrimSpace(line))
		}
	})

	for _, proto := range []struct {
		name string
		h2   bool
	}{{"HTTP/2", true}, {"HTTP/1.1", false}} {
		t.Run("every request the product sends passes over "+proto.name, func(t *testing.T) {
			productRequests(t, l, proto.h2)
		})
	}
}

// productRequests sends the largest requests the product makes, with the headers a browser adds.
func productRequests(t *testing.T, l *edgeLab, h2 bool) {
	const panel, admin = "panel.localhost", "admin.localhost"
	// Generous: the real tokens are shorter, and a person has no other cookies on these hosts.
	panelCookies := "__Host-ctrlz_session=" + strings.Repeat("s", 512) + "; __Host-ctrlz_refresh=" + strings.Repeat("r", 512) +
		"; __Host-ctrlz_device=" + strings.Repeat("d", 512) + "; ctrlz_theme=dark"
	adminCookies := "__Host-ctrlz_admin=" + strings.Repeat("s", 512) + "; __Host-ctrlz_admin_device=" + strings.Repeat("d", 512)
	stepUp := strings.Repeat("u", 43)   // X-Ctrlz-Step-Up, fixed at 43 by the spec
	ticket := strings.Repeat("t", 4096) // X-Ctrlz-Ticket at its maxLength: the passkey ceremonies send it
	// The largest router state tree the web rules let through, in the shape they ask for.
	const treeMax = 40_000
	tree := "%5B" + strings.Repeat("a", treeMax-len("%5B%5D")) + "%5D"

	type request struct {
		name, method, host, path string
		header                   map[string]string
		body                     int
		// want are parts of the echo of the upstream, which prove the headers arrived whole.
		want []string
	}
	for _, c := range []request{
		{name: "a passkey sign-in (WebAuthn)", method: "POST", host: panel, path: "/api/v1/auth/passkey/login/finish",
			header: map[string]string{"Content-Type": "application/json", "Cookie": panelCookies, "X-Ctrlz-Ticket": ticket}, body: 60_000,
			want: []string{"cookie=" + panelCookies + "|", "ticket=" + ticket + "|"}},
		{name: "a passkey registration with a step-up token (WebAuthn)", method: "POST", host: panel, path: "/api/v1/account/passkeys/finish",
			header: map[string]string{"Content-Type": "application/json", "Cookie": panelCookies, "X-Ctrlz-Ticket": ticket, "X-Ctrlz-Step-Up": stepUp}, body: 60_000,
			want: []string{"cookie=" + panelCookies + "|", "ticket=" + ticket + "|", "stepup=" + stepUp + "|"}},
		// The route takes a chunk of 1 MiB; its headers are what matters here, and a body this size the fake upstream can
		// discard without closing the connection.
		{name: "an admin upload chunk", method: "PUT", host: admin, path: "/api/v1/bundle-uploads/00000000-0000-4000-8000-000000000000/chunks/0",
			header: map[string]string{"Content-Type": "application/octet-stream", "Cookie": adminCookies, "X-Ctrlz-Step-Up": stepUp}, body: 64 << 10,
			want: []string{"cookie=" + adminCookies + "|", "stepup=" + stepUp + "|"}},
		{name: "the longest navigation: a 40,000 character router state tree", method: "GET", host: panel, path: "/fa/login?_rsc=1a2b3",
			header: map[string]string{"Cookie": panelCookies, "Rsc": "1", "Next-Router-State-Tree": tree, "Next-Url": "/fa/profiles"},
			want:   []string{"cookie=" + panelCookies + "|", "tree=" + tree + "|"}},
		// Node behind the edge is who refuses this one (headers spec, gate-r19-2), so the edge must pass it on.
		{name: "a 20 KB header that is no cookie, which Node refuses and not the edge", method: "GET", host: panel, path: "/fa/login",
			header: map[string]string{"X-Ctrlz-Ticket": strings.Repeat("x", 20_000)},
			want:   []string{"ticket=" + strings.Repeat("x", 20_000) + "|"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			resp, body := doProduct(t, l.client(t, c.host, h2), c.method, c.host, c.path, c.header, c.body)
			if resp.StatusCode != http.StatusOK || (resp.ProtoMajor == 2) != h2 {
				t.Fatalf("status %d over %s, want 200", resp.StatusCode, resp.Proto)
			}
			for _, want := range c.want {
				if !strings.Contains(body, want) {
					t.Errorf("the upstream did not get %.60s... (%d characters) whole", want, len(want))
				}
			}
		})
	}

	// One character more than the web rules allow: their own 404 with the headers, not the server's bare 431 (the
	// request of headersSpec.ts, gate-r4-11).
	t.Run("a tree over 40,000 characters is the web rules' 404 and not a 431", func(t *testing.T) {
		resp, _ := doProduct(t, l.client(t, panel, h2), "GET", panel, "/fa/login",
			map[string]string{"Rsc": "1", "Next-Router-State-Tree": "%5B" + strings.Repeat("a", treeMax+1)}, 0)
		if resp.StatusCode != http.StatusNotFound || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("status %d, nosniff %q; want Caddy's 404 with the hardening headers", resp.StatusCode, resp.Header.Get("X-Content-Type-Options"))
		}
	})
}

// doProduct sends one request with the headers a browser adds to any of them.
func doProduct(t *testing.T, client *http.Client, method, host, path string, header map[string]string, size int) (*http.Response, string) {
	t.Helper()
	var reader io.Reader
	if size > 0 {
		reader = strings.NewReader(strings.Repeat("b", size))
	}
	req, err := http.NewRequest(method, "https://"+host+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"User-Agent":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
		"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
		"Accept-Language": "fa-IR,fa;q=0.9,en-US;q=0.8,en;q=0.7",
		"Origin":          "https://" + host,
		"Referer":         "https://" + host + "/fa/profiles",
		"Sec-Ch-Ua":       `"Chromium";v="141", "Google Chrome";v="141", "Not?A_Brand";v="8"`,
		"Sec-Fetch-Site":  "same-origin",
		"Sec-Fetch-Mode":  "cors",
		"Sec-Fetch-Dest":  "empty",
	} {
		req.Header.Set(name, value)
	}
	for name, value := range header {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}
