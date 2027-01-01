package deploy_test

// What the limits in front of the web containers do, judged by the pinned Caddy with the committed Caddyfile
// (DOS-4). Each app is one Node process that renders every page, for visitors with no account too, so the edge takes
// only so many requests at once for it and answers 503 to the next. Reading the file proves little of that: how
// Caddy counts (per dial address, until the answer is taken) and whether Docker resolves the rooted name of the
// file count are decided by the real ones.
//
// A request is kept in flight here by a client that grants no flow control window: Caddy sends the head of the
// answer, cannot send the body, and so has not finished the request. It asks for a compressed answer, as a browser and
// an attacker do: what Caddy would compress it would take in whole and hold in an encoder.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	// The two counts of the Caddyfile, for each of the two apps.
	pageLimit = 20
	fileLimit = 128
	// Under the 250 streams of a connection (streamCeiling).
	heldPerConn = 200
	// What a visitor reads when a count is full, in both languages.
	busyEnglish = "The server is busy. Reload the page in a few seconds."
	busyPersian = "سرور شلوغ است."
)

// tryHold puts n requests in flight for one path and answers whether every one of them was answered 200. When they
// were, release ends them; when not, they are already ended.
func (l *edgeLab) tryHold(t *testing.T, host, path string, n int) (release func(), ok bool) {
	t.Helper()
	var conns []*rawH2
	release = func() {
		for _, c := range conns {
			_ = c.conn.Close()
		}
	}
	for left := n; left > 0; left -= heldPerConn {
		c, err := dialRawH2(l.addr, host, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
		if err != nil {
			release()
			t.Fatal(err)
		}
		conns = append(conns, c)
		count := min(left, heldPerConn)
		for i := range count {
			fields := []hpack.HeaderField{
				{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
				{Name: ":authority", Value: host}, {Name: ":path", Value: path},
				{Name: "accept-encoding", Value: "gzip, deflate, br, zstd"},
			}
			if _, err := c.request(uint32(2*i+1), true, fields); err != nil {
				release()
				t.Fatal(err)
			}
		}
		statuses, err := c.heads(count)
		if err != nil {
			release()
			t.Fatalf("after %d of %d answer heads for %s: %v", len(statuses), count, path, err)
		}
		for _, status := range statuses {
			if status != "200" {
				release()
				return release, false
			}
		}
	}
	return release, true
}

// hold is tryHold that waits for the places to be free: the ones of the case before are given back a moment after
// its connection closes. A count lower than the test expects never gets there.
func (l *edgeLab) hold(t *testing.T, host, path string, n int) (release func()) {
	t.Helper()
	testwait.UntilEvery(t, 30*time.Second, 500*time.Millisecond, "room for the requests to hold on "+host, func() bool {
		r, ok := l.tryHold(t, host, path, n)
		release = r
		return ok
	})
	return release
}

// heads reads until n answers have started and returns their statuses. The bodies never come: there is no window.
func (c *rawH2) heads(n int) ([]string, error) {
	var statuses []string
	for len(statuses) < n {
		frame, err := c.framer.ReadFrame()
		if err != nil {
			return statuses, err
		}
		switch f := frame.(type) {
		case *http2.MetaHeadersFrame:
			statuses = append(statuses, f.PseudoValue("status"))
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := c.framer.WriteSettingsAck(); err != nil {
					return statuses, err
				}
			}
		case *http2.RSTStreamFrame:
			return statuses, http2.StreamError{StreamID: f.StreamID, Code: f.ErrCode}
		case *http2.GoAwayFrame:
			return statuses, http2.ConnectionError(f.ErrCode)
		}
	}
	return statuses, nil
}

// TestCaddyRenderLimit runs the pinned Caddy with the committed Caddyfile. Mutations it catches: a count removed,
// raised or lowered; the files dialled under the name the pages use (one count for both); the file matcher written as
// a path matcher (which ignores case); a count on the API; the busy answer of handle_errors gone; request_buffers
// removed from the page proxy; the line of the host's GET / removed (the host tool's end test is then refused by a full
// count) or widened to a POST or another path; a passive health check that turns one failed dial into a run of 503s; and
// an `encode` line anywhere in the file.
func TestCaddyRenderLimit(t *testing.T) {
	l := newEdgeLab(t)
	const panel, admin = "panel.localhost", "admin.localhost"

	do := func(t *testing.T, method, host, path string, size int) (*http.Response, string) {
		t.Helper()
		return doProduct(t, l.client(t, host, true), method, host, path, nil, size)
	}
	served := func(t *testing.T, host string, paths ...string) {
		t.Helper()
		for _, path := range paths {
			if resp, _ := do(t, "GET", host, path, 0); resp.StatusCode != http.StatusOK {
				t.Errorf("GET %s%s: status %d, want 200", host, path, resp.StatusCode)
			}
		}
	}
	refused := func(t *testing.T, method, host, path string, size int) {
		t.Helper()
		if resp, _ := do(t, method, host, path, size); resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("%s %s%s: status %d, want 503", method, host, path, resp.StatusCode)
		}
	}
	backAgain := func(t *testing.T, host, path string) {
		t.Helper()
		testwait.UntilEvery(t, 30*time.Second, 500*time.Millisecond, "the places to be given back for "+host+path, func() bool {
			resp, _ := do(t, "GET", host, path, 0)
			return resp.StatusCode == http.StatusOK
		})
	}

	// GET / of each host over HTTP/1.1 is how the host tool sees the apps alive after an upgrade, a rollback or a restore
	// (internal/hostops/health.go, LocalHTTPSGet), and it takes any status from 500 up as a failure. This test asks as the
	// tool does, from the host through a published port, so the edge sees a bridge address: the real Docker decides that.
	rootAnswers := func(t *testing.T, host string) {
		t.Helper()
		client := l.client(t, host, false)
		for _, c := range []struct{ method, path string }{{"GET", "/"}, {"HEAD", "/"}, {"GET", "/?x=1"}} {
			if resp, _ := doProduct(t, client, c.method, host, c.path, nil, 0); resp.StatusCode != http.StatusOK {
				t.Errorf("%s %s%s with the page count full: status %d, want 200", c.method, host, c.path, resp.StatusCode)
			}
		}
	}

	t.Run("the panel takes twenty pages at once and answers the next one at once", func(t *testing.T) {
		most := l.hold(t, panel, heldPage, pageLimit-1)
		defer most()
		served(t, panel, "/fa/login")
		last := l.hold(t, panel, heldPage, 1)
		defer last()

		// What a visitor sees. The client has a 30 s limit of its own, so a request that queued inside Caddy fails.
		resp, body := do(t, "GET", panel, "/fa/login", 0)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status %d with %d pages in flight, want 503", resp.StatusCode, pageLimit)
		}
		for name, want := range map[string]string{
			"Retry-After": "5", "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store",
			"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
			"Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
		} {
			if got := resp.Header.Get(name); got != want {
				t.Errorf("%s of the busy answer is %q, want %q", name, got, want)
			}
		}
		if !strings.Contains(body, busyEnglish) || !strings.Contains(body, busyPersian) {
			t.Errorf("the busy answer reads %q", body)
		}

		refused(t, "POST", panel, "/fa/login", 100)
		// Next is case sensitive: this is a page to it, so it is counted as one.
		refused(t, "GET", panel, "/_NEXT/static/a.js", 0)
		// The line with no count is GET / and HEAD / alone.
		rootAnswers(t, panel)
		refused(t, "POST", panel, "/", 100)
		refused(t, "GET", panel, "//", 0)
		// Everything with a count of its own, or none, goes on.
		served(t, panel, "/_next/static/chunks/a.js", "/logo.png", "/icon.png", "/api/v1/auth/config")
		served(t, admin, "/fa/login")

		last()
		most()
		backAgain(t, panel, "/fa/login")
	})

	t.Run("the admin has a count of its own", func(t *testing.T) {
		release := l.hold(t, admin, heldPage, pageLimit)
		defer release()
		refused(t, "GET", admin, "/fa/login", 0)
		rootAnswers(t, admin)
		served(t, panel, "/fa/login")
		served(t, admin, "/api/v1/auth/config")
		release()
		backAgain(t, admin, "/fa/login")
	})

	// Also the proof that Docker answers the rooted name "web-panel.": no file is served if it does not.
	t.Run("files are counted apart from pages", func(t *testing.T) {
		release := l.hold(t, panel, heldFile, fileLimit)
		defer release()
		refused(t, "GET", panel, "/_next/static/chunks/a.js", 0)
		refused(t, "GET", panel, "/logo.png", 0)
		served(t, panel, "/fa/login")
		release()
		backAgain(t, panel, "/logo.png")
	})

	// A slow upload must not take a place: with it, a few trickling POSTs would refuse every visitor.
	t.Run("a POST whose body has not arrived takes no place", func(t *testing.T) {
		c, err := dialRawH2(l.addr, panel, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer c.conn.Close()
		for i := range pageLimit + 5 {
			fields := []hpack.HeaderField{
				{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"},
				{Name: ":authority", Value: panel}, {Name: ":path", Value: heldPage},
				{Name: "content-length", Value: "9999"},
			}
			if _, err := c.request(uint32(2*i+1), false, fields); err != nil {
				t.Fatal(err)
			}
		}
		client := l.client(t, panel, true)
		if testwait.Holds(3*time.Second, 200*time.Millisecond, func() bool {
			resp, err := client.Get("https://" + panel + "/fa/login")
			if err != nil {
				return true
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return resp.StatusCode != http.StatusOK
		}) {
			t.Errorf("a page was not served with %d unfinished POSTs open", pageLimit+5)
		}
	})

	// Next compresses its own answers; Caddy passes on what it gets. The upstream here compresses nothing, so an encoding
	// on an answer is the edge's.
	t.Run("the edge compresses no answer", func(t *testing.T) {
		page, err := os.ReadFile(filepath.Join("compose", "caddy", "claim", "index.html"))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			host, path string
			size       int
		}{
			{panel, heldPage, heldSize}, {panel, heldFile, heldSize}, {panel, heldAPI, heldSize},
			{admin, heldPage, heldSize}, {admin, heldFile, heldSize}, {admin, heldAPI, heldSize},
			{claimHost, claimPath, len(page)},
		} {
			for _, accept := range []string{"zstd", "gzip", "gzip, deflate, br, zstd"} {
				resp, body := doProduct(t, l.client(t, c.host, true), "GET", c.host, c.path, map[string]string{"Accept-Encoding": accept}, 0)
				if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" || len(body) != c.size {
					t.Errorf("GET %s%s accepting %s: status %d, encoding %q and %d bytes, want 200, none and %d",
						c.host, c.path, accept, resp.StatusCode, resp.Header.Get("Content-Encoding"), len(body), c.size)
				}
			}
		}
	})

	// The last case: it takes the upstream away. A count must not change what a restarting web container looks like.
	t.Run("a stopped web container is a gateway error each time and not the busy 503", func(t *testing.T) {
		if out, err := deploy.Docker(t.Context(), "stop", "-t", "1", l.name+"-up").CombinedOutput(); err != nil {
			t.Fatalf("docker stop: %v\n%s", err, out)
		}
		for _, path := range []string{"/fa/login", "/fa/login", "/logo.png", "/logo.png"} {
			resp, body := do(t, "GET", panel, path, 0)
			// 502, or 504 where Docker's resolver still answers the name of the stopped container.
			if (resp.StatusCode != http.StatusBadGateway && resp.StatusCode != http.StatusGatewayTimeout) || body != "" {
				t.Errorf("GET %s with the upstream stopped: status %d and %d bytes, want an empty 502 or 504", path, resp.StatusCode, len(body))
			}
		}
	})
}

// TestCaddyCountsTheRootOfAPublicSource puts the edge on a network of a documentation range, which is in no private
// range, so what the test sends arrives as a visitor's would. GET / of such a source is a page: Next's redirect there
// has a body, a client that reads nothing holds it, and on a line with no count its requests would reach the renderer
// with no bound. Mutation caught: `remote_ip private_ranges` gone from the line of the host's GET /.
func TestCaddyCountsTheRootOfAPublicSource(t *testing.T) {
	// TEST-NET-2 (RFC 5737). One such network at a time: no other test of this package takes a fixed range.
	l := newEdgeLabOn(t, []string{"--subnet", "198.51.100.0/24"})
	const panel, admin = "panel.localhost", "admin.localhost"
	for _, host := range []string{panel, admin} {
		status := func(method string) int {
			t.Helper()
			resp, _ := doProduct(t, l.client(t, host, true), method, host, "/", nil, 0)
			return resp.StatusCode
		}
		if got := status("GET"); got != http.StatusOK {
			t.Fatalf("GET %s/ with room: status %d, want 200", host, got)
		}
		release := l.hold(t, host, heldPage, pageLimit)
		for _, method := range []string{"GET", "HEAD"} {
			if got := status(method); got != http.StatusServiceUnavailable {
				t.Errorf("%s %s/ from a public source with the page count full: status %d, want 503", method, host, got)
			}
		}
		release()
	}
}

// TestComposeGivesCaddyItsMemoryWithAnOldEnvFile asks the real Compose what Caddy gets. A host's env file is written
// once, at install, and neither an upgrade nor a restore rewrites its sizes, so a file from before this release still
// says MEM_CADDY=128m (small) or 256m (standard), and 128m is under what one connection holds (PEDGE C3-1). Mutations
// caught: the caddy service reading MEM_CADDY again (the old small file then gives 128 MiB), a default under 256m, and
// a profile that sets another name than the one the service reads (standard then gets the default).
func TestComposeGivesCaddyItsMemoryWithAnOldEnvFile(t *testing.T) {
	if testing.Short() {
		t.Skip("-short: needs Docker Compose")
	}
	read := func(path ...string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(append([]string{"compose"}, path...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	compose, err := filepath.Abs(filepath.Join("compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	// The one value Compose requires that .env.example does not carry.
	base := read(".env.example") + "\nCTRLZ_WORKER_DNS1=192.0.2.53\n"
	dir := t.TempDir()
	for _, c := range []struct {
		name, env string
		mib       int64
	}{
		{"old-small", base + "CTRLZ_PROFILE=small\nMEM_CADDY=128m\n", 256},
		{"old-standard", base + "CTRLZ_PROFILE=standard\nMEM_CADDY=256m\n", 256},
		{"new-small", base + read("profiles", "small.env"), 256},
		{"new-standard", base + read("profiles", "standard.env"), 512},
	} {
		envFile := filepath.Join(dir, c.name+".env")
		if err := os.WriteFile(envFile, []byte(c.env), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		out, err := deploy.Docker(ctx, "compose", "config", "--format", "json").WithCompose(compose, envFile).Output()
		cancel()
		if err != nil {
			t.Fatalf("%s: docker compose config: %v", c.name, err)
		}
		// Compose writes a size as a quoted number of bytes; a bare number is read the same way.
		var config struct {
			Services map[string]struct {
				MemLimit json.RawMessage `json:"mem_limit"`
			} `json:"services"`
		}
		if err := json.Unmarshal(out, &config); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		limit, err := strconv.ParseInt(strings.Trim(string(config.Services["caddy"].MemLimit), `"`), 10, 64)
		if err != nil {
			t.Fatalf("%s: the memory limit of caddy: %v", c.name, err)
		}
		if limit != c.mib<<20 {
			t.Errorf("%s: caddy gets %d bytes, want %d MiB", c.name, limit, c.mib)
		}
	}
}

// smallCaddyMemory is MEM_EDGE of the small profile, in the form `docker run --memory` takes.
func smallCaddyMemory(t *testing.T) string {
	t.Helper()
	profile, err := os.ReadFile(filepath.Join("compose", "profiles", "small.env"))
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?m)^MEM_EDGE=(\d+m)$`).FindSubmatch(profile)
	if found == nil {
		t.Fatal("the small profile does not set MEM_EDGE in MiB")
	}
	return string(found[1])
}

// requireAlive fails unless the edge is still the process it was, watched for a moment because what is held is written
// after its head, and the API answers through it.
func (l *edgeLab) requireAlive(t *testing.T) {
	t.Helper()
	state := func() string {
		out, err := deploy.Docker(t.Context(), "inspect", "-f", "{{.State.Running}} {{.State.OOMKilled}} {{.RestartCount}}", l.name).CombinedOutput()
		if err != nil {
			t.Fatalf("docker inspect: %v\n%s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	const want = "true false 0"
	if testwait.Holds(5*time.Second, 500*time.Millisecond, func() bool { return state() != want }) {
		t.Fatalf("running, OOM killed, restarts of the edge: %s, want %s", state(), want)
	}
	if resp, _ := doProduct(t, l.client(t, "panel.localhost", true), "GET", "panel.localhost", "/api/v1/auth/config", nil, 0); resp.StatusCode != http.StatusOK {
		t.Errorf("the API answers %d while the requests are held, want 200", resp.StatusCode)
	}
}

// TestCaddyHeldAnswersFitItsMemory gives the edge the memory of the small profile and one client that asks for large
// answers and reads none of them: the most files of a build that the count lets in, and as many claim pages as one
// connection has streams, which no count holds. With an `encode` line restored each held answer keeps an encoder of
// about 2 MiB, about twice the container in all, and the kernel kills Caddy.
func TestCaddyHeldAnswersFitItsMemory(t *testing.T) {
	memory := smallCaddyMemory(t)
	// No swap, or the limit is not one.
	l := newEdgeLab(t, "--memory", memory, "--memory-swap", memory)

	const streams = streamCeiling
	for _, c := range []struct {
		name, host, path string
		// served is how many of the answers must be 200 at the least; the rest are the busy 503 of a full count, which
		// requests that arrive together can pass by a few.
		served int
	}{
		{"files of the build", "panel.localhost", heldFile, fileLimit},
		{"claim pages", claimHost, claimPath, streams},
	} {
		conn, err := dialRawH2(l.addr, c.host, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		defer conn.conn.Close()
		for i := range streams {
			fields := []hpack.HeaderField{
				{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
				{Name: ":authority", Value: c.host}, {Name: ":path", Value: c.path},
				{Name: "accept", Value: "text/html"}, {Name: "accept-encoding", Value: "zstd"},
			}
			if _, err := conn.request(uint32(2*i+1), true, fields); err != nil {
				t.Errorf("%s: request %d: %v", c.name, i, err)
				break
			}
		}
		statuses, err := conn.heads(streams)
		served := 0
		for _, status := range statuses {
			if status == "200" {
				served++
			}
		}
		// Not fatal: a killed edge ends the connection, and the state below says why.
		if err != nil || served < c.served {
			t.Errorf("%s: %d of %d answers started, %d of them 200, want at least %d: %v", c.name, len(statuses), streams, served, c.served, err)
		}
	}
	l.requireAlive(t)
}

// TestCaddyHeldFieldsFitItsMemory gives the edge the memory of the small profile and one connection whose 250 requests
// each carry about as many header fields and Trailer names as Go accepts, with long names and a cookie at its limit:
// what a held request costs follows the number of fields, which no setting of the pinned Caddy lowers, and Caddy keeps
// several copies of them (the Caddyfile at max_header_size). A request is held in the three ways an anonymous client
// has: a sign-in whose body never ends, on the API and on a page, and a claim page it does not read. Mutations caught:
// MEM_EDGE of the small profile lowered to 128m (by the review's measurement the kernel then kills Caddy), and a Caddy
// bump that makes a held request cost more than the profile gives it. One connection only: a second one does not fit,
// and no rule of this file can stop it.
func TestCaddyHeldFieldsFitItsMemory(t *testing.T) {
	memory := smallCaddyMemory(t)
	l := newEdgeLab(t, "--memory", memory, "--memory-swap", memory)
	const panel = "panel.localhost"
	// Under the header list limit of one request: the names of the headers and the cookie share one budget, the Trailer
	// names have a second one.
	cookie := hpack.HeaderField{Name: "cookie", Value: "a=" + strings.Repeat("c", cookieLimit-100)}
	body := []byte(strings.Repeat("b", 3500))
	for _, c := range []struct{ name, method, host, path string }{
		{"sign-ins on the API whose body never ends", "POST", panel, "/api/v1/auth/login"},
		{"sign-ins on a page whose body never ends", "POST", panel, "/fa/login"},
		{"claim pages nobody reads", "GET", claimHost, claimPath},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn, err := dialRawH2(l.addr, c.host, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.conn.Close()
			post := c.method == "POST"
			extra := hpack.HeaderField{Name: "accept", Value: "text/html"}
			if post {
				extra = hpack.HeaderField{Name: "content-length", Value: "9999"}
			}
			fields := manyFields(c.method, c.host, c.path, 460, 33, 480, 59, extra, cookie)
			for i := range streamCeiling {
				id := uint32(2*i + 1)
				_, err := conn.request(id, !post, fields)
				if err == nil && post {
					err = conn.framer.WriteData(id, false, body)
				}
				// Not fatal: a killed edge ends the connection, and its state below says why.
				if err != nil {
					t.Errorf("request %d: %v", i, err)
					break
				}
			}
			if post {
				// Held and not refused: an answer here means the request never cost its memory and the case proves nothing.
				if err := conn.conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				statuses, err := conn.heads(1)
				var timeout net.Error
				if len(statuses) != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
					t.Errorf("answers %v (%v) to requests whose bodies have not arrived, want none within 3 s", statuses, err)
				}
			} else {
				statuses, err := conn.heads(streamCeiling)
				if err != nil || slices.ContainsFunc(statuses, func(s string) bool { return s != "200" }) {
					t.Errorf("%d of %d answers started, want all 200: %v", len(statuses), streamCeiling, err)
				}
			}
			l.requireAlive(t)
		})
	}
}
