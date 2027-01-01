package lint_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// GET /node-address of the panel host in the real Caddy (needs Docker, like the other caddyLab tests): the answer is the
// address the connection came from, over IPv4 and over IPv6, and nothing a client writes in a header changes it. The
// client is a container on the same network, so the address it must see is the container's own: a connection through a
// published port would show Docker's proxy instead.
//
// Mutations it catches: the route gone (the web app answers); the forwarded header read in place of the connection's
// address; another method answered with the address; a cacheable answer; a large Cookie answered, because the cap is
// gone or stands where Caddy runs it after the answer.
func TestPanelHostSaysTheAddressItSeesAClientFrom(t *testing.T) {
	l := newCaddyLab(t)
	// The panel's ingress network has IPv6 (deploy/compose/docker-compose.yml), so this lab's network is made again with it
	// before Caddy starts: a container that starts without IPv6 listens on IPv4 alone. The cleanup of the lab removes the
	// network by its name.
	suffix := strings.TrimPrefix(l.name, "ctrlz-caddy-test-")
	l.docker("network", "rm", l.network)
	l.docker("network", "create", "--ipv6", "--subnet", "fd7c:7a1e:"+suffix[len(suffix)-4:]+"::/64", l.network)
	l.start()
	l.ready()
	address := func(container, field string) string {
		return l.docker("inspect", "-f", `{{(index .NetworkSettings.Networks "`+l.network+`").`+field+`}}`, container)
	}

	// The client's one hosts entry names Caddy by one family, which is then the family of the source Caddy sees.
	for _, c := range []struct{ family, field string }{
		{"4", "IPAddress"},
		{"6", "GlobalIPv6Address"},
	} {
		caddy := address(l.name, c.field)
		name := l.name + "-client" + c.family
		// Registered before the cleanups of the networks run (last in, first out), so no network is still in use then.
		t.Cleanup(func() { _ = deploy.Docker(context.Background(), "rm", "-f", name).Run() })
		l.run([]string{"-d", "--name", name, "--network", l.network, "--add-host", "panel.localhost:" + caddy, "--entrypoint", "sleep"}, "600")
		own := address(name, c.field)
		if caddy == "" || own == "" {
			t.Fatalf("IPv%s: no address: Caddy %q, client %q", c.family, caddy, own)
		}
		wget := func(args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			out, err := deploy.Docker(ctx, append([]string{"exec", name, "wget", "-q", "-S", "-T", "10", "-O-", "--no-check-certificate"}, args...)...).CombinedOutput()
			return string(out), err
		}
		var out string
		testwait.UntilEvery(t, 40*time.Second, 500*time.Millisecond, "the panel host to answer over IPv"+c.family, func() bool {
			var err error
			out, err = wget("--header", "X-Forwarded-For: 203.0.113.250", "--header", "X-Real-IP: 203.0.113.251", "https://panel.localhost/node-address")
			return err == nil
		})
		// -S prints the response headers, so the body is the one line that is the address alone.
		var body []string
		for _, line := range strings.Split(out, "\n") {
			if strings.TrimRight(line, "\r") == own {
				body = append(body, line)
			}
		}
		if len(body) != 1 || strings.Contains(out, "203.0.113.25") {
			t.Errorf("IPv%s: the client %s was answered\n%s", c.family, own, out)
		}
		if low := strings.ToLower(out); !strings.Contains(low, "cache-control: no-store") || !strings.Contains(low, "content-type: text/plain") {
			t.Errorf("IPv%s: the headers of the answer:\n%s", c.family, out)
		}
		out, err := wget("--post-data", "x", "https://panel.localhost/node-address")
		if err == nil || !strings.Contains(out, "405") || strings.Contains(out, own) {
			t.Errorf("IPv%s: a POST was answered %v\n%s", c.family, err, out)
		}
		out, err = wget("--header", "Cookie: a="+strings.Repeat("c", 16000), "https://panel.localhost/node-address")
		if err == nil || !strings.Contains(out, "431") || strings.Contains(out, own) {
			t.Errorf("IPv%s: a Cookie over 16000 bytes was answered %v\n%.600s", c.family, err, out)
		}
	}
}
