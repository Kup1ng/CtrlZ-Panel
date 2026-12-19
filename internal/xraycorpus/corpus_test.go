package xraycorpus

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/sharelink"
)

// EnvBin names the Xray binary this test runs. One CI job fetches the release the node pins (hash-checked) and sets it (docs/specs/
// p4b-proxy.md 15.5, the CI step of T-067). A developer machine and the other shards have none, and the test skips there: a skip is no
// verdict, so the job that is meant to run the binary must not accept it (the shard runner fails a skip that is not on its list).
// The binary is needed at all because a corpus that converts and passes the allow-list can still be a config the real core refuses
// (a renamed key, a changed default), and only the binary says so.
const EnvBin = "CTRLZ_XRAY_BIN"

// T-067, p4b-proxy 15.5: every accepted line of the corpus is converted by the same code the admin route runs, wrapped in the smallest
// config the core takes, and judged by "xray run -test". The wrapper only adds what a whole config needs and a fragment does not hold (one
// inbound that is never opened by -test, and no log output); the outbound is the fragment's own, byte for byte, with one exception:
// plaintextToDomain.
func TestAcceptedCorpusPassesXrayRunTest(t *testing.T) {
	bin := os.Getenv(EnvBin)
	if bin == "" {
		t.Skipf("%s names no Xray binary", EnvBin)
	}
	// The lint (execFromEnv) lets this file start the program of EnvBin and nothing else; a variable that names another program
	// (a container runtime set by mistake) stops here instead of starting.
	if base := strings.ToLower(filepath.Base(bin)); base != "xray" && base != "xray.exe" {
		t.Fatalf("%s must name the xray binary, not %q", EnvBin, filepath.Base(bin))
	}
	raw, err := os.ReadFile(filepath.FromSlash("../../shared/fixtures/sharelink/accepted.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Items []string `json:"items"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Items) < 12 {
		t.Fatalf("only %d corpus links", len(doc.Items))
	}
	dir := t.TempDir()
	for i, link := range doc.Items {
		frag, _, protocol, err := sharelink.Convert(link)
		if err != nil {
			t.Errorf("item %d does not convert: %v", i+1, err)
			continue
		}
		var cfg map[string]json.RawMessage
		if err := json.Unmarshal(frag, &cfg); err != nil {
			t.Errorf("item %d (%s): the fragment is not a JSON object: %v", i+1, protocol, err)
			continue
		}
		if err := plaintextToDomain(cfg); err != nil {
			t.Errorf("item %d (%s): %v", i+1, protocol, err)
			continue
		}
		cfg["inbounds"] = json.RawMessage(`[{"tag":"in","listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"udp":false}}]`)
		cfg["log"] = json.RawMessage(`{"loglevel":"none"}`)
		body, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "item.json")
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cmd := exec.CommandContext(ctx, bin, "run", "-test", "-c", path)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err = cmd.Run()
		cancel()
		if err != nil {
			// The output names the key the core refused; the link and its credentials stay out of the message.
			t.Errorf("item %d (%s): xray run -test refused it: %v: %s", i+1, protocol, err, tail(out.String(), 400))
		}
	}
}

// plaintextToDomain swaps the documentation IP of a VLESS or Trojan outbound with no TLS or REALITY for a name. The core refuses these
// two protocols in plaintext to a public IP and takes them to a domain or a private IP (p4b-proxy section 0 finding 6; Xray 26.11.9
// exits 23 with "prohibited unless the server address is a private IP or domain"). The converter rightly keeps such a link: the rule
// is the core's and is judged by the slot's own -test, and the corpus is here to prove that no key is refused. The rule reads the
// address and no key, so the swap hides no refused key. The fixture stays as it is because shared/ is one module of both repositories.
func plaintextToDomain(cfg map[string]json.RawMessage) error {
	var obs []map[string]json.RawMessage
	if err := json.Unmarshal(cfg["outbounds"], &obs); err != nil || len(obs) != 1 {
		return fmt.Errorf("the fragment does not hold one outbound: %v", err)
	}
	ob := obs[0]
	var proto string
	if err := json.Unmarshal(ob["protocol"], &proto); err != nil || (proto != "vless" && proto != "trojan") {
		return nil
	}
	var ss struct {
		Security string `json:"security"`
	}
	if raw, ok := ob["streamSettings"]; ok {
		if err := json.Unmarshal(raw, &ss); err != nil {
			return err
		}
	}
	if ss.Security != "" && ss.Security != "none" {
		return nil
	}
	var settings map[string]json.RawMessage
	if err := json.Unmarshal(ob["settings"], &settings); err != nil {
		return err
	}
	var addr string
	if err := json.Unmarshal(settings["address"], &addr); err != nil {
		return fmt.Errorf("the outbound has no flat address: %v", err)
	}
	if _, err := netip.ParseAddr(addr); err != nil {
		return nil // already a name
	}
	settings["address"] = json.RawMessage(`"plain.example"`)
	var err error
	if ob["settings"], err = json.Marshal(settings); err != nil {
		return err
	}
	cfg["outbounds"], err = json.Marshal(obs)
	return err
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = "..." + s[len(s)-n:]
	}
	return s
}
