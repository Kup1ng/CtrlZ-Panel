package setup

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The DoH token of an Input and of a view must not reach a format verb or a slog handler. It fails when one of the Format or
// LogValue methods goes: %d prints a struct field by field, and the slog JSON handler marshals it.
func TestViewAndInputDoNotPrintTheToken(t *testing.T) {
	const token = "CANARYtokenDoNotPrintCANARYtoken"
	in := Input{ResolverID: "r", DoHToken: token}
	view := ResolverView{DoHURL: "https://dns.example.com/" + token, Stamps: &Stamps{}}
	clean := func(sink, got string) {
		t.Helper()
		if strings.Contains(got, token) || strings.Contains(got, hex.EncodeToString([]byte(token))) {
			t.Errorf("%s printed the token: %q", sink, got)
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%c"} {
		for name, v := range map[string]any{"input": in, "input pointer": &in, "view": view, "view pointer": &view} {
			clean(verb+" of "+name, fmt.Sprintf(verb, v))
		}
	}
	for _, mk := range []func(*bytes.Buffer) slog.Handler{
		func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
		func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
	} {
		var buf bytes.Buffer
		slog.New(mk(&buf)).Info("x", "input", in, "view", view, "viewp", &view)
		clean("slog", buf.String())
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	clean("json of the input", string(b))
}

// A DoH stamp is the token in base64, so the stamps print nothing on their own either: Values of a route and a debug line meet them
// without their view. They do encode to JSON, which is the answer of the route.
//
// Mutations: Stamps, ProtocolStamps or AddressStamp without its Format or its LogValue.
func TestStampsDoNotPrint(t *testing.T) {
	const stamp = "sdns://CANARYstampDoNotPrint"
	addr := AddressStamp{IP: netip.MustParseAddr("192.0.2.1"), Stamp: stamp}
	ps := ProtocolStamps{HostnameStamp: stamp, AddressStamps: []AddressStamp{addr}}
	st := Stamps{DoH: ps}
	values := map[string]any{"stamps": st, "stamps pointer": &st, "protocol": ps, "address": addr, "addresses": ps.AddressStamps}
	for name, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%c"} {
			got := fmt.Sprintf(verb, v)
			if strings.Contains(got, "CANARY") || strings.Contains(strings.ToLower(got), hex.EncodeToString([]byte("CANARY"))) {
				t.Errorf("%s of the %s printed a stamp: %q", verb, name, got)
			}
		}
		if name == "addresses" {
			// A bare slice has no LogValue to reach.
			continue
		}
		var j, x bytes.Buffer
		slog.New(slog.NewJSONHandler(&j, nil)).Info("x", "v", v)
		slog.New(slog.NewTextHandler(&x, nil)).Info("x", "v", v)
		if strings.Contains(j.String(), "CANARY") || strings.Contains(x.String(), "CANARY") {
			t.Errorf("slog of the %s printed a stamp: %q %q", name, j.String(), x.String())
		}
	}
	b, err := json.Marshal(st)
	if err != nil || !strings.Contains(string(b), stamp) {
		t.Errorf("the answer of the route lost its stamps: %s, %v", b, err)
	}
}

// The stamp before encoding holds the DoH token as its path.
//
// Mutation: stamp.path a plain string again (the literal below then does not compile, and every verb prints it).
func TestTheStampBeforeEncodingDoesNotPrintTheToken(t *testing.T) {
	const token = "CANARYtokenDoNotPrintCANARYtoken"
	s := stamp{kind: stampDoH, host: "dns.example.com", path: secret.New("/" + token)}
	for name, v := range map[string]any{"stamp": s, "pointer": &s, "held": struct{ s stamp }{s}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%c"} {
			got := fmt.Sprintf(verb, v)
			if strings.Contains(got, token) || strings.Contains(strings.ToLower(got), hex.EncodeToString([]byte("CANARY"))) {
				t.Errorf("%s of the %s printed the token: %q", verb, name, got)
			}
		}
		var j, x bytes.Buffer
		slog.New(slog.NewJSONHandler(&j, nil)).Info("x", "v", v)
		slog.New(slog.NewTextHandler(&x, nil)).Info("x", "v", v)
		if strings.Contains(j.String(), "CANARY") || strings.Contains(x.String(), "CANARY") {
			t.Errorf("slog of the %s printed the token", name)
		}
	}
}
