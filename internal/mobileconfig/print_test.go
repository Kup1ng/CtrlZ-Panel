package mobileconfig

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The DoH URL carries the DoH token, in the Input a profile is built from and in the bytes of the finished profile.
//
// Mutations: Resolver.DoHURL a plain string again; Result without its Format or its LogValue (%s of a Result is then the profile, and
// the slog JSON handler writes its bytes as base64).
func TestInputAndResultDoNotPrintTheToken(t *testing.T) {
	const token = "CANARYtokenDoNotPrintCANARYtoken"
	url := "https://r.dns.example.com/" + token
	in := Input{Name: "n", Resolver: Resolver{Host: "r.dns.example.com", DoHURL: secret.New(url)}}
	res := Result{Data: []byte("<string>" + url + "</string>"), FileName: "ctrlz-dns.mobileconfig"}
	clean := func(how, got string) {
		t.Helper()
		data := res.Data
		for _, form := range []string{
			token, hex.EncodeToString([]byte(token)), strings.ToUpper(hex.EncodeToString([]byte(token))),
			strings.Trim(fmt.Sprint([]byte(token)), "[]"), base64.StdEncoding.EncodeToString(data),
		} {
			if strings.Contains(got, form) {
				t.Errorf("%s printed the token: %q", how, got)
			}
		}
	}
	for c := 'a'; c <= 'z'; c++ {
		for _, verb := range []string{"%" + string(c), "%" + string(c-'a'+'A'), "%+" + string(c), "%#" + string(c)} {
			clean(verb+" of the input", fmt.Sprintf(verb, in))
			clean(verb+" of the resolver held", fmt.Sprintf(verb, struct{ r Resolver }{in.Resolver}))
			// fmt calls no method for %p of a value and %w outside Errorf, and go vet refuses both; Result is guarded by its method.
			if c != 'p' && c != 'w' {
				clean(verb+" of the result", fmt.Sprintf(verb, res))
				clean(verb+" of its pointer", fmt.Sprintf(verb, &res))
			}
		}
	}
	for name, v := range map[string]any{"input": in, "result": res, "result pointer": &res} {
		var j, x bytes.Buffer
		slog.New(slog.NewJSONHandler(&j, nil)).Info("x", "v", v)
		slog.New(slog.NewTextHandler(&x, nil)).Info("x", "v", v)
		clean("slog json of the "+name, j.String())
		clean("slog text of the "+name, x.String())
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	clean("json of the input", string(b))
}
