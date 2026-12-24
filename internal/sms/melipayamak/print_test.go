package melipayamak

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// The value the credentials JSON is decoded into must not print the gateway's credential.
//
// Mutation: credentialsJSON.Password a plain string again (%v then prints it).
func TestTheDecodedCredentialsDoNotPrint(t *testing.T) {
	var j credentialsJSON
	if err := json.Unmarshal([]byte(`{"username":"u","password":"CANARYsmsDoNotPrint"}`), &j); err != nil {
		t.Fatal(err)
	}
	// The decode did fill the field, so a clean print below says something.
	if got := fmt.Sprint(j.Password.Reveal()); got != "CANARYsmsDoNotPrint" {
		t.Fatalf("the field was not decoded")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		got := fmt.Sprintf(verb, j)
		if strings.Contains(got, "CANARY") || strings.Contains(strings.ToLower(got), "43414e415259") {
			t.Errorf("%s printed the credential: %q", verb, got)
		}
	}
}
