package deploy

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestLabUsersXMLWidensOnlyTheMigrator(t *testing.T) {
	real, err := os.ReadFile("compose/clickhouse/users.xml")
	if err != nil {
		t.Fatal(err)
	}
	lab, err := LabUsersXML(real)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(real, lab) || !strings.Contains(string(lab), "<networks><ip>::/0</ip></networks>") {
		t.Fatal("the lab file did not widen the migrator")
	}
	// Everything else is the real file: undoing the one replacement gives it back byte for byte.
	back := bytes.Replace(lab, []byte("<networks><ip>::/0</ip></networks>"), []byte(migratorNetworks), 1)
	if !bytes.Equal(back, real) {
		t.Fatal("the lab file differs from users.xml in more than the migrator's networks")
	}
	if strings.Count(string(real), "::/0") < 4 {
		t.Fatal("the other users lost their networks")
	}
	if _, err := LabUsersXML([]byte("<clickhouse/>")); err == nil {
		t.Fatal("a users.xml without the element must be refused")
	}
}
