package deploy

import (
	"bytes"
	"errors"
)

// migratorNetworks is the element users.xml gives ctrlz_migrator: the fixed address of migrate-analytics and the loopback of the
// clickhouse container (D138 P7B0-r3-4).
const migratorNetworks = "<networks><ip>10.213.77.203</ip><ip>127.0.0.1</ip><ip>::1</ip></networks>"

// LabUsersXML is users.xml for a test lab that talks to its ClickHouse through a published port. There the migrator's connection comes
// from the bridge's gateway and not from migrate-analytics, so the lab widens that one element and nothing else: the grants, profiles
// and every other user are the real ones. TestBackupClickHouseSettings holds the real file to the narrow list, and the loopback login
// that the restore uses is exercised by the labs that run clickhouse-client inside the container. It refuses a file that no longer has
// the element, so a change of users.xml cannot leave a lab quietly running with the real networks or with none.
func LabUsersXML(users []byte) ([]byte, error) {
	if bytes.Count(users, []byte(migratorNetworks)) != 1 {
		return nil, errors.New("deploy: users.xml no longer has the one networks element of ctrlz_migrator that the lab widens")
	}
	return bytes.Replace(users, []byte(migratorNetworks), []byte("<networks><ip>::/0</ip></networks>"), 1), nil
}
