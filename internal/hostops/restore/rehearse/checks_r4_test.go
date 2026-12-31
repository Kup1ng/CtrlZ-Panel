package rehearse

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/totp"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/google/uuid"
)

// TestSealedProbesAreSealedColumns (R3-3 b): the probes of check 6 and the table that step 8 uses are two lists of the same columns. A column in one and not the other
// leaves check 6 passing without opening it. Mutation: removing one probe, or adding a column to restore.SealedColumns, fails.
func TestSealedProbesAreSealedColumns(t *testing.T) {
	probes := map[string]string{}
	for _, p := range sealedProbes() {
		probes[p.table+"."+p.col] = p.domain
	}
	cols := map[string]string{}
	for _, c := range restore.SealedColumns() {
		cols[c.Table+"."+c.Column] = c.Domain
	}
	if len(probes) != len(sealedProbes()) || len(cols) != len(restore.SealedColumns()) {
		t.Fatal("a column is listed twice")
	}
	for k, d := range cols {
		if probes[k] != d {
			t.Errorf("%s of domain %s has no probe of that domain in check 6", k, d)
		}
	}
	for k := range probes {
		if _, ok := cols[k]; !ok {
			t.Errorf("check 6 probes %s, which step 8's table does not list", k)
		}
	}
}

func storeArtifact(t *testing.T, dir string, data []byte) []byte {
	t.Helper()
	sum := sha256.Sum256(data)
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString(sum[:])), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return sum[:]
}

// TestCheck9ReadsTheSnapshotAndItsBlobs (R3-3 a): the snapshot is decoded and held to the log. A flipped byte, a blob that is not in the store, a blob that does
// not open, a snapshot that names another entry hash and a snapshot whose seq is not in the log each fail. Mutation: dropping blob.Open, the hash comparison
// or the lookup of the seq in the log leaves the matching case passing.
func TestCheck9ReadsTheSnapshotAndItsBlobs(t *testing.T) {
	var zero [32]byte
	row, h := entryRow(t, 11, zero, false)
	snapshot := func(blobs ...*policyv1.BlobRef) []byte {
		b, err := proto.Marshal(&signv1.Snapshot{Seq: 11, EntryHash: h[:], Blobs: blobs})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// run gives the rig a snapshot row of the given seq and entry hash text, and the store the files that setup writes beside the snapshot's own.
	run := func(seq uint64, hashText string, data []byte, flip bool, setup func(dir string)) error {
		var ref []byte
		rig, _ := fnRig(t, func(verb, stdin string) (string, error) {
			if verb == "scratch-psql" && strings.Contains(stdin, "FROM ctrlz.config_log") {
				return row + "s|" + strconv.FormatUint(seq, 10) + "|" + hashText + "|" + hex.EncodeToString(ref) + "\nr|false\n", nil
			}
			return "", nil
		})
		ref = storeArtifact(t, rig.ArtifactsDir, data)
		if flip {
			p := filepath.Join(rig.ArtifactsDir, hex.EncodeToString(ref))
			b, _ := os.ReadFile(p)
			b[len(b)-1] ^= 1
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if setup != nil {
			setup(rig.ArtifactsDir)
		}
		_, err := rig.readLog(context.Background(), 10)
		return err
	}
	good := hex.EncodeToString(h[:])

	if err := run(11, good, snapshot(), false, nil); err != nil {
		t.Fatalf("a good snapshot: %v", err)
	}
	if err := run(11, good, snapshot(), true, nil); err == nil {
		t.Error("a snapshot with a flipped byte passed")
	}
	if err := run(11, hex.EncodeToString(make([]byte, 32)), snapshot(), false, nil); err == nil {
		t.Error("a snapshot that names another entry hash than its row passed")
	}
	if err := run(99, good, snapshot(), false, nil); err == nil {
		t.Error("a snapshot whose seq is not in the log passed")
	}
	missing := sha256.Sum256([]byte("no such blob"))
	if err := run(11, good, snapshot(&policyv1.BlobRef{Hash: missing[:], Kind: policyv1.BlobKind_BLOB_KIND_PROFILE}), false, nil); err == nil {
		t.Error("a snapshot whose blob is not in the store passed")
	}
	garbage := []byte("not a profile blob")
	gsum := sha256.Sum256(garbage)
	if err := run(11, good, snapshot(&policyv1.BlobRef{Hash: gsum[:], Kind: policyv1.BlobKind_BLOB_KIND_PROFILE}), false,
		func(dir string) { storeArtifact(t, dir, garbage) }); err == nil {
		t.Error("a snapshot whose blob does not open passed")
	}
}

// check6Rig is a rig whose newest secrets object holds the given key files and whose database answers the given rows (`v|` newest and `o|` oldest).
func check6Rig(t *testing.T, files map[string][]byte, answer func() string) *RealRig {
	t.Helper()
	rig, _ := fnRig(t, func(verb, stdin string) (string, error) {
		if verb == "scratch-psql" && strings.Contains(stdin, "'v|") {
			return answer(), nil
		}
		return "", nil
	})
	rig.Host.Secrets = restore.SecretsConfig{Open: func(context.Context) (*restore.SecretsSet, catalog.Line, error) {
		cp := map[string][]byte{}
		for d, b := range files {
			cp["secrets/kek_"+d] = append([]byte(nil), b...)
		}
		return &restore.SecretsSet{Entries: entriesOf(cp)}, catalog.Line{N: 1, Kind: catalog.KindSecrets}, nil
	}}
	return rig
}

func allKeyFiles() map[string][]byte {
	files := map[string][]byte{}
	for _, d := range requiredKeyDomains() {
		files[d] = []byte(keyFile(d, 1))
	}
	return files
}

// TestCheck6NeedsEveryKeyFileAndSomethingToOpen (9.10 check 6): a domain with no sealed column (auth_mac, admin_mac, invite_sign) is judged by its key file being in
// the newest object, and a database with no sealed value is partial, never ok. Mutation: dropping the presence rule lets a missing kek_auth_mac pass; letting
// the all-none case return nil makes the second case pass.
func TestCheck6NeedsEveryKeyFileAndSomethingToOpen(t *testing.T) {
	files := allKeyFiles()
	delete(files, keyring.DomainAuthMAC)
	rig := check6Rig(t, files, func() string { return "" })
	_, err := rig.Check(context.Background(), 6)
	if err == nil || !strings.Contains(err.Error(), keyring.DomainAuthMAC) || errors.Is(err, ErrPartial) {
		t.Fatalf("a newest object without kek_auth_mac passed or was only partial: %v", err)
	}
	rig = check6Rig(t, allKeyFiles(), func() string { return "" })
	_, err = rig.Check(context.Background(), 6)
	if !errors.Is(err, ErrPartial) {
		t.Fatalf("a database with no sealed value is not partial: %v", err)
	}
}

// TestCheck6OpensTheOldestKeyNumberToo (9.6 step 8): a value sealed under key 1 while the newest file is 2 opens only when the file holds line 1 (put back from
// an older object by step 8). Mutation: probing only the newest value leaves the second case passing.
func TestCheck6OpensTheOldestKeyNumberToo(t *testing.T) {
	d := keyring.DomainAdminTOTP
	line := func(n int) string { return strings.SplitN(keyFile(d, n), "\n", 3)[1] }
	both := []byte("# ctrlz keyring domain=" + d + "\n" + line(1) + "\n" + line(2) + "\n")
	ringBoth, err := keyring.LoadTexts(map[string][]byte{d: both})
	if err != nil {
		t.Fatal(err)
	}
	admin := uuid.New()
	// A ring that only has key 1 seals the old value; the ring of both seals the newest.
	ringOld, err := keyring.LoadTexts(map[string][]byte{d: []byte(keyFile(d, 1))})
	if err != nil {
		t.Fatal(err)
	}
	oldCT, err := ringOld.Seal(d, totp.AdminAAD(admin), []byte("never printed"))
	if err != nil {
		t.Fatal(err)
	}
	newCT, err := ringBoth.Seal(d, totp.AdminAAD(admin), []byte("never printed"))
	if err != nil {
		t.Fatal(err)
	}
	answer := func() string {
		return "v|admin_users.totp_secret_ct|" + hex.EncodeToString(newCT) + "|" + admin.String() + "\n" +
			"o|admin_users.totp_secret_ct|" + hex.EncodeToString(oldCT) + "|" + admin.String() + "\n"
	}
	files := allKeyFiles()
	files[d] = both
	facts, err := check6Rig(t, files, answer).Check(context.Background(), 6)
	if err != nil || facts["opened_old_"+d] != 1 {
		t.Fatalf("%v %v", facts, err)
	}
	// The newest file lacks line 1 and no object has it: the old value does not open and the check says so.
	files[d] = []byte("# ctrlz keyring domain=" + d + "\n" + line(2) + "\n")
	if _, err := check6Rig(t, files, answer).Check(context.Background(), 6); err == nil || !strings.Contains(err.Error(), "oldest key number") {
		t.Fatalf("a value under a key that no file holds passed: %v", err)
	}
}
