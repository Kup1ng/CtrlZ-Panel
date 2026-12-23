package audit

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestRestoreReason(t *testing.T) {
	for _, ok := range []string{"mistake", "compromise", "user_request", "support", "abuse", "payment", "security", "legal", "test", "other"} {
		if _, good := ParseRestoreReason(ok); !good {
			t.Errorf("%q is refused", ok)
		}
	}
	// "none" is how an absent flag is written, never a reason a person gives.
	for _, bad := range []string{"", "none", "Mistake", "because", "a b"} {
		if _, good := ParseRestoreReason(bad); good {
			t.Errorf("%q is accepted", bad)
		}
	}
	if !RestoreReasonNone.Valid() {
		t.Error("none is not a member")
	}
}

func TestForkLSNOf(t *testing.T) {
	hi, lo, ok := ForkLSNOf("0/3000060")
	if !ok || hi != 0 || lo != 0x3000060 {
		t.Errorf("got %d %d %v", hi, lo, ok)
	}
	if hi, lo, ok = ForkLSNOf("1A/FFFFFFFF"); !ok || hi != 0x1a || lo != 0xffffffff {
		t.Errorf("got %d %d %v", hi, lo, ok)
	}
	for _, bad := range []string{"", "3000060", "0/", "/1", "0/zz", "123456789/1", "0/-1", "0/1/2"} {
		if _, _, ok := ForkLSNOf(bad); ok {
			t.Errorf("%q is accepted", bad)
		}
	}
}

func TestRestoreEventsWriteTheirRows(t *testing.T) {
	u := uuid.New()
	if got := (TenantRestore{Tenant: u}).Target(); got != "tenant:"+u.String() {
		t.Errorf("target %q", got)
	}
	if got := (UserPhoneSettled{Tenant: u}).Target(); got != "tenant:"+u.String() {
		t.Errorf("target %q", got)
	}
	if got := (SystemRestore{}).Target(); got != "" {
		t.Errorf("target %q", got)
	}
	b, err := marshalParams(UserPhoneSettled{Tenant: u, Choice: PhoneChanged})
	if err != nil || string(b) != `{"choice":"changed"}` {
		t.Errorf("params %s %v", b, err)
	}
	// A reason off the list, and a hash print that is longer than eight characters, never reach a row.
	if _, err := marshalParams(TenantRestore{Tenant: u, Reason: "because"}); err == nil {
		t.Error("a free reason was accepted")
	}
	if _, err := marshalParams(SystemRestore{StaleFacts: "none", ClosingOnly: "none", Undelete: "none", CutHead: HashPrint(strings.Repeat("a", 16))}); err == nil {
		t.Error("a long hash print was accepted")
	}
	if _, err := marshalParams(UserPhoneSettled{Tenant: u, Choice: "+989121234567"}); err == nil {
		t.Error("a phone number was accepted as a choice")
	}
	if got := HashPrintOf("0123456789abcdef0123"); got != "01234567" || !got.Valid() {
		t.Errorf("HashPrintOf %q", got)
	}
}

// The reasons of a restore flag are written out in RestoreReason.Valid so that the closed-Valid lint can judge them: this holds the list to
// AdminReason's, so a reason added there is refused here until it is added to both.
func TestRestoreReasonHoldsEveryAdminReason(t *testing.T) {
	for _, r := range []AdminReason{ReasonUserRequest, ReasonSupport, ReasonAbuse, ReasonPayment, ReasonSecurity, ReasonLegal, ReasonTest, ReasonOther} {
		if !RestoreReason(r).Valid() {
			t.Errorf("%q is an AdminReason and not a RestoreReason", r)
		}
	}
	if HashPrint("abcdef012").Valid() || HashPrint("ABCDEF01").Valid() || !HashPrint("abcdef01").Valid() || !HashPrintNone.Valid() {
		t.Error("HashPrint.Valid is not eight lower-case hex characters or none")
	}
}

// The row of `restore full` holds whether secrets were put in place and how many key lines came back, as a flag and a number (9.12). Fails when a
// field is dropped from the row.
func TestSystemRestoreCarriesSecretsAndKeyLines(t *testing.T) {
	b, err := marshalParams(SystemRestore{StaleFacts: "none", ClosingOnly: "none", Undelete: "none", CutHead: HashPrintNone, Secrets: true, KeyLines: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"secrets":true`) || !strings.Contains(string(b), `"key_lines":2`) {
		t.Fatalf("%s", b)
	}
}

// A skipped ClickHouse step is a boolean of the row (R3-7).
func TestSystemRestoreCarriesTheSkip(t *testing.T) {
	b, err := marshalParams(SystemRestore{StaleFacts: "none", ClosingOnly: "none", Undelete: "none", CutHead: HashPrintNone, SkipClickHouse: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"skip_clickhouse":true`) {
		t.Fatalf("%s", b)
	}
}
