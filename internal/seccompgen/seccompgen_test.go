package seccompgen

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"

	"github.com/moby/profiles/seccomp"
	"github.com/opencontainers/runtime-spec/specs-go"
)

// fixture is a small profile of moby's shape: the sub-architecture map, an unconditional allow list that holds setsockopt, a conditional
// rule that does too, and an errno default.
func fixture() *seccomp.Seccomp {
	errno := uint(1)
	return &seccomp.Seccomp{
		LinuxSeccomp: specs.LinuxSeccomp{DefaultAction: specs.ActErrno, DefaultErrnoRet: &errno},
		ArchMap: []seccomp.Architecture{
			{Arch: specs.ArchX86_64, SubArches: []specs.Arch{specs.ArchX86, specs.ArchX32}},
			{Arch: specs.ArchAARCH64, SubArches: []specs.Arch{specs.ArchARM}},
		},
		Syscalls: []*seccomp.Syscall{
			{LinuxSyscall: specs.LinuxSyscall{Names: []string{"read", "setsockopt", "write", "socketcall"}, Action: specs.ActAllow}},
			{LinuxSyscall: specs.LinuxSyscall{Names: []string{"setsockopt"}, Action: specs.ActAllow}, Includes: &seccomp.Filter{Caps: []string{"CAP_SYS_ADMIN"}}},
			{LinuxSyscall: specs.LinuxSyscall{Names: []string{"personality"}, Action: specs.ActAllow, Args: []specs.LinuxSeccompArg{{Index: 0, Value: 0, Op: specs.OpEqualTo}}}},
		},
	}
}

func transformed(t *testing.T) *seccomp.Seccomp {
	t.Helper()
	p := fixture()
	if err := Transform(p); err != nil {
		t.Fatal(err)
	}
	return p
}

// allowed evaluates the allow rules of p for setsockopt the way libseccomp does: a call is allowed when every argument comparison of one
// rule holds. SCMP_CMP_MASKED_EQ compares (arg & mask) with the datum, on the whole 64-bit register.
func allowed(t *testing.T, p *seccomp.Seccomp, level, optname uint64) bool {
	t.Helper()
	args := [6]uint64{3, level, optname, 0, 0, 0}
	for _, s := range p.Syscalls {
		if s.Action != specs.ActAllow {
			continue
		}
		named := false
		for _, n := range s.Names {
			named = named || n == "setsockopt"
		}
		if !named {
			continue
		}
		if len(s.Args) == 0 {
			return true
		}
		match := true
		for _, a := range s.Args {
			if a.Op != specs.OpMaskedEqual {
				t.Fatalf("a setsockopt rule uses %s, want SCMP_CMP_MASKED_EQ only", a.Op)
			}
			match = match && args[a.Index]&a.Value == a.ValueTwo
		}
		if match {
			return true
		}
	}
	return false
}

// TestOnlyIPOptionsIsRefused is the guarantee: of every (level, optname), the profile refuses exactly those whose low 32 bits are 0 and 4,
// whatever the high half holds. The samples are the structured ones (every single bit, the high-half variants the spec names) and random.
func TestOnlyIPOptionsIsRefused(t *testing.T) {
	p := transformed(t)
	want := func(level, opt uint64) bool { return !(uint32(level) == 0 && uint32(opt) == 4) }
	vals := []uint64{0, 4, 1, 2, 3, 5, 6, 7, 8, 0xff, 0xffffffff, 0x100000000, 0x100000004, 0x8000000000000000, 0x80000004, 0xffffffff00000004, 0xffffffff00000000, 0x104, 0x14}
	for b := uint(0); b < 64; b++ {
		vals = append(vals, 1<<b, 1<<b|4)
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 2000; i++ {
		v := rng.Uint64()
		vals = append(vals, v, v&^0xffffffff, v&^0xffffffff|4, v&0xffffffff)
	}
	for _, level := range vals {
		for _, opt := range vals[:200] {
			if got := allowed(t, p, level, opt); got != want(level, opt) {
				t.Fatalf("setsockopt(level %#x, optname %#x): allowed %v, want %v", level, opt, got, want(level, opt))
			}
		}
	}
	// The explicit cases of the spec, by name.
	for _, c := range []struct {
		level, opt uint64
		ok         bool
	}{
		{0, 4, false},           // IPPROTO_IP, IP_OPTIONS
		{0x100000000, 4, false}, // level whose low half is IPPROTO_IP
		{0, 0x100000004, false}, // optname whose low half is IP_OPTIONS
		{0x100000000, 0x100000004, false},
		{6, 1, true}, // IPPROTO_TCP, TCP_NODELAY
		{1, 9, true}, // SOL_SOCKET, SO_KEEPALIVE
		{0, 1, true}, // IP_TOS
		{0, 5, true}, // another IP option
		{4, 4, true}, // optname 4 at another level
	} {
		if got := allowed(t, p, c.level, c.opt); got != c.ok {
			t.Errorf("setsockopt(level %#x, optname %#x): allowed %v, want %v", c.level, c.opt, got, c.ok)
		}
	}
}

func TestTransformChangesTheProfile(t *testing.T) {
	p := transformed(t)
	if len(p.ArchMap) != 0 || len(p.Architectures) != 1 || p.Architectures[0] != specs.ArchX86_64 {
		t.Errorf("architectures %v, archMap %v: want SCMP_ARCH_X86_64 alone", p.Architectures, p.ArchMap)
	}
	var unconditional []string
	perBit := 0
	for _, s := range p.Syscalls {
		for _, n := range s.Names {
			if n == "setsockopt" {
				if len(s.Args) == 0 {
					t.Errorf("setsockopt stays in an unconditional rule: %v", s.Names)
				} else {
					perBit++
				}
			}
		}
		if len(s.Args) == 0 && s.Action == specs.ActAllow {
			unconditional = append(unconditional, s.Names...)
		}
	}
	if perBit != 64 {
		t.Errorf("%d per-bit rules, want 64 (32 for level, 1 + 31 for optname)", perBit)
	}
	// What else the first rule allowed stays, so the rest of moby's default is untouched.
	for _, keep := range []string{"read", "write", "socketcall"} {
		if !strings.Contains(strings.Join(unconditional, " "), keep) {
			t.Errorf("%s left the unconditional rules", keep)
		}
	}
	// The conditional rule that held setsockopt alone is gone, not left empty.
	for _, s := range p.Syscalls {
		if len(s.Names) == 0 {
			t.Error("an empty rule is left")
		}
	}
	if err := Verify(p); err != nil {
		t.Error(err)
	}
}

func TestTransformRefusesAShapeItDoesNotKnow(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*seccomp.Seccomp)
		want string
	}{
		"no x86_64 in the arch map": {func(p *seccomp.Seccomp) { p.ArchMap = p.ArchMap[1:] }, "SCMP_ARCH_X86_64"},
		"no unconditional setsockopt": {func(p *seccomp.Seccomp) {
			p.Syscalls[0].Names = []string{"read"}
			p.Syscalls = p.Syscalls[:1]
		}, "setsockopt"},
		"io_uring allowed": {func(p *seccomp.Seccomp) {
			p.Syscalls = append(p.Syscalls, &seccomp.Syscall{LinuxSyscall: specs.LinuxSyscall{Names: []string{"io_uring_enter"}, Action: specs.ActAllow}})
		}, "io_uring_enter"},
	} {
		p := fixture()
		c.edit(p)
		if err := Transform(p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one naming %q", name, err, c.want)
		}
	}
}

// TestVerifyCanFail plants each way a committed file can go wrong and requires Verify to name it, so the Compose test that calls Verify
// stays a guard.
func TestVerifyCanFail(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(*seccomp.Seccomp)
		want string
	}{
		"x32 and x86 are back": {func(p *seccomp.Seccomp) {
			p.Architectures = []specs.Arch{specs.ArchX86_64, specs.ArchX86, specs.ArchX32}
		}, "architectures"},
		"an archMap is back": {func(p *seccomp.Seccomp) { p.ArchMap = []seccomp.Architecture{{Arch: specs.ArchX86_64}} }, "archMap"},
		"setsockopt is allowed again": {func(p *seccomp.Seccomp) {
			p.Syscalls = append(p.Syscalls, &seccomp.Syscall{LinuxSyscall: specs.LinuxSyscall{Names: []string{"setsockopt", "read"}, Action: specs.ActAllow}})
		}, "no condition"},
		"a per-bit rule is gone": {func(p *seccomp.Seccomp) { p.Syscalls = p.Syscalls[:len(p.Syscalls)-1] }, "setsockopt rules"},
		"a per-bit rule is different": {func(p *seccomp.Seccomp) {
			p.Syscalls[len(p.Syscalls)-1].Args[0].Value = 0xffffffffffffffff // the whole register, which a high half could slip past
		}, "differs from the per-bit rules"},
		"io_uring is allowed": {func(p *seccomp.Seccomp) {
			p.Syscalls = append(p.Syscalls, &seccomp.Syscall{LinuxSyscall: specs.LinuxSyscall{Names: []string{"io_uring_setup"}, Action: specs.ActAllow}})
		}, "io_uring_setup"},
		"the default is allow": {func(p *seccomp.Seccomp) { p.DefaultAction = specs.ActAllow }, "default action"},
	} {
		p := transformed(t)
		c.edit(p)
		if err := Verify(p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want one naming %q", name, err, c.want)
		}
	}
}

func TestRenderRoundTrips(t *testing.T) {
	p := transformed(t)
	b, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(b, []byte("}\n")) {
		t.Error("the file does not end in one newline")
	}
	back, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(back); err != nil {
		t.Fatal(err)
	}
	again, err := Render(back)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, again) {
		t.Error("a rendered profile does not render the same after it is read back")
	}
}
