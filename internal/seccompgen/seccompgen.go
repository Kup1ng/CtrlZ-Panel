// Package seccompgen turns moby's default seccomp profile into the profile the Compose file gives every container that has a network
// namespace of its own (p6-ops 9.5, deploy/compose/seccomp.json).
//
// Why a profile at all: Ubuntu's mitigation of CVE-2026-98432 drops IPv4 TCP that carries IP options at the host's nftables hooks, but a
// container past its seccomp profile can still set IP_OPTIONS on a socket and send such packets inside its own namespace and across its
// bridge. The profile closes that door at the syscall, and it keeps everything else moby's default allows, so no service has to be
// ported. The input is moby's own Go package (github.com/moby/profiles/seccomp), at the version the docker-ce of the release uses, so a
// new Docker brings a new default through a version bump and a regenerated file, not through a hand-edited JSON.
//
// The package has no I/O. The command (tools/genseccomp) supplies the base profile and writes the file; the tests judge the rules.
package seccompgen

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/moby/profiles/seccomp"
	"github.com/opencontainers/runtime-spec/specs-go"
)

// Argument positions of setsockopt(fd, level, optname, optval, optlen).
const (
	argLevel   = 1
	argOptname = 2
)

// The one pair the profile refuses: level IPPROTO_IP (0) with optname IP_OPTIONS (4).
const (
	levelIP    = 0
	optOptions = 4
	// optOptionsBit is the one bit of IP_OPTIONS (4 is 0b100).
	optOptionsBit = 2
)

// ioUringCalls returns the three io_uring syscalls. SOCKET_URING_OP_SETSOCKOPT of io_uring on a 6.8 kernel (Ubuntu 24.04) sets a socket option
// with no seccomp check, so none may be allowed. moby's profile already leaves them out; Transform only checks that it still does. A function
// and not a package variable: the repository holds no package-level mutable state (internal/lint TestNoPackageLevelMutableState).
func ioUringCalls() []string {
	return []string{"io_uring_setup", "io_uring_enter", "io_uring_register"}
}

// Transform makes the three changes of p6-ops 9.5 to p, which must be a fresh moby default profile (it is changed in place), and fails when
// one of them cannot be made: a profile that no longer has the shape this generator knows is a reason to read the new moby default, not
// to ship a file that quietly lacks the rule.
func Transform(p *seccomp.Seccomp) error {
	// 1. x86_64 alone. moby maps it to SCMP_ARCH_X86 and SCMP_ARCH_X32, and with them a 64-bit process can call
	//    socketcall(SYS_SETSOCKOPT) through int $0x80, whose level and option sit behind a pointer that seccomp cannot read.
	hasX86 := false
	for _, a := range p.ArchMap {
		if a.Arch == specs.ArchX86_64 {
			hasX86 = true
		}
	}
	if !hasX86 {
		return errors.New("seccompgen: the base profile has no archMap entry for SCMP_ARCH_X86_64")
	}
	p.ArchMap = nil
	p.Architectures = []specs.Arch{specs.ArchX86_64}

	// 3 (checked first, it only reads). No io_uring call in any allow rule.
	if err := checkNoIOUring(p); err != nil {
		return err
	}

	// 2. setsockopt leaves every rule that allows it without a condition, and comes back only by the per-bit rules.
	removed := 0
	kept := p.Syscalls[:0]
	for _, s := range p.Syscalls {
		if s.Action == specs.ActAllow && len(s.Args) == 0 {
			var names []string
			for _, n := range s.Names {
				if n == "setsockopt" {
					removed++
					continue
				}
				names = append(names, n)
			}
			s.Names = names
			if s.Name == "setsockopt" {
				s.Name = ""
				removed++
			}
			if len(s.Names) == 0 && s.Name == "" {
				continue // the rule held setsockopt alone
			}
		}
		kept = append(kept, s)
	}
	p.Syscalls = kept
	if removed == 0 {
		return errors.New("seccompgen: no unconditional rule of the base profile allows setsockopt, so the base changed shape; read moby's new default before generating")
	}
	p.Syscalls = append(p.Syscalls, setsockoptRules()...)
	return Verify(p)
}

func checkNoIOUring(p *seccomp.Seccomp) error {
	for _, s := range p.Syscalls {
		if s.Action != specs.ActAllow {
			continue
		}
		for _, n := range append([]string{s.Name}, s.Names...) {
			for _, u := range ioUringCalls() {
				if n == u {
					return fmt.Errorf("seccompgen: the base profile allows %s, which sets a socket option past seccomp", u)
				}
			}
		}
	}
	return nil
}

// setsockoptRules are the allow rules whose union is every setsockopt call but the refused pair.
//
// The kernel reads level and optname as int, while seccomp compares the whole 64-bit register, so a rule on the whole value (level != 0)
// would let level 0x100000000 through as 0. SCMP_CMP_MASKED_EQ is the one comparison that can ignore the high half, hence one rule per bit:
//
//   - for each bit b of level (0 to 31): allow when bit b is set, so any level but 0 passes;
//   - with the low half of level equal to 0: allow when bit 2 of optname is clear, and, for each other bit b, allow when bit b is set.
//     Of the optnames only the one whose low half is exactly 4 has bit 2 set and no other bit set, and that is the one refused.
//
// No unconditional allow of setsockopt stands beside these: the spec does not rely on which of the two libseccomp keeps.
func setsockoptRules() []*seccomp.Syscall {
	rule := func(args ...specs.LinuxSeccompArg) *seccomp.Syscall {
		return &seccomp.Syscall{LinuxSyscall: specs.LinuxSyscall{Names: []string{"setsockopt"}, Action: specs.ActAllow, Args: args}}
	}
	maskedEq := func(idx uint, mask, datum uint64) specs.LinuxSeccompArg {
		// runtime-spec's Value is libseccomp's datum_a (the mask) and ValueTwo its datum_b (the value compared with).
		return specs.LinuxSeccompArg{Index: idx, Value: mask, ValueTwo: datum, Op: specs.OpMaskedEqual}
	}
	var out []*seccomp.Syscall
	for b := uint(0); b < 32; b++ {
		out = append(out, rule(maskedEq(argLevel, 1<<b, 1<<b)))
	}
	levelIsIP := maskedEq(argLevel, 0xffffffff, levelIP)
	out = append(out, rule(levelIsIP, maskedEq(argOptname, 1<<optOptionsBit, 0)))
	for b := uint(0); b < 32; b++ {
		if b == optOptionsBit {
			continue
		}
		out = append(out, rule(levelIsIP, maskedEq(argOptname, 1<<b, 1<<b)))
	}
	return out
}

// Verify judges the properties the Compose test and the generator both need, whatever produced p: x86_64 alone and no archMap, setsockopt
// in no unconditional allow rule and in exactly the per-bit rules, no io_uring call in an allow rule, and the default action an errno.
func Verify(p *seccomp.Seccomp) error {
	if len(p.ArchMap) != 0 {
		return errors.New("seccompgen: the profile has an archMap")
	}
	if len(p.Architectures) != 1 || p.Architectures[0] != specs.ArchX86_64 {
		return fmt.Errorf("seccompgen: architectures are %v, want SCMP_ARCH_X86_64 alone", p.Architectures)
	}
	if p.DefaultAction != specs.ActErrno {
		return fmt.Errorf("seccompgen: the default action is %s, want SCMP_ACT_ERRNO", p.DefaultAction)
	}
	if err := checkNoIOUring(p); err != nil {
		return err
	}
	var perBit []*seccomp.Syscall
	for _, s := range p.Syscalls {
		if s.Action != specs.ActAllow {
			continue
		}
		for _, n := range append([]string{s.Name}, s.Names...) {
			if n != "setsockopt" {
				continue
			}
			if len(s.Args) == 0 {
				return errors.New("seccompgen: setsockopt is allowed with no condition")
			}
			if len(s.Names) != 1 || s.Name != "" {
				return errors.New("seccompgen: a setsockopt rule shares its entry with another name")
			}
			perBit = append(perBit, s)
		}
	}
	want := setsockoptRules()
	if len(perBit) != len(want) {
		return fmt.Errorf("seccompgen: %d setsockopt rules, want %d", len(perBit), len(want))
	}
	got, err := ruleKeys(perBit)
	if err != nil {
		return err
	}
	exp, err := ruleKeys(want)
	if err != nil {
		return err
	}
	for i := range got {
		if got[i] != exp[i] {
			return fmt.Errorf("seccompgen: a setsockopt rule differs from the per-bit rules: %s", got[i])
		}
	}
	return nil
}

func ruleKeys(rules []*seccomp.Syscall) ([]string, error) {
	keys := make([]string, 0, len(rules))
	for _, r := range rules {
		b, err := json.Marshal(r)
		if err != nil {
			return nil, fmt.Errorf("seccompgen: %w", err)
		}
		keys = append(keys, string(b))
	}
	sort.Strings(keys)
	return keys, nil
}

// Render writes p as the committed file: the same indented JSON moby's own default.json has, one newline at the end.
func Render(p *seccomp.Seccomp) ([]byte, error) {
	b, err := json.MarshalIndent(p, "", "\t")
	if err != nil {
		return nil, fmt.Errorf("seccompgen: %w", err)
	}
	return append(b, '\n'), nil
}

// Parse reads a rendered profile back, for Verify of a committed file.
func Parse(b []byte) (*seccomp.Seccomp, error) {
	var p seccomp.Seccomp
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("seccompgen: %w", err)
	}
	return &p, nil
}
