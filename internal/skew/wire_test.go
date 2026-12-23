package skew_test

// Node N-1 with panel N and node N with panel N-1. Both sides compile the same shared module, so each pair is "the shared of one release
// reads and judges what the shared of the other wrote".

import (
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	_ "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	_ "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/enroll/v1"
	_ "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	_ "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1"
	_ "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	_ "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	_ "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
)

type wireRecord struct {
	Schema   schemaRecord              `json:"schema"`
	Limits   map[string]string         `json:"limits"`
	Vectors  []string                  `json:"vectors"`
	Messages map[string]*messageRecord `json:"messages"`
}

// schemaRecord is the part of the proto descriptors that decides whether bytes of one release decode in the other.
type schemaRecord struct {
	// Messages maps a message to its fields by number.
	Messages map[string]map[string]string `json:"messages"`
	// Enums maps an enum to its numbers.
	Enums map[string][]string `json:"enums"`
	// RPCs maps a method to what it takes and gives.
	RPCs map[string]string `json:"rpcs"`
}

func wireSchema() schemaRecord {
	s := schemaRecord{Messages: map[string]map[string]string{}, Enums: map[string][]string{}, RPCs: map[string]string{}}
	walkEnums := func(es protoreflect.EnumDescriptors) {
		for i := range es.Len() {
			e := es.Get(i)
			for j := range e.Values().Len() {
				s.Enums[string(e.FullName())] = append(s.Enums[string(e.FullName())], strconv.Itoa(int(e.Values().Get(j).Number())))
			}
		}
	}
	var walkMessages func(ms protoreflect.MessageDescriptors)
	walkMessages = func(ms protoreflect.MessageDescriptors) {
		for i := range ms.Len() {
			m := ms.Get(i)
			fields := map[string]string{}
			for j := range m.Fields().Len() {
				f := m.Fields().Get(j)
				d := f.Cardinality().String() + " " + f.Kind().String()
				if f.Message() != nil {
					d += " " + string(f.Message().FullName())
				}
				if f.Enum() != nil {
					d += " " + string(f.Enum().FullName())
				}
				if o := f.ContainingOneof(); o != nil && !o.IsSynthetic() {
					d += " oneof " + string(o.Name())
				}
				fields[strconv.Itoa(int(f.Number()))] = d
			}
			s.Messages[string(m.FullName())] = fields
			walkMessages(m.Messages())
			walkEnums(m.Enums())
		}
	}
	protoregistry.GlobalFiles.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		if !strings.HasPrefix(fd.Path(), "ctrlz/") {
			return true
		}
		walkMessages(fd.Messages())
		walkEnums(fd.Enums())
		for i := range fd.Services().Len() {
			svc := fd.Services().Get(i)
			for j := range svc.Methods().Len() {
				m := svc.Methods().Get(j)
				s.RPCs[string(m.FullName())] = fmt.Sprintf("%s %t %s %t", m.Input().FullName(), m.IsStreamingClient(), m.Output().FullName(), m.IsStreamingServer())
			}
		}
		return true
	})
	return s
}

// Catches: a field renumbered, retyped or removed, a method removed or changed, and a new enum value or oneof member, which the
// validators and switches of release N-1 refuse or read as nothing (p7-admin-ops 10.1: a field the panel needs is understood by nodes one
// release earlier). A new field outside a oneof is not reported: protobuf skips it.
func TestWireSchemaKeepsThePreviousRelease(t *testing.T) {
	var prev wireRecord
	loadPrevious(t, "wire.json", &prev)
	if len(prev.Schema.Messages) < 20 || len(prev.Schema.Enums) < 5 || len(prev.Schema.RPCs) < 5 {
		t.Fatalf("the record holds %d messages, %d enums and %d methods", len(prev.Schema.Messages), len(prev.Schema.Enums), len(prev.Schema.RPCs))
	}
	now := wireSchema()
	found := map[string]string{}
	for name, fields := range prev.Schema.Messages {
		cur, ok := now.Messages[name]
		if !ok {
			found[name] = "the message is gone"
			continue
		}
		oneofs := map[string]bool{}
		for n, d := range fields {
			if cur[n] != d {
				found[name+"#"+n] = fmt.Sprintf("field was %q and is %q", d, cur[n])
			}
			if _, o, ok := strings.Cut(d, " oneof "); ok {
				oneofs[o] = true
			}
		}
		for n, d := range cur {
			if _, o, ok := strings.Cut(d, " oneof "); ok && oneofs[o] && fields[n] == "" {
				found[name+"#"+n] = "a new member of oneof " + o + ": release N-1 reads the message as having none"
			}
		}
	}
	for name, values := range prev.Schema.Enums {
		have, want := map[string]bool{}, map[string]bool{}
		for _, v := range now.Enums[name] {
			have[v] = true
		}
		for _, v := range values {
			want[v] = true
			if !have[v] {
				found[name+"="+v] = "the value is gone"
			}
		}
		for v := range have {
			if !want[v] {
				found[name+"="+v] = "a new value, which release N-1 does not know"
			}
		}
	}
	for name, sig := range prev.Schema.RPCs {
		if now.RPCs[name] != sig {
			found[name] = fmt.Sprintf("method was %q and is %q", sig, now.RPCs[name])
		}
	}
	judge(t, "schema", found)
}

// Catches: a size or count limit, a format version or another number of the wire packages changed: the release with the smaller number
// refuses what the other one writes.
func TestLimitsOfThePreviousReleaseAreUnchanged(t *testing.T) {
	var prev wireRecord
	loadPrevious(t, "wire.json", &prev)
	if len(prev.Limits) < 20 {
		t.Fatalf("the record holds %d limits", len(prev.Limits))
	}
	now, err := limits(os.DirFS(repoRoot))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for name, v := range prev.Limits {
		if now[name] != v {
			found[name] = fmt.Sprintf("was %s and is %q", v, now[name])
		}
	}
	judge(t, "limit", found)
}

// Catches: a golden case of release N-1 changed or removed. shared's own tests hold this tree to its vectors, so with the old cases still
// among them this tree gives release N-1's answer for every one (the evaluator, the blob and table formats, and the validators of the
// pair table, the telemetry, the catalog reference and the sealed spool).
func TestGoldenVectorsOfThePreviousReleaseStillHold(t *testing.T) {
	var prev wireRecord
	loadPrevious(t, "wire.json", &prev)
	if len(prev.Vectors) < 1000 {
		t.Fatalf("the record holds %d vector cases", len(prev.Vectors))
	}
	now, err := vectorCases(os.DirFS(repoRoot))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, l := range now {
		have[l] = true
	}
	found := map[string]string{}
	for _, l := range prev.Vectors {
		if !have[l] {
			_, name, _ := strings.Cut(l, " ")
			found[name] = "the case of release N-1 is changed or gone"
		}
	}
	judge(t, "vector", found)
}

// Catches: a validator made stricter (this release refuses a message release N-1 sends) or looser (release N-1 refuses a message this
// release now takes for good and may send). The seeds are messages release N-1 built; a mutant is one change of one field, and the
// verdicts on the mutants are release N-1's own.
func TestMessagesAreJudgedAsThePreviousReleaseJudgedThem(t *testing.T) {
	var prev wireRecord
	loadPrevious(t, "wire.json", &prev)
	found := map[string]string{}
	judged := 0
	for _, k := range messageKinds() {
		rec := prev.Messages[k.name]
		if rec == nil {
			// A kind added to the list after the recording has no verdicts of release N-1.
			t.Errorf("%s has no record: record again on the commit of release N-1", k.name)
			continue
		}
		raw, err := hex.DecodeString(rec.Seed)
		if err != nil {
			t.Fatal(err)
		}
		seed := k.new()
		if err := proto.Unmarshal(raw, seed); err != nil {
			found[k.name] = "the message of release N-1 does not decode"
			continue
		}
		if err := k.check(seed); err != nil {
			found[k.name] = "the message of release N-1 is refused: " + err.Error()
			continue
		}
		byID := map[string]func(protoreflect.Message){}
		for _, m := range mutants(seed.ProtoReflect()) {
			byID[m.id] = m.apply
		}
		for _, list := range []struct {
			ids      []string
			accepted bool
		}{{rec.Accepted, true}, {rec.Refused, false}} {
			for _, id := range list.ids {
				apply, ok := byID[id]
				if !ok {
					found[k.name+" "+id] = "the field release N-1 judged is gone"
					continue
				}
				c := proto.Clone(seed)
				apply(c.ProtoReflect())
				judged++
				switch err := k.check(c); {
				case list.accepted && err != nil:
					found[k.name+" "+id] = "release N-1 accepted it and this release refuses it: " + err.Error()
				case !list.accepted && err == nil:
					found[k.name+" "+id] = "release N-1 refused it and this release accepts it: a sender of this release may be refused by N-1"
				}
			}
		}
	}
	if judged < 500 {
		t.Errorf("only %d mutants were judged", judged)
	}
	judge(t, "message", found)
}
