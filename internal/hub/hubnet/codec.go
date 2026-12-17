package hubnet

import (
	"errors"
	"fmt"

	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The server's codec (p5-analytics 5.1). It counts before it decodes, because two bytes of wire can cost hundreds decoded: a field of an
// empty message, repeated two million times in 4 MiB, would be two million allocations the moment proto.Unmarshal ran. It walks the bytes
// by the message's descriptor and refuses a message over its row of Limits, in bytes and in occurrences of repeated and message fields at
// every depth, a packed list counting its elements. A request type without a row is refused too, so a method added to NodeHub gets a
// number when it is written (a test over the service's descriptors holds the table to the service).

// MessageLimit is one row: the most bytes of the message and the most occurrences of repeated and message fields in it, at any depth.
type MessageLimit struct {
	Bytes       int
	Occurrences int
}

// Limits are the rows of D31, by the full name of the request type. It is a function so the table is no package state.
func Limits() map[protoreflect.FullName]MessageLimit {
	return map[protoreflect.FullName]MessageLimit{
		"ctrlz.telemetry.v1.LogBatch":      {Bytes: 2<<20 + 100<<10, Occurrences: 0},
		"ctrlz.telemetry.v1.CountersBatch": {Bytes: 2<<20 + 100<<10, Occurrences: 672},
		"ctrlz.telemetry.v1.ActivityBatch": {Bytes: 4 << 20, Occurrences: 220_000},
		"ctrlz.hub.v1.NodeMessage":         {Bytes: 128 << 10, Occurrences: 4096},
		// Every other request of the service is small and has no repeated or message field.
		"ctrlz.hub.v1.FetchEntriesRequest": {Bytes: 64 << 10},
		"ctrlz.hub.v1.GetHeadRequest":      {Bytes: 64 << 10},
		"ctrlz.hub.v1.FetchBlobRequest":    {Bytes: 64 << 10},
		"ctrlz.hub.v1.GetSnapshotRequest":  {Bytes: 64 << 10},
		"ctrlz.hub.v1.FetchBundleRequest":  {Bytes: 64 << 10},
		"ctrlz.hub.v1.RenewCertRequest":    {Bytes: 64 << 10},
	}
}

// ErrOverLimit is what an Unmarshal of a message over its row returns; gRPC answers the call with it.
var ErrOverLimit = errors.New("hubnet: message over its limit")

// maxWalkDepth bounds the recursion of the walk. The request types nest a few levels; a deeper message is not one of them.
const maxWalkDepth = 32

// Codec is the proto codec with the counting before the decode. Responses are marshalled by the stock codec.
type Codec struct {
	inner encoding.CodecV2
	rows  map[protoreflect.FullName]MessageLimit
}

// NewCodec returns the codec for the NodeHub server (grpc.ForceServerCodecV2).
func NewCodec() *Codec { return &Codec{inner: encoding.GetCodecV2("proto"), rows: Limits()} }

// Name is proto: the content subtype of an ordinary gRPC call.
func (c *Codec) Name() string { return "proto" }

// Marshal writes a message the stock way.
func (c *Codec) Marshal(v any) (mem.BufferSlice, error) { return c.inner.Marshal(v) }

// Unmarshal counts, then decodes.
func (c *Codec) Unmarshal(data mem.BufferSlice, v any) error {
	m, ok := v.(proto.Message)
	if !ok {
		return c.inner.Unmarshal(data, v)
	}
	md := m.ProtoReflect().Descriptor()
	row, ok := c.rows[md.FullName()]
	if !ok {
		return fmt.Errorf("%w: %s has no row", ErrOverLimit, md.FullName())
	}
	if data.Len() > row.Bytes {
		return fmt.Errorf("%w: %d bytes of %s, at most %d", ErrOverLimit, data.Len(), md.Name(), row.Bytes)
	}
	budget := row.Occurrences
	if err := walk(data.Materialize(), md, &budget, 0); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrOverLimit, md.Name(), err)
	}
	return c.inner.Unmarshal(data, v)
}

func walk(b []byte, md protoreflect.MessageDescriptor, budget *int, depth int) error {
	if depth > maxWalkDepth {
		return errors.New("nested too deep")
	}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return errors.New("bad tag")
		}
		b = b[n:]
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return errors.New("bad field")
		}
		val := b[:m]
		b = b[m:]
		fd := md.Fields().ByNumber(num)
		switch {
		case fd == nil:
			// A field the contract does not have may be a repeated message of a later version: it costs an occurrence.
			if *budget--; *budget < 0 {
				return errors.New("too many fields")
			}
		case fd.IsList() || fd.IsMap() || fd.Message() != nil:
			if typ == protowire.BytesType && fd.IsList() && fd.Message() == nil && fd.Kind() != protoreflect.BytesKind && fd.Kind() != protoreflect.StringKind {
				// A packed list is one tag and as many elements as its bytes hold.
				v, _ := protowire.ConsumeBytes(val)
				*budget -= packedElements(v, fd.Kind())
			} else {
				*budget--
			}
			if *budget < 0 {
				return errors.New("too many repeated or message fields")
			}
			if fd.Message() != nil && typ == protowire.BytesType {
				v, _ := protowire.ConsumeBytes(val)
				if err := walk(v, fd.Message(), budget, depth+1); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// packedElements is the number of values in the bytes of a packed list of a scalar kind.
func packedElements(v []byte, k protoreflect.Kind) int {
	switch k {
	case protoreflect.Fixed32Kind, protoreflect.Sfixed32Kind, protoreflect.FloatKind:
		return len(v) / 4
	case protoreflect.Fixed64Kind, protoreflect.Sfixed64Kind, protoreflect.DoubleKind:
		return len(v) / 8
	}
	n := 0 // varints: one value ends at each byte with the high bit clear
	for _, c := range v {
		if c < 0x80 {
			n++
		}
	}
	return n
}
