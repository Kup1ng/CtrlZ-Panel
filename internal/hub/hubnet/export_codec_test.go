package hubnet

import "google.golang.org/protobuf/reflect/protoreflect"

// PackedElementsForTest lets the external test count the elements of a packed varint list.
func PackedElementsForTest(v []byte) int { return packedElements(v, protoreflect.Uint32Kind) }
