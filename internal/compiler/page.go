package compiler

import (
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// pageOf is the BlockPage of a profile (P4b 6.2): its row, or the default page when the profile has none. The page of a row the
// validator refuses is the default page as well, and refused says so, so the caller raises the alert: a bad row must not stop the
// profile from compiling or leave its users with no page.
func pageOf(profile uuid.UUID, row *store.CompilerBlockPage) (page *policyv1.BlockPage, refused bool) {
	def := &policyv1.BlockPage{ProfileId: profile[:], UnblockMode: policyv1.UnblockMode_UNBLOCK_MODE_NONE}
	if row == nil {
		return def, false
	}
	p := &policyv1.BlockPage{Title: row.Title, Message: row.Message, ProfileId: profile[:], UnblockUrl: row.UnblockURL}
	switch row.UnblockMode {
	case "default":
		p.UnblockMode = policyv1.UnblockMode_UNBLOCK_MODE_REQUEST
	case "custom":
		p.UnblockMode = policyv1.UnblockMode_UNBLOCK_MODE_URL
	default:
		p.UnblockMode = policyv1.UnblockMode_UNBLOCK_MODE_NONE
	}
	if len(row.Logo) != 0 {
		sum := sha256.Sum256(row.Logo)
		p.Logo, p.LogoHash = row.Logo, sum[:]
	}
	if wire.ValidateBlockPage(p) != nil {
		return def, true
	}
	return p, false
}

// pageBlob encodes a BlockPage as the blob a node fetches: the deterministic bytes of the message, so the same page is one hash
// on every panel and a page two profiles share is one file.
func pageBlob(p *policyv1.BlockPage) (*Profile, error) {
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(p)
	if err != nil {
		return nil, err
	}
	if len(data) > wire.MaxBlockPageBlob {
		return nil, errPageSize
	}
	h := sha256.Sum256(data)
	return &Profile{Bytes: data, Hash: h[:], Page: true}, nil
}

// pageHashOf is the block page a stack's merged options name, nil for none. The record binds that blob as it binds its profile
// blobs (6.2: a page is bound while a bound profile blob names it), so the compiler counts it with them and names it in
// del_blobs only when the last stack that named it is gone.
func pageHashOf(s *policyv1.StackRecord) []byte {
	if s == nil {
		return nil
	}
	o, err := blob.ParseOptions(s.MergedOptions)
	if err != nil || o.BlockResponse != blob.BlockBranded || o.BlockPageHash == [32]byte{} {
		return nil
	}
	return o.BlockPageHash[:]
}

var errPageSize = errors.New("compiler: the block page does not fit a blob")

// pageSet is the hashes of the block pages the stacks of the records name.
func pageSet(recs []*policyv1.EndpointRecord) map[string]bool {
	out := map[string]bool{}
	add := func(s *policyv1.StackRecord) {
		if h := pageHashOf(s); h != nil {
			out[string(h)] = true
		}
	}
	for _, e := range recs {
		add(e.Base)
		for _, w := range e.GetSchedule().GetWindows() {
			add(w.Stack)
		}
		for _, c := range e.Clients {
			add(c.Stack)
		}
	}
	return out
}
