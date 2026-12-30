package geoip

import (
	"errors"
	"math"
	"unicode/utf8"

	"github.com/oschwald/maxminddb-golang/v2/mmdbdata"
)

// errRecord is every reason a record is refused. The caller maps it to ReasonRecord and nothing
// of the file reaches a message.
var errRecord = errors.New("geoip: bad record")

// role is what the position of a value in its record asks of it (10.1).
type role uint8

const (
	roleNone    role = iota
	roleRecord       // the top of the record
	roleCountry      // the value of country, registered_country or represented_country
	roleISO          // iso_code inside one of those: two ASCII capital letters
	roleASN          // autonomous_system_number: an unsigned integer of 32 bits
)

// recordJudge judges one data record in place, as a cursor unmarshaler, and not as a decoded value.
//
// Why not Decode into an any, as the first version did: the library gives each such decode a fresh
// budget of its own, so a file of a million small records that all point at one large shared map
// cost the whole map once per record, minutes of work from a file of a few megabytes (G0-r3-1). Here
// a container is measured by its declared size before it is opened and refused when it does not fit
// in the 64 values the record has left, so a pointer to a large value costs one comparison and the
// work of a record is at most 64 steps whatever the file points at.
type recordJudge struct {
	kind   Kind
	values int // map entries and array elements counted so far in this record
}

// UnmarshalMaxMindDBCursor is called by Result.Decode.
func (j *recordJudge) UnmarshalMaxMindDBCursor(c mmdbdata.Cursor) (mmdbdata.Cursor, error) {
	j.values = 0
	if k, err := c.Kind(); err != nil || k != mmdbdata.KindMap {
		return mmdbdata.Cursor{}, errRecord
	}
	return j.value(c, 0, roleRecord)
}

// The kind sets are built where they are used, not held in package variables: the repository
// allows no package-level mutable state, and a set is a small bit mask that costs nothing to build.

// value judges the value at c and returns the cursor after it.
func (j *recordJudge) value(c mmdbdata.Cursor, depth int, r role) (mmdbdata.Cursor, error) {
	if depth > maxRecordDepth {
		return mmdbdata.Cursor{}, errRecord
	}
	kind, err := c.Kind()
	if err != nil {
		return mmdbdata.Cursor{}, errRecord
	}
	switch kind {
	case mmdbdata.KindMap, mmdbdata.KindSlice:
		if r == roleISO || r == roleASN {
			return mmdbdata.Cursor{}, errRecord
		}
		// The size is read from the header only. Opening a large container makes the library
		// check all of it, which is the cost this type exists to avoid.
		if c.CheckMaxSize(mmdbdata.NewKindSet(mmdbdata.KindMap, mmdbdata.KindSlice), uint64(maxRecordValues-j.values)) != nil {
			return mmdbdata.Cursor{}, errRecord
		}
		if kind == mmdbdata.KindMap {
			return j.mapOf(c, depth, r)
		}
		return j.sliceOf(c, depth)
	case mmdbdata.KindString:
		s, next, err := c.ReadStringMaxSize(maxDecodedName)
		if err != nil || !utf8.ValidString(s) || (r == roleISO && !capitalCode(s)) {
			return mmdbdata.Cursor{}, errRecord
		}
		if r == roleASN {
			return mmdbdata.Cursor{}, errRecord
		}
		return next, nil
	}
	switch r {
	case roleISO:
		return mmdbdata.Cursor{}, errRecord
	case roleASN:
		switch kind {
		case mmdbdata.KindUint16, mmdbdata.KindUint32, mmdbdata.KindUint64, mmdbdata.KindInt32:
			n, signed, next, err := c.ReadInteger()
			if err != nil || (signed && int64(n) < 0) || n > math.MaxUint32 {
				return mmdbdata.Cursor{}, errRecord
			}
			return next, nil
		}
		return mmdbdata.Cursor{}, errRecord
	}
	// A scalar of any other kind is a value like the rest and is not read, but a byte string is
	// held to the size of a name: the decode that Verify makes copies it, once for every record
	// that points at it.
	if kind == mmdbdata.KindBytes && c.CheckMaxSize(mmdbdata.NewKindSet(mmdbdata.KindBytes), maxDecodedName) != nil {
		return mmdbdata.Cursor{}, errRecord
	}
	next, err := c.Skip()
	if err != nil {
		return mmdbdata.Cursor{}, errRecord
	}
	return next, nil
}

func (j *recordJudge) mapOf(c mmdbdata.Cursor, depth int, r role) (mmdbdata.Cursor, error) {
	m, err := c.Map()
	if err != nil {
		return mmdbdata.Cursor{}, errRecord
	}
	j.values += int(m.Size())
	var next mmdbdata.Cursor
	for {
		key, vc, ok := m.Next(next)
		if !ok {
			break
		}
		if len(key) > maxDecodedName || !utf8.Valid(key) {
			return mmdbdata.Cursor{}, errRecord
		}
		if next, err = j.value(vc, depth+1, j.childRole(r, string(key))); err != nil {
			return mmdbdata.Cursor{}, err
		}
	}
	end, err := m.End()
	if err != nil {
		return mmdbdata.Cursor{}, errRecord
	}
	return end, nil
}

func (j *recordJudge) sliceOf(c mmdbdata.Cursor, depth int) (mmdbdata.Cursor, error) {
	s, err := c.Slice()
	if err != nil {
		return mmdbdata.Cursor{}, errRecord
	}
	n, err := s.Size()
	if err != nil {
		return mmdbdata.Cursor{}, errRecord
	}
	j.values += int(n)
	var next mmdbdata.Cursor
	for {
		_, vc, ok := s.Next(next)
		if !ok {
			break
		}
		if next, err = j.value(vc, depth+1, roleNone); err != nil {
			return mmdbdata.Cursor{}, err
		}
	}
	end, err := s.End()
	if err != nil {
		return mmdbdata.Cursor{}, errRecord
	}
	return end, nil
}

// childRole is the role of the value under key, given the role of the map that holds it.
func (j *recordJudge) childRole(parent role, key string) role {
	switch parent {
	case roleRecord:
		switch j.kind {
		case KindASN:
			if key == "autonomous_system_number" {
				return roleASN
			}
		case KindCity, KindCountry:
			switch key {
			case "country", "registered_country", "represented_country":
				return roleCountry
			}
		}
	case roleCountry:
		if key == "iso_code" {
			return roleISO
		}
	}
	return roleNone
}
