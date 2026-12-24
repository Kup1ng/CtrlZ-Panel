package catalog

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
)

// Anchor is the `--last LINE:HASH` of 9.4: the newest line the owner trusts, taken from the off-site machine. Nothing after it is
// trusted, and a chain that ends under an older key is taken only with one.
type Anchor struct {
	N    int64
	Hash string
}

// Chain is a verified catalog.
type Chain struct {
	Lines []Line
	// Hashes[i] is the hash of Lines[i]'s text.
	Hashes []string
	// Ignored counts the lines after the anchor that were left out, and TornTail says the last file ended in a line without its
	// newline, which is ignored (9.1).
	Ignored  int
	TornTail bool
	// IgnoredObjects are the object paths that the lines after the anchor name, read from text that nothing signed: a path is a name in a set and is never
	// opened. A repository that holds an object only such a line names is the ordinary state after a compromise (the pull went on, or a thief wrote), so
	// the object is left out and counted, not a problem; an object that no line names at all is still one (C1R-SEC-r1-1).
	IgnoredObjects map[string]bool
	// Key is the public half that signed the last line trusted.
	Key ed25519.PublicKey
}

// Last is the newest line, which a pull acknowledges.
func (c *Chain) Last() (Line, string, bool) {
	if len(c.Lines) == 0 {
		return Line{}, "", false
	}
	i := len(c.Lines) - 1
	return c.Lines[i], c.Hashes[i], true
}

// Errors of a verification, each its own so a caller (and an alert) names the cause.
var (
	ErrEmpty      = errors.New("catalog: the catalog has no line")
	ErrChain      = errors.New("catalog: a line does not follow the one before it")
	ErrSignature  = errors.New("catalog: a line is not signed by a key that verify.pub leads to")
	ErrKeyEnd     = errors.New("catalog: the chain ends under a key older than the newest one in verify.pub; take it with --last")
	ErrAnchor     = errors.New("catalog: the chain does not hold the line that --last names")
	ErrOtherSys   = errors.New("catalog: the lines name more than one PostgreSQL system")
	ErrTornMiddle = errors.New("catalog: a file other than the newest ends in a torn line")
)

// Verify checks a catalog given as the bytes of its monthly files, oldest first. keys is verify.pub (oldest first).
//
// The first kept line must be signed by some key of verify.pub (older lines aged out, so its prev cannot be checked). Each later
// line is signed by the key in force, and the key changes only at a `key` line, which the old key signs. Unless an anchor is
// given, the newest key of verify.pub must have been in force at some line, so a chain forged under a retired or stolen key
// that the owner no longer holds ends in ErrKeyEnd.
func Verify(files [][]byte, keys []ed25519.PublicKey, last *Anchor) (*Chain, error) {
	if len(keys) == 0 {
		return nil, errors.New("catalog: no verify key")
	}
	var c Chain
	var cur ed25519.PublicKey
	reachedNewest := false
	newest := keys[len(keys)-1]
	var sys string
	for fi, f := range files {
		rest := f
		for len(rest) > 0 {
			i := bytes.IndexByte(rest, '\n')
			if i < 0 {
				// A last line without its newline is a write that was cut: the reader ignores it, and only the newest file may have one.
				if fi != len(files)-1 {
					return nil, ErrTornMiddle
				}
				c.TornTail = true
				break
			}
			text := rest[:i]
			rest = rest[i+1:]
			ln, err := ParseLine(text)
			if err != nil {
				return nil, err
			}
			h := Hash(text)
			if len(c.Lines) > 0 {
				prev := c.Lines[len(c.Lines)-1]
				if ln.N != prev.N+1 || ln.Prev != c.Hashes[len(c.Hashes)-1] {
					return nil, fmt.Errorf("%w (line %d)", ErrChain, ln.N)
				}
				if ln.SysID != sys {
					return nil, ErrOtherSys
				}
			} else {
				sys = ln.SysID
				// Which key of verify.pub opens the chain.
				for _, k := range keys {
					if lineVerifies(ln, k) {
						cur = k
						break
					}
				}
				if cur == nil {
					return nil, fmt.Errorf("%w (line %d)", ErrSignature, ln.N)
				}
			}
			if !lineVerifies(ln, cur) {
				return nil, fmt.Errorf("%w (line %d)", ErrSignature, ln.N)
			}
			if cur.Equal(newest) {
				reachedNewest = true
			}
			c.Lines = append(c.Lines, ln)
			c.Hashes = append(c.Hashes, h)
			if ln.Kind == KindKey {
				// A key line only names the next key. It does not count as the newest key being in force: a holder of a retired
				// half could end a forged chain with a key line that names the newest half, which is public. The newest half has
				// to sign a line of its own (the check above, on a later line), or the chain is taken only with --last (9.4).
				next, _ := ParsePublicKey(ln.NewKey) // Validate has judged it
				cur = next
			}
			if last != nil && ln.N == last.N {
				if h != last.Hash {
					return nil, ErrAnchor
				}
				// Nothing after the anchor is trusted: count what is left and stop.
				c.Key = cur
				c.Ignored = countLines(rest) + countRemaining(files[fi+1:])
				c.IgnoredObjects = objectsAfter(rest, files[fi+1:])
				return &c, nil
			}
		}
	}
	if len(c.Lines) == 0 {
		return nil, ErrEmpty
	}
	if last != nil {
		return nil, ErrAnchor
	}
	if !reachedNewest {
		return nil, ErrKeyEnd
	}
	c.Key = cur
	return &c, nil
}

func lineVerifies(l Line, k ed25519.PublicKey) bool {
	sig, err := base64.StdEncoding.DecodeString(l.Sig)
	if err != nil {
		return false
	}
	msg, err := l.signedBytes()
	if err != nil {
		return false
	}
	return ed25519.Verify(k, msg, sig)
}

// objectsAfter collects the object paths of the lines past the anchor. A line that does not parse names nothing, so its object stays one that no line names.
func objectsAfter(rest []byte, later [][]byte) map[string]bool {
	out := map[string]bool{}
	for _, f := range append([][]byte{rest}, later...) {
		for len(f) > 0 {
			i := bytes.IndexByte(f, '\n')
			if i < 0 {
				break // a torn tail is not a line
			}
			text := f[:i]
			f = f[i+1:]
			if ln, err := ParseLine(text); err == nil && ln.Kind.HasObject() {
				out[ObjectPath(ln)] = true
			}
		}
	}
	return out
}

func countLines(b []byte) int { return bytes.Count(b, []byte{'\n'}) }

func countRemaining(files [][]byte) int {
	n := 0
	for _, f := range files {
		n += countLines(f)
	}
	return n
}

// IsPrefix reports whether old is a byte prefix of next, which the pull demands of the stored copy of each catalog file against
// the one it fetched: a chain rewritten in the past is not a prefix (9.5 step 1).
func IsPrefix(old, next []byte) bool { return bytes.HasPrefix(next, old) }
