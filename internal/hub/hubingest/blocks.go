package hubingest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/klauspost/compress/zstd"
)

// A block is the rows of one table and one partition, the unit of one INSERT (5.4 step 2). It takes the next seq of its stream, which is
// the ingest_seq of its raw rows, and the token of its insert is made of that seq and of its own bytes, so a retry keeps its token and
// two different blocks never share one.
type block struct {
	tbl    table
	part   string // the partition key as text, for the one-partition rule and for a log line that names no tenant
	seq    uint64
	raw    []rawRow
	counts []countRow
	cats   []catRow
}

func (b *block) rows() int {
	switch b.tbl {
	case tableRaw:
		return len(b.raw)
	case tableCounts:
		return len(b.counts)
	case tableCats:
		return len(b.cats)
	}
	return 0
}

// partitionOf is the ClickHouse partition of a row of table t as text: the day of ts and the retention class for dns_raw, the day for
// counts_5m, the month and the retention class for agg_category (3.5). Rows of one partition go in one block, so one block is one part.
func partitionOf(t table, ts int64, ttl uint8) string {
	d := time.Unix(ts, 0).UTC()
	switch t {
	case tableRaw:
		return strconv.Itoa(int(ttl)) + "/" + d.Format("20060102")
	case tableCounts:
		return d.Format("20060102")
	default:
		return strconv.Itoa(int(ttl)) + "/" + d.Format("200601")
	}
}

// pieceMagic starts a piece file, so a file that is not one is refused and not read as blocks.
const pieceMagic = "CZPC1\n"

// zstd runs with one-way concurrency over bytes in memory, as shared/spool does: no goroutine, and a decoder that never allocates past
// what a block can be.
const maxBlockBytes = 256 << 20

type codec struct {
	enc *zstd.Encoder
	dec *zstd.Decoder
}

func newCodec() (*codec, error) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxBlockBytes))
	if err != nil {
		return nil, err
	}
	return &codec{enc: enc, dec: dec}, nil
}

// encode is the file form of the blocks of a piece: the magic, then for each block its table, seq, row count, partition and the zstd of
// its rows. It also returns the token of each block, which is made of the bytes of that block as the file holds them.
func (c *codec) encode(stream string, blocks []*block) (file []byte, tokens []string) {
	file = append(file, pieceMagic...)
	for _, b := range blocks {
		var body []byte
		switch b.tbl {
		case tableRaw:
			body = encodeRaw(b.raw)
		case tableCounts:
			body = encodeCounts(b.counts)
		default:
			body = encodeCats(b.cats)
		}
		z := c.enc.EncodeAll(body, nil)
		start := len(file)
		file = append(file, byte(b.tbl))
		file = binary.BigEndian.AppendUint64(file, b.seq)
		file = binary.BigEndian.AppendUint32(file, uint32(b.rows()))
		file = binary.BigEndian.AppendUint16(file, uint16(len(b.part)))
		file = append(file, b.part...)
		file = binary.BigEndian.AppendUint32(file, uint32(len(z)))
		file = append(file, z...)
		tokens = append(tokens, token(stream, b.seq, file[start:]))
	}
	return file, tokens
}

// token is '<stream>-<seq>-<first 16 hex digits of the SHA-256 of the block's bytes in the piece file>' (5.4 step 3).
func token(stream string, seq uint64, blockBytes []byte) string {
	sum := sha256.Sum256(blockBytes)
	return stream + "-" + strconv.FormatUint(seq, 10) + "-" + hex.EncodeToString(sum[:8])
}

var errPiece = errors.New("hubingest: the piece file is not readable")

// decode reads a piece file back into blocks and the token of each, byte for byte as encode made them.
func (c *codec) decode(stream string, file []byte) (blocks []*block, tokens []string, err error) {
	if !bytes.HasPrefix(file, []byte(pieceMagic)) {
		return nil, nil, errPiece
	}
	rest := file[len(pieceMagic):]
	for len(rest) > 0 {
		start := rest
		if len(rest) < 1+8+4+2 {
			return nil, nil, errPiece
		}
		b := &block{tbl: table(rest[0]), seq: binary.BigEndian.Uint64(rest[1:9])}
		n := int(binary.BigEndian.Uint32(rest[9:13]))
		pl := int(binary.BigEndian.Uint16(rest[13:15]))
		rest = rest[15:]
		if len(rest) < pl+4 {
			return nil, nil, errPiece
		}
		b.part, rest = string(rest[:pl]), rest[pl:]
		zl := int(binary.BigEndian.Uint32(rest[:4]))
		rest = rest[4:]
		if zl < 0 || len(rest) < zl {
			return nil, nil, errPiece
		}
		z := rest[:zl]
		rest = rest[zl:]
		body, derr := c.dec.DecodeAll(z, nil)
		if derr != nil {
			return nil, nil, fmt.Errorf("%w: %v", errPiece, derr)
		}
		switch b.tbl {
		case tableRaw:
			b.raw, derr = decodeRaw(body, n)
		case tableCounts:
			b.counts, derr = decodeCounts(body, n)
		case tableCats:
			b.cats, derr = decodeCats(body, n)
		default:
			derr = errPiece
		}
		if derr != nil {
			return nil, nil, derr
		}
		blocks = append(blocks, b)
		tokens = append(tokens, token(stream, b.seq, start[:len(start)-len(rest)]))
	}
	return blocks, tokens, nil
}
