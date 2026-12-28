package backend

import (
	"crypto/md5"
	"errors"
	"fmt"
	"io"
)

const MaxCopySize = 5 << 30

var ErrCopyTooLarge = errors.New("copy source exceeds maximum size")

// Body is a read-only view of immutable object bytes. Multipart copies retain
// the underlying slices even after their source is replaced or deleted.
type Body struct {
	chunks [][]byte
	size   int64
}

func bytesBody(data []byte) Body {
	return Body{chunks: [][]byte{data}, size: int64(len(data))}
}

func (o *Object) Body() Body {
	if o.segments == nil {
		return bytesBody(o.Data)
	}
	return Body{chunks: o.segments, size: o.Size}
}

func (p *PartInfo) Body() Body {
	if p.segments == nil {
		return bytesBody(p.Data)
	}
	return Body{chunks: p.segments, size: p.Size}
}

// storage keeps small multipart bodies contiguous for ordinary reads.
// Neither a single part nor a large multipart copy needs another payload allocation.
func (b Body) storage() ([]byte, [][]byte) {
	if len(b.chunks) == 1 {
		return b.chunks[0], nil
	}
	if b.size > 8<<20 {
		return nil, b.chunks
	}
	data := make([]byte, 0, b.size)
	for _, chunk := range b.chunks {
		data = append(data, chunk...)
	}
	return data, nil
}

func (b Body) Size() int64 { return b.size }

// Slice selects [start,end) without copying bytes. Clamp at EOF so a
// partially available body cannot panic when resolving stored part metadata.
func (b Body) Slice(start, end int64) Body {
	if start == 0 && end == b.size {
		return b
	}
	var result Body
	for _, chunk := range b.chunks {
		if end <= 0 || start >= end {
			break
		}
		n := int64(len(chunk))
		if start < n {
			lo, hi := max(start, 0), min(end, n)
			result.chunks = append(result.chunks, chunk[lo:hi:hi])
			result.size += hi - lo
		}
		start -= n
		end -= n
	}
	return result
}

func (b Body) WriteTo(w io.Writer) (int64, error) {
	var total int64
	for _, chunk := range b.chunks {
		n, err := w.Write(chunk)
		total += int64(n)
		if err != nil {
			return total, err
		}
		if n != len(chunk) {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (b Body) etag() string {
	h := md5.New()
	_, _ = b.WriteTo(h)
	return fmt.Sprintf("\"%x\"", h.Sum(nil))
}
