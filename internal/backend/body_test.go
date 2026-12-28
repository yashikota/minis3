package backend

import (
	"bytes"
	"errors"
	"testing"
)

func TestSegmentedCopyBoundary(t *testing.T) {
	t.Parallel()
	// Construct the logical limit with shared storage. Neither validating
	// the boundary nor reading the last bytes needs a 5 GiB allocation.
	chunk := bytes.Repeat([]byte("x"), 1<<20)
	src := &Object{Size: MaxCopySize + 1}
	for range MaxCopySize / len(chunk) {
		src.segments = append(src.segments, chunk)
	}
	src.segments = append(src.segments, []byte("!"))
	for _, span := range [][2]int64{{-1, -1}, {0, MaxCopySize}} {
		if _, err := src.CopyRange(span[0], span[1]); !errors.Is(err, ErrCopyTooLarge) {
			t.Fatalf("over-limit range %v: %v", span, err)
		}
	}
	data, err := src.CopyRange(1, MaxCopySize)
	if err != nil || data.Size() != MaxCopySize {
		t.Fatalf("at-limit range: size %d, error %v", data.Size(), err)
	}
	var end bytes.Buffer
	if _, err := data.Slice(MaxCopySize-2, MaxCopySize).
		WriteTo(&end); err != nil ||
		end.String() != "x!" {
		t.Fatalf("end range: %q, %v", end.String(), err)
	}
}

func TestMultipartBodySurvivesSourceReplacement(t *testing.T) {
	t.Parallel()
	const bucket = "copy-parts"
	b := New()
	if err := b.CreateBucket(bucket); err != nil {
		t.Fatal(err)
	}
	u, err := b.CreateMultipartUpload(bucket, "source", CreateMultipartUploadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var parts []CompletePart
	var want []byte
	for i, c := range []byte("ab") {
		data := bytes.Repeat([]byte{c}, 5<<20)
		p, err := b.UploadPart(bucket, "source", u.UploadId, i+1, data)
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, CompletePart{PartNumber: i + 1, ETag: p.ETag})
		want = append(want, data...)
	}
	src, err := b.CompleteMultipartUpload(bucket, "source", u.UploadId, parts)
	if err != nil {
		t.Fatal(err)
	}
	dst, _, err := b.CopyObject(bucket, "source", "", bucket, "copy", CopyObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(src.segments) != 2 || dst.Data != nil || dst.Size != src.Size || len(dst.Parts) != 0 {
		t.Fatalf("expected a shared single-part copy of %d bytes", src.Size)
	}
	if _, err := b.PutObject(bucket, "source", []byte("new"), PutObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	got, err := b.GetObject(bucket, "copy")
	if err != nil {
		t.Fatal(err)
	}
	expected := bytesBody(want)
	sum, _ := expected.Checksum("CRC64NVME")
	if got.ETag != expected.etag() || got.ChecksumCRC64NVME != sum {
		t.Fatal("full copy digest differs")
	}
	var crossing bytes.Buffer
	if _, err := got.Body().
		Slice(5<<20-2, 5<<20+2).
		WriteTo(&crossing); err != nil ||
		crossing.String() != "aabb" {
		t.Fatalf("cross-part range: %q, %v", crossing.String(), err)
	}
}

func TestSegmentedChecksums(t *testing.T) {
	t.Parallel()
	data := bytes.Repeat([]byte("non-aligned"), 123)
	body := Body{chunks: [][]byte{data[:5], data[5:777], data[777:]}, size: int64(len(data))}
	for _, algo := range []string{"MD5", "CRC32", "CRC32C", "CRC64NVME", "SHA1", "SHA256", "SHA512", "XXHASH3", "XXHASH64", "XXHASH128"} {
		want, _ := ComputeChecksumBase64(algo, data)
		if got, ok := body.Checksum(algo); !ok || got != want {
			t.Fatalf("%s: got %s, want %s", algo, got, want)
		}
	}
}
