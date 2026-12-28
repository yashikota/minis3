package handler

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/yashikota/minis3/internal/backend"
)

// getUploadPart resolves an upload ID before interpreting a range relative to
// that part. A completed upload must still refer to the version it produced.
func (h *Handler) getUploadPart(w http.ResponseWriter, r *http.Request, bucket, key string) {
	q := r.URL.Query()
	id, raw := q.Get("uploadId"), q.Get("partNumber")
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 10000 {
		backend.WriteInvalidArgument(
			w,
			"partNumber",
			&raw,
			"Part number must be an integer between 1 and 10000, inclusive",
		)
		return
	}
	for _, param := range []struct{ name, value string }{{"x-amz-request-payer", "requester"}, {"x-amz-checksum-mode", "ENABLED"}} {
		if v := r.Header.Get(param.name); v != "" && v != param.value {
			backend.WriteInvalidArgument(w, param.name, &v, "Value for "+param.name+" is invalid.")
			return
		}
	}
	if _, ok := h.backend.GetBucket(bucket); !ok {
		backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist")
		return
	}
	var data []byte
	var part *backend.ObjectPart
	var obj *backend.Object
	state := "IN_PROGRESS"
	if u, ok := h.backend.GetUpload(id); ok && u.Bucket == bucket && u.Key == key {
		obj = &backend.Object{
			ChecksumAlgorithm:    u.ChecksumAlgorithm,
			StorageClass:         u.StorageClass,
			ServerSideEncryption: u.ServerSideEncryption,
			SSEKMSKeyId:          u.SSEKMSKeyId,
			SSECustomerAlgorithm: u.SSECustomerAlgorithm,
			SSECustomerKeyMD5:    u.SSECustomerKeyMD5,
		}
		if p := u.Parts[n]; p != nil {
			data = p.Data
			part = new(p.ObjectPart(n))
		}
	} else if done, ok := h.backend.GetCompletedUploadObject(bucket, key, id); ok {
		state = "COMPLETED"
		obj = done
		if done.SparseUpload {
			backend.WriteError(
				w,
				405,
				"UnsupportedOperation",
				"GetPart is not supported for this object because its multipart upload was completed with non-consecutive part numbers. Use GetObject instead.",
			)
			return
		}
		data, _, part, _ = getPartData(done, n)
	} else {
		backend.WriteError(
			w,
			404,
			"NoSuchUpload",
			"The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or deleted.",
		)
		return
	}
	if h.validateSSECAccess(w, r, obj) {
		return
	}
	if part == nil {
		backend.WriteDetailedError(
			w,
			404,
			backend.ErrorResponse{
				Code:       "NoSuchPart",
				Message:    "The specified part does not exist.",
				UploadId:   &id,
				PartNumber: n,
			},
		)
		return
	}
	status := 200
	size := int64(len(data))
	if v := r.Header.Get("Range"); v != "" {
		start, end, err := parseRangeHeader(v, size)
		if errors.Is(err, errRangeIgnored) {
			backend.WriteInvalidArgument(w, "range", &v, "The requested range is not valid.")
			return
		}
		if err != nil {
			backend.WriteDetailedError(
				w,
				416,
				backend.ErrorResponse{
					Code:             "InvalidRange",
					Message:          "The requested range is not satisfiable",
					RangeRequested:   v,
					ActualObjectSize: &size,
				},
			)
			return
		}
		data = data[start : end+1]
		status = 206
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, size))
	}
	if int64(len(data)) == size {
		if obj.ChecksumAlgorithm == "" ||
			(obj.ChecksumAlgorithm == "CRC64NVME" && part.ChecksumCRC64NVME == "") {
			part.ChecksumCRC64NVME, _ = backend.ComputeChecksumBase64("CRC64NVME", data)
		}
		setPartChecksumResponseHeaders(w, "", part)
	}
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("ETag", part.ETag)
	w.Header().Set("x-amz-multipart-upload-status", state)
	if obj.StorageClass == "" {
		obj.StorageClass = "STANDARD"
	}
	w.Header().Set("x-amz-storage-class", obj.StorageClass)
	if obj.ServerSideEncryption != "" {
		w.Header().Set(encryptionHeader, obj.ServerSideEncryption)
	}
	if obj.SSEKMSKeyId != "" {
		w.Header().Set(encryptionHeader+"-aws-kms-key-id", obj.SSEKMSKeyId)
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
