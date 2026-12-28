package handler

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

func requestPreconditions(h http.Header, prefix string) [4]string {
	return [4]string{
		h.Get(prefix + "If-Match"),
		h.Get(prefix + "If-Unmodified-Since"),
		h.Get(prefix + "If-None-Match"),
		h.Get(prefix + "If-Modified-Since"),
	}
}

func failedPrecondition(obj *backend.Object, conditions [4]string) string {
	if obj == nil {
		if conditions[0] != "" {
			return "If-Match"
		}
		return ""
	}
	failed, status := evaluatePreconditions(
		obj,
		conditions[0],
		conditions[1],
		conditions[2],
		conditions[3],
	)
	if !failed {
		return ""
	}
	if status == 304 {
		if conditions[2] != "" {
			return "If-None-Match"
		}
		return "If-Modified-Since"
	}
	if conditions[0] != "" {
		return "If-Match"
	}
	return "If-Unmodified-Since"
}

func (h *Handler) renameObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	const header = "x-amz-rename-source"
	if !strings.HasSuffix(bucket, "--x-s3") {
		if r.Header.Values(header) == nil {
			backend.WriteDetailedError(w, 501, backend.ErrorResponse{
				Code:           "NotImplemented",
				QueryParameter: "renameObject",
				Message:        "A query parameter you provided implies functionality that is not implemented",
			})
		} else {
			backend.WriteDetailedError(
				w,
				501,
				backend.ErrorResponse{
					Code:    "NotImplemented",
					Header:  header,
					Message: "A header you provided implies functionality that is not implemented",
				},
			)
		}
		return
	}
	if r.Header.Values(header) == nil {
		backend.WriteError(
			w,
			400,
			"InvalidRequest",
			"The request is missing the x-amz-rename-source header.",
		)
		return
	}
	raw := r.Header.Get(header)
	source, err := url.PathUnescape(raw)
	if err != nil || source == "" || len(source) > 1024 {
		backend.WriteInvalidArgument(w, header, &raw, "Invalid rename source object key")
		return
	}
	if strings.HasSuffix(source, "/") || strings.HasSuffix(key, "/") {
		backend.WriteError(
			w,
			400,
			"InvalidRequest",
			"Both Key and SourceKey must not end in the delimiter",
		)
		return
	}
	if !h.checkAccess(r, bucket, "s3express:CreateSession", source) {
		backend.WriteError(w, 403, "AccessDenied", "Access Denied")
		return
	}
	req := backend.RenameRequest{
		Source:                source,
		Destination:           key,
		SourceConditions:      requestPreconditions(r.Header, header+"-"),
		DestinationConditions: requestPreconditions(r.Header, ""),
	}
	condition, err := h.backend.RenameObject(
		bucket,
		r.Header.Get("x-amz-client-token"),
		req,
		failedPrecondition,
	)
	switch err {
	case nil:
		w.WriteHeader(200)
	case backend.ErrTokenMismatch:
		backend.WriteError(
			w,
			400,
			"IdempotentParameterMismatch",
			"Parameters on this idempotent request are inconsistent with parameters used in previous request(s).",
		)
	case backend.ErrObjectNotFound:
		backend.WriteDetailedError(w, 404, backend.ErrorResponse{Code: "NoSuchKey", Key: source})
	case backend.ErrBucketNotFound:
		backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist.")
	case backend.ErrPreconditionFailed:
		backend.WriteDetailedError(
			w,
			412,
			backend.ErrorResponse{Code: "PreconditionFailed", Condition: condition},
		)
	default:
		writeNotImplemented(w)
	}
}
