package handler

import (
	"encoding/xml"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

const objectLockedMessage = "Access Denied because object protected by object lock."

// handleGetObjectLockConfiguration handles GetObjectLockConfiguration requests.
func (h *Handler) handleGetObjectLockConfiguration(
	w http.ResponseWriter,
	r *http.Request,
	bucketName string,
) {
	config, err := h.hooks.getObjectLockConfiguration(h, bucketName)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchBucket",
				"The specified bucket does not exist.",
			)
		} else if errors.Is(err, backend.ErrObjectLockNotEnabled) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"ObjectLockConfigurationNotFoundError",
				"Object Lock configuration does not exist for this bucket",
			)
		} else {
			backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		}
		return
	}

	config.Xmlns = backend.S3Xmlns
	h.writeLockXML(w, config)
}

// handlePutObjectLockConfiguration handles PutObjectLockConfiguration requests.
func (h *Handler) handlePutObjectLockConfiguration(
	w http.ResponseWriter,
	r *http.Request,
	bucketName string,
) {
	body, err := h.hooks.readAll(r.Body)
	if err != nil {
		backend.WriteError(
			w,
			http.StatusBadRequest,
			"InvalidRequest",
			"Failed to read request body.",
		)
		return
	}
	defer func() { _ = r.Body.Close() }()

	var config backend.ObjectLockConfiguration
	if err := xml.Unmarshal(body, &config); err != nil {
		backend.WriteError(
			w,
			http.StatusBadRequest,
			"MalformedXML",
			"The XML you provided was not well-formed or did not validate against our published schema",
		)
		return
	}

	if config.ObjectLockEnabled != "Enabled" ||
		config.Rule != nil && config.Rule.DefaultRetention == nil {
		backend.WriteDetailedError(w, 400, *malformedConfig)
		return
	}
	if config.Rule != nil {
		// Preserve the distinction between a missing period and an explicit zero.
		var fields struct {
			Days  *int `xml:"Rule>DefaultRetention>Days"`
			Years *int `xml:"Rule>DefaultRetention>Years"`
		}
		if xml.Unmarshal(body, &fields) != nil || fields.Days != nil && fields.Years != nil {
			backend.WriteDetailedError(w, 400, *malformedConfig)
			return
		}
		for _, unit := range []struct {
			name string
			n    *int
		}{{"Days", fields.Days}, {"Years", fields.Years}} {
			if unit.n != nil && *unit.n <= 0 {
				if h.options.Ceph {
					backend.WriteError(
						w,
						400,
						"InvalidRetentionPeriod",
						"Default retention period must be a positive integer value.",
					)
					return
				}
				v := strconv.Itoa(*unit.n)
				invalidObjectArgument(
					w,
					unit.name,
					"Default retention period must be a positive integer value.",
					&v,
				)
				return
			}
		}
	}
	if config.Rule != nil && config.Rule.DefaultRetention != nil &&
		!validateEventHoldDuration(w, config.Rule.DefaultRetention.DefaultEventHold) {
		return
	}
	err = h.hooks.putObjectLockConfiguration(h, bucketName, &config)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			backend.WriteError(
				w,
				http.StatusNotFound,
				"NoSuchBucket",
				"The specified bucket does not exist.",
			)
		} else if errors.Is(err, backend.ErrObjectLockNotEnabled) {
			backend.WriteError(
				w,
				http.StatusConflict,
				"InvalidBucketState",
				"Versioning must be 'Enabled' on the bucket to apply a Object Lock configuration",
			)
		} else if errors.Is(err, backend.ErrInvalidRetentionPeriod) {
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"InvalidRequest",
				"DefaultRetention must specify a fixed retention (Days or Years) or a DefaultEventHold.",
			)
		} else if errors.Is(err, backend.ErrInvalidObjectLockConfig) {
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"MalformedXML",
				"The XML you provided was not well-formed or did not validate against our published schema",
			)
		} else {
			backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		}
		return
	}

	w.WriteHeader(http.StatusOK)
}

func (h *Handler) readLockXML(w http.ResponseWriter, r *http.Request, dst any) bool {
	defer func() { _ = r.Body.Close() }()
	body, err := h.hooks.readAll(r.Body)
	if err != nil {
		backend.WriteError(w, 400, "InvalidRequest", "Failed to read request body.")
		return false
	}
	if xml.Unmarshal(body, dst) != nil {
		backend.WriteDetailedError(w, 400, *malformedConfig)
		return false
	}
	return true
}

func (h *Handler) writeLockXML(w http.ResponseWriter, doc any) {
	data, err := h.hooks.xmlMarshal(doc)
	if err != nil {
		backend.WriteError(w, 500, "InternalError", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(data)
}

func writeLockError(w http.ResponseWriter, r *http.Request, err error) {
	var marker *backend.LockDeleteMarkerError
	switch {
	case errors.Is(err, backend.ErrBucketNotFound):
		backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist.")
	case errors.As(err, &marker):
		w.Header().Set("x-amz-delete-marker", "true")
		if id := marker.VersionID; id != "" {
			w.Header().Set("x-amz-version-id", id)
		}
		backend.WriteDetailedError(
			w,
			405,
			backend.ErrorResponse{
				Code:         "MethodNotAllowed",
				Message:      "The specified method is not allowed against this resource.",
				Method:       r.Method,
				ResourceType: "DeleteMarker",
			},
		)
	case errors.Is(err, backend.ErrObjectNotFound):
		backend.WriteError(w, 404, "NoSuchKey", "The specified key does not exist.")
	case errors.Is(err, backend.ErrVersionNotFound):
		backend.WriteError(w, 404, "NoSuchVersion", "The specified version does not exist.")
	case errors.Is(err, backend.ErrNoSuchObjectLockConfig):
		backend.WriteError(
			w,
			404,
			"NoSuchObjectLockConfiguration",
			"The specified object does not have a ObjectLock configuration",
		)
	case errors.Is(err, backend.ErrObjectLockNotEnabled):
		backend.WriteError(w, 400, "InvalidRequest", "Bucket is missing Object Lock Configuration")
	case errors.Is(err, backend.ErrObjectLocked):
		backend.WriteError(w, 403, "AccessDenied", objectLockedMessage)
	case errors.Is(err, backend.ErrInvalidObjectLockConfig),
		errors.Is(err, backend.ErrInvalidRequest):
		backend.WriteDetailedError(w, 400, *malformedConfig)
	default:
		backend.WriteError(w, 500, "InternalError", err.Error())
	}
}

func (h *Handler) handleGetObjectRetention(
	w http.ResponseWriter,
	r *http.Request,
	bucket, key string,
) {
	retention, err := h.hooks.getObjectRetention(h, bucket, key, r.URL.Query().Get("versionId"))
	if err != nil {
		writeLockError(w, r, err)
		return
	}
	if until, err := backend.ParseRetainUntilDate(retention.RetainUntilDate); err == nil {
		retention.RetainUntilDate = until.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	retention.Xmlns = backend.S3Xmlns
	h.writeLockXML(w, retention)
}

// Pin the latest version before a write so that a concurrent PUT cannot
// change the version we report back to the caller.
func (h *Handler) lockWriteVersion(r *http.Request, bucket, key string) string {
	v := r.URL.Query().Get("versionId")
	if v == "" {
		if obj, err := h.backend.GetObject(bucket, key); err == nil {
			v = obj.VersionId
		}
	}
	return v
}

func (h *Handler) handlePutObjectRetention(
	w http.ResponseWriter,
	r *http.Request,
	bucket, key string,
) {
	var retention backend.ObjectLockRetention
	if !h.readLockXML(w, r, &retention) {
		return
	}
	if !validateEventHoldRetention(w, &retention) {
		return
	}
	if len(retention.Unknown) > 0 ||
		retention.EventHold == "" && (retention.Mode == "") != (retention.RetainUntilDate == "") {
		backend.WriteDetailedError(w, 400, *malformedConfig)
		return
	}
	if retention.RetainUntilDate != "" {
		until, err := backend.ParseRetainUntilDate(retention.RetainUntilDate)
		if err != nil {
			backend.WriteDetailedError(w, 400, *malformedConfig)
			return
		}
		if !until.After(time.Now()) {
			value := until.In(s3Pacific).Format("Mon Jan 02 15:04:05 MST 2006")
			invalidObjectArgument(
				w,
				"RetainUntilDate",
				"The retain until date must be in the future!",
				&value,
			)
			return
		}
	}
	v := h.lockWriteVersion(r, bucket, key)
	bypass, allowed := h.authorizeBypass(w, r, bucket, key)
	if !allowed {
		return
	}
	err := h.hooks.putObjectRetention(h, bucket, key, v, &retention, bypass)
	if err != nil {
		writeLockError(w, r, err)
		return
	}
	if v != "" {
		w.Header().Set("x-amz-version-id", v)
	}
	w.WriteHeader(200)
}

func (h *Handler) handleGetObjectLegalHold(
	w http.ResponseWriter,
	r *http.Request,
	bucket, key string,
) {
	hold, err := h.hooks.getObjectLegalHold(h, bucket, key, r.URL.Query().Get("versionId"))
	if err != nil {
		writeLockError(w, r, err)
		return
	}
	hold.Xmlns = backend.S3Xmlns
	h.writeLockXML(w, hold)
}

func (h *Handler) handlePutObjectLegalHold(
	w http.ResponseWriter,
	r *http.Request,
	bucket, key string,
) {
	var hold backend.ObjectLockLegalHold
	if !h.readLockXML(w, r, &hold) {
		return
	}
	if hold.Status != "ON" && hold.Status != "OFF" {
		backend.WriteDetailedError(w, 400, *malformedConfig)
		return
	}
	v := h.lockWriteVersion(r, bucket, key)
	err := h.hooks.putObjectLegalHold(h, bucket, key, v, &hold)
	if err != nil {
		writeLockError(w, r, err)
		return
	}
	if v != "" {
		w.Header().Set("x-amz-version-id", v)
	}
	w.WriteHeader(200)
}
