package handler

import (
	"crypto/md5"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

const encryptionHeader = "x-amz-server-side-encryption"

func invalidObjectArgument(w http.ResponseWriter, name, message string, value *string) {
	backend.WriteDetailedError(w, http.StatusBadRequest, backend.ErrorResponse{
		Code: "InvalidArgument", Message: message, ArgumentName: name, ArgumentValue: value,
	})
}

func validateRedirect(w http.ResponseWriter, h http.Header) bool {
	v := h.Get("x-amz-website-redirect-location")
	if v == "" || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "http://") {
		return true
	}
	backend.WriteError(w, http.StatusBadRequest, "InvalidRedirectLocation", "The website redirect location must have a prefix of 'http://' or 'https://' or '/'.")
	return false
}

// parseObjectWriteHeaders applies the same write constraints to PutObject and CopyObject.
func parseObjectWriteHeaders(w http.ResponseWriter, r *http.Request) (backend.PutObjectOptions, bool) {
	opts, ok := parseStorageHeaders(w, r)
	if !ok {
		return opts, false
	}
	return parseObjectLockHeaders(w, r.Header, opts)
}

func parseStorageHeaders(w http.ResponseWriter, r *http.Request) (backend.PutObjectOptions, bool) {
	h := r.Header
	opts := backend.PutObjectOptions{
		StorageClass:            h.Get("x-amz-storage-class"),
		WebsiteRedirectLocation: h.Get("x-amz-website-redirect-location"),
		ServerSideEncryption:    h.Get(encryptionHeader),
		SSEKMSKeyId:             h.Get(encryptionHeader + "-aws-kms-key-id"),
		SSECustomerAlgorithm:    h.Get(encryptionHeader + "-customer-algorithm"),
		SSECustomerKeyMD5:       h.Get(encryptionHeader + "-customer-key-md5"),
	}
	if code, msg := validateStorageClass(opts.StorageClass); code != "" {
		backend.WriteError(w, http.StatusBadRequest, code, msg)
		return opts, false
	}
	if v := h.Get(encryptionHeader + "-bucket-key-enabled"); v != "" && !strings.EqualFold(v, "true") && !strings.EqualFold(v, "false") {
		invalidObjectArgument(w, encryptionHeader+"-bucket-key-enabled", "Value should be either 'true' or 'false'", &v)
		return opts, false
	}
	// Initiating an upload requires the key before S3 checks its algorithm.
	if r.Method == http.MethodPost && r.URL.Query().Has("uploads") && opts.SSECustomerAlgorithm != "" && h.Get(encryptionHeader+"-customer-key") == "" {
		backend.WriteInvalidArgument(w, encryptionHeader, nil, "Requests specifying Server Side Encryption with Customer provided keys must provide an appropriate secret key.")
		return opts, false
	}
	if code, msg := validateSSEHeaders(r); code != "" {
		var arg *string
		if opts.ServerSideEncryption != "" || opts.SSEKMSKeyId != "" {
			arg = &opts.ServerSideEncryption
		}
		if code == "InvalidEncryptionAlgorithmError" {
			arg = &opts.SSECustomerAlgorithm
		}
		backend.WriteDetailedError(w, http.StatusBadRequest, backend.ErrorResponse{Code: code, Message: msg, ArgumentName: encryptionHeader, ArgumentValue: arg})
		return opts, false
	}
	return opts, true
}

func parseObjectLockHeaders(w http.ResponseWriter, h http.Header, opts backend.PutObjectOptions) (backend.PutObjectOptions, bool) {
	opts.RetentionMode = h.Get("x-amz-object-lock-mode")
	opts.LegalHoldStatus = h.Get("x-amz-object-lock-legal-hold")
	if mode := opts.RetentionMode; mode != "" && mode != backend.RetentionModeGovernance && mode != backend.RetentionModeCompliance {
		invalidObjectArgument(w, "x-amz-object-lock-mode", "Unknown wormMode directive.", &mode)
		return opts, false
	}
	const dateHeader = "x-amz-object-lock-retain-until-date"
	if v := h.Get(dateHeader); v != "" {
		until, err := backend.ParseRetainUntilDate(v)
		if err != nil {
			invalidObjectArgument(w, dateHeader, "The retain until date must be provided in ISO 8601 format", &v)
			return opts, false
		}
		if !until.After(time.Now()) {
			invalidObjectArgument(w, dateHeader, "The retain until date must be in the future!", &v)
			return opts, false
		}
		until = until.UTC().Truncate(time.Second)
		opts.RetainUntilDate = &until
	}
	if (opts.RetentionMode == "") != (opts.RetainUntilDate == nil) {
		name := dateHeader
		if opts.RetentionMode == "" {
			name = "x-amz-object-lock-mode"
		}
		invalidObjectArgument(w, name, "x-amz-object-lock-retain-until-date and x-amz-object-lock-mode must both be supplied", nil)
		return opts, false
	}
	if v := opts.LegalHoldStatus; v != "" && v != "ON" && v != "OFF" {
		invalidObjectArgument(w, "x-amz-object-lock-legal-hold", "Legal Hold must be either of 'ON' or 'OFF'", &v)
		return opts, false
	}
	return opts, true
}

// validateCustomerKey validates the secret and digest as a pair. A stored MD5
// alone must never be sufficient to retrieve an SSE-C object.
func validateCustomerKey(h http.Header, prefix string) (string, string) {
	algo, key, sum := h.Get(prefix+"-algorithm"), h.Get(prefix+"-key"), h.Get(prefix+"-key-md5")
	const requirement = "Requests specifying Server Side Encryption with Customer provided keys must provide "
	switch {
	case algo == "" && key == "" && sum == "":
		return "", ""
	case algo == "":
		return "InvalidArgument", requirement + "a valid encryption algorithm."
	case key == "" && algo == "AES256":
		return "InvalidArgument", requirement + "an appropriate secret key."
	case key != "" && sum == "":
		return "InvalidArgument", requirement + "the client calculated MD5 of the secret key."
	case algo != "AES256":
		return "InvalidEncryptionAlgorithmError", "The Encryption request you specified is not valid. Supported value: AES256."
	}
	data, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(data) != 32 {
		return "InvalidArgument", "The secret key was invalid for the specified algorithm."
	}
	digest := md5.Sum(data)
	if base64.StdEncoding.EncodeToString(digest[:]) != sum {
		return "InvalidArgument", "The calculated MD5 hash of the key did not match the hash that was provided."
	}
	return "", ""
}

func denyCustomerKey(w http.ResponseWriter, h http.Header, obj *backend.Object, prefix string) bool {
	algo := h.Get(prefix + "-algorithm")
	// Copy-source requests may omit the digest. Derive it from the provided
	// key before comparing with the stored value.
	if strings.HasPrefix(prefix, "x-amz-copy-source-") && h.Get(prefix+"-key-md5") == "" && h.Get(prefix+"-key") != "" {
		if raw, err := base64.StdEncoding.DecodeString(h.Get(prefix + "-key")); err == nil {
			digest := md5.Sum(raw)
			h = h.Clone()
			h.Set(prefix+"-key-md5", base64.StdEncoding.EncodeToString(digest[:]))
		}
	}
	if code, msg := validateCustomerKey(h, prefix); code != "" {
		var value *string
		if code == "InvalidEncryptionAlgorithmError" {
			value = &algo
		}
		backend.WriteDetailedError(w, http.StatusBadRequest, backend.ErrorResponse{Code: code, Message: msg, ArgumentName: encryptionHeader, ArgumentValue: value})
		return true
	}
	var msg string
	switch {
	case algo == "" && obj.SSECustomerAlgorithm == "":
		return false
	case obj.SSECustomerAlgorithm == "":
		msg = "The encryption parameters are not applicable to this object."
	case algo == "":
		msg = "The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object."
	case h.Get(prefix+"-key-md5") != obj.SSECustomerKeyMD5:
		msg = "The provided encryption parameters did not match the ones used originally."
	default:
		return false
	}
	backend.WriteError(w, http.StatusBadRequest, "InvalidRequest", msg)
	return true
}
