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
	if v == "" || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "https://") ||
		strings.HasPrefix(v, "http://") {
		return true
	}
	backend.WriteError(
		w,
		http.StatusBadRequest,
		"InvalidRedirectLocation",
		"The website redirect location must have a prefix of 'http://' or 'https://' or '/'.",
	)
	return false
}

// CopyObject checks the source key and bucket key flag before the destination storage class.
func parseObjectWriteHeaders(
	w http.ResponseWriter,
	r *http.Request,
) (backend.PutObjectOptions, bool) {
	opts := storageOptions(r.Header)
	if !validBucketKey(w, r.Header) ||
		!hasRequiredCustomerKey(w, r.Header, "x-amz-copy-source-server-side-encryption-customer") ||
		!validObjectStorageClass(w, opts.StorageClass) ||
		!validWriteEncryption(w, r, opts) {
		return opts, false
	}
	return parseObjectLockHeaders(w, r.Header, opts)
}

func storageOptions(h http.Header) backend.PutObjectOptions {
	return backend.PutObjectOptions{
		StorageClass:            h.Get("x-amz-storage-class"),
		WebsiteRedirectLocation: h.Get("x-amz-website-redirect-location"),
		ServerSideEncryption:    h.Get(encryptionHeader),
		SSEKMSKeyId:             h.Get(encryptionHeader + "-aws-kms-key-id"),
		SSECustomerAlgorithm:    h.Get(encryptionHeader + "-customer-algorithm"),
		SSECustomerKeyMD5:       h.Get(encryptionHeader + "-customer-key-md5"),
	}
}

func parseStorageHeaders(w http.ResponseWriter, r *http.Request) (backend.PutObjectOptions, bool) {
	opts := storageOptions(r.Header)
	if !validObjectStorageClass(w, opts.StorageClass) {
		return opts, false
	}
	return opts, validBucketKey(w, r.Header) && validWriteEncryption(w, r, opts)
}

func validObjectStorageClass(w http.ResponseWriter, value string) bool {
	if value == "FSX_OPENZFS" {
		invalidObjectArgument(w, "x-amz-storage-class", value+" is not allowed.", &value)
		return false
	}
	if code, msg := validateStorageClass(value); code != "" {
		backend.WriteError(w, http.StatusBadRequest, code, msg)
		return false
	}
	return true
}

func validBucketKey(w http.ResponseWriter, h http.Header) bool {
	if v := h.Get(
		encryptionHeader + "-bucket-key-enabled",
	); v != "" && !strings.EqualFold(v, "true") &&
		!strings.EqualFold(v, "false") {
		invalidObjectArgument(
			w,
			encryptionHeader+"-bucket-key-enabled",
			"Value should be either 'true' or 'false'",
			&v,
		)
		return false
	}
	return true
}

// A missing customer key takes precedence over its algorithm.
func hasRequiredCustomerKey(w http.ResponseWriter, h http.Header, prefix string) bool {
	if h.Get(prefix+"-algorithm") != "" && h.Get(prefix+"-key") == "" {
		backend.WriteInvalidArgument(
			w,
			encryptionHeader,
			nil,
			"Requests specifying Server Side Encryption with Customer provided keys must provide an appropriate secret key.",
		)
		return false
	}
	return true
}

func validWriteEncryption(
	w http.ResponseWriter,
	r *http.Request,
	opts backend.PutObjectOptions,
) bool {
	h := r.Header
	if opts.ServerSideEncryption == "" && opts.SSEKMSKeyId == "" &&
		!hasRequiredCustomerKey(w, h, encryptionHeader+"-customer") {
		return false
	}
	if opts.ServerSideEncryption != "aws:kms" && opts.ServerSideEncryption != "aws:kms:dsse" &&
		h.Get(encryptionHeader+"-context") != "" {
		if _, valid := encryptionContext(w, r); !valid {
			return false
		}
	}
	if code, msg := validateSSEHeaders(r); code != "" {
		var arg *string
		if opts.ServerSideEncryption != "" || opts.SSEKMSKeyId != "" {
			arg = &opts.ServerSideEncryption
		}
		if code == "InvalidEncryptionAlgorithmError" {
			arg = &opts.SSECustomerAlgorithm
		}
		backend.WriteDetailedError(
			w,
			http.StatusBadRequest,
			backend.ErrorResponse{
				Code:          code,
				Message:       msg,
				ArgumentName:  encryptionHeader,
				ArgumentValue: arg,
			},
		)
		return false
	}
	return true
}

func parseObjectLockHeaders(
	w http.ResponseWriter,
	h http.Header,
	opts backend.PutObjectOptions,
) (backend.PutObjectOptions, bool) {
	opts.RetentionMode = h.Get("x-amz-object-lock-mode")
	opts.LegalHoldStatus = h.Get("x-amz-object-lock-legal-hold")
	if mode := opts.RetentionMode; mode != "" && mode != backend.RetentionModeGovernance &&
		mode != backend.RetentionModeCompliance {
		invalidObjectArgument(w, "x-amz-object-lock-mode", "Unknown wormMode directive.", &mode)
		return opts, false
	}
	const dateHeader = "x-amz-object-lock-retain-until-date"
	if v := h.Get(dateHeader); v != "" {
		until, err := backend.ParseRetainUntilDate(v)
		if err != nil {
			invalidObjectArgument(
				w,
				dateHeader,
				"The retain until date must be provided in ISO 8601 format",
				&v,
			)
			return opts, false
		}
		if !until.After(time.Now()) {
			invalidObjectArgument(w, dateHeader, "The retain until date must be in the future!", &v)
			return opts, false
		}
		until = until.UTC().Truncate(time.Millisecond)
		opts.RetainUntilDate = &until
	}
	if !parseEventHoldHeaders(w, h, &opts) {
		return opts, false
	}
	if opts.EventHold.Status != "ON" &&
		(opts.RetentionMode == "") != (opts.RetainUntilDate == nil) {
		name := dateHeader
		if opts.RetentionMode == "" {
			name = "x-amz-object-lock-mode"
		}
		invalidObjectArgument(
			w,
			name,
			"x-amz-object-lock-retain-until-date and x-amz-object-lock-mode must both be supplied",
			nil,
		)
		return opts, false
	}
	if v := opts.LegalHoldStatus; v != "" && v != "ON" && v != "OFF" {
		invalidObjectArgument(
			w,
			"x-amz-object-lock-legal-hold",
			"Legal Hold must be either of 'ON' or 'OFF'",
			&v,
		)
		return opts, false
	}
	return opts, true
}

func validateCustomerKey(h http.Header, prefix string) (string, string) {
	_, code, msg := parseCustomerKey(h, prefix, true)
	return code, msg
}

// Reads and copy sources can omit the digest. Always derive it from the
// supplied key so a caller cannot authenticate using the stored MD5 alone.
func parseCustomerKey(
	h http.Header,
	prefix string,
	requireDigest bool,
) (digest, code, message string) {
	algo, key, sum := h.Get(prefix+"-algorithm"), h.Get(prefix+"-key"), h.Get(prefix+"-key-md5")
	const requirement = "Requests specifying Server Side Encryption with Customer provided keys must provide "
	switch {
	case algo == "" && key == "" && sum == "":
		return "", "", ""
	case algo == "":
		return "", "InvalidArgument", requirement + "a valid encryption algorithm."
	case requireDigest && key != "" && sum == "":
		return "", "InvalidArgument", requirement + "the client calculated MD5 of the secret key."
	case algo != "AES256":
		return "", "InvalidEncryptionAlgorithmError", "The Encryption request you specified is not valid. Supported value: AES256."
	case key == "":
		return "", "InvalidArgument", requirement + "an appropriate secret key."
	}
	data, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(data) != 32 {
		return "", "InvalidArgument", "The secret key was invalid for the specified algorithm."
	}
	hash := md5.Sum(data)
	digest = base64.StdEncoding.EncodeToString(hash[:])
	if sum != "" && digest != sum {
		return "", "InvalidArgument", "The calculated MD5 hash of the key did not match the hash that was provided."
	}
	return digest, "", ""
}

func denyCustomerKey(
	w http.ResponseWriter,
	h http.Header,
	obj *backend.Object,
	prefix string,
) bool {
	return checkCustomerKey(w, h, obj, prefix, http.MethodPut, false)
}

// A nil object performs header validation only, before returning a lookup error.
func checkCustomerKey(
	w http.ResponseWriter,
	h http.Header,
	obj *backend.Object,
	prefix, method string,
	ceph bool,
) bool {
	write := method == http.MethodPut
	digest, code, msg := parseCustomerKey(
		h,
		prefix,
		write && prefix == encryptionHeader+"-customer",
	)
	if code != "" {
		var value *string
		if code == "InvalidEncryptionAlgorithmError" {
			value = new(h.Get(prefix + "-algorithm"))
		}
		backend.WriteDetailedError(
			w,
			400,
			backend.ErrorResponse{
				Code:          code,
				Message:       msg,
				ArgumentName:  encryptionHeader,
				ArgumentValue: value,
			},
		)
		return true
	}
	switch {
	case obj == nil || digest == "" && obj.SSECustomerAlgorithm == "":
		return false
	case obj.SSECustomerAlgorithm == "":
		if method == http.MethodHead {
			backend.WriteError(w, 404, "NoSuchKey", "The specified key does not exist.")
			return true
		}
		msg = "The encryption parameters are not applicable to this object."
	case digest == "":
		msg = missingCustomerKeyMessage
	case digest != obj.SSECustomerKeyMD5:
		if !write && !ceph {
			backend.WriteError(
				w,
				403,
				"AccessDenied",
				"Requests specifying Server Side Encryption with Customer provided keys must provide the correct secret key.",
			)
			return true
		}
		msg = "The provided encryption parameters did not match the ones used originally."
	default:
		return false
	}
	backend.WriteError(w, 400, "InvalidRequest", msg)
	return true
}

const missingCustomerKeyMessage = "The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object."

func hasCustomerKeyHeaders(h http.Header) bool {
	const prefix = encryptionHeader + "-customer-"
	return h.Get(prefix+"algorithm") != "" || h.Get(prefix+"key") != "" ||
		h.Get(prefix+"key-md5") != ""
}
