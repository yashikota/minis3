package handler

import (
	"encoding/xml"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

type objectEncryptionMethod struct {
	XMLName          xml.Name
	KMSKeyArn        []string
	BucketKeyEnabled []string
	Unknown          []struct{} `xml:",any"`
}

func parseEncryptionMethod(r *http.Request) (objectEncryptionMethod, bool) {
	var doc struct {
		Methods []objectEncryptionMethod `xml:",any"`
	}
	d := xml.NewDecoder(r.Body)
	if d.Decode(&doc) != nil || d.Decode(&struct{}{}) != io.EOF || len(doc.Methods) != 1 {
		return objectEncryptionMethod{}, false
	}
	m := doc.Methods[0]
	if len(m.Unknown) > 0 {
		return m, false
	}
	switch m.XMLName.Local {
	case "SSE-S3":
		return m, len(m.KMSKeyArn) == 0 && len(m.BucketKeyEnabled) == 0
	case "SSE-KMS":
		return m, len(m.KMSKeyArn) == 1 && len(m.BucketKeyEnabled) <= 1
	}
	return m, false
}

var kmsKeyID = regexp.MustCompile(
	`^(?:[[:xdigit:]]{8}-(?:[[:xdigit:]]{4}-){3}[[:xdigit:]]{12}|mrk-[[:xdigit:]]{32})$`,
)

// UpdateObjectEncryption accepts full key ARNs only, unlike an ordinary PUT.
func (m objectEncryptionMethod) validateARN() *backend.ErrorResponse {
	if m.XMLName.Local != "SSE-KMS" {
		return nil
	}
	const prefix = "Requests modifying object encryption configuration to SSE-KMS require a valid target kms key arn: "
	arn := m.KMSKeyArn[0]
	parts := strings.SplitN(arn, ":", 6)
	if !strings.HasPrefix(arn, "arn:") {
		return kmsError("InvalidRequest", prefix+"Malformed ARN - doesn't start with 'arn:'")
	}
	if len(arn) > 2048 || len(parts) != 6 || parts[2] != "kms" ||
		!strings.HasPrefix(parts[5], "key/") {
		return kmsError(
			"InvalidRequest",
			"Invalid KMS Key ARN format. You must provide the full KMS Key ARN to make an UpdateObjectEncryption request",
		)
	}
	id := strings.TrimPrefix(parts[5], "key/")
	if id == "" {
		return kmsError("InvalidRequest", prefix+"resource cannot be empty")
	}
	return nil
}

func (h *Handler) updateEncryptionKey(
	scope string,
	principal *backend.PolicyPrincipal,
	m objectEncryptionMethod,
) (bool, *backend.ErrorResponse) {
	invalid := func(msg string) (bool, *backend.ErrorResponse) { return false, kmsError("InvalidRequest", msg) }
	if m.XMLName.Local == "SSE-S3" {
		return invalid("Target encryption type 'SSE-S3' is not supported.")
	}
	arn := m.KMSKeyArn[0]
	parts := strings.SplitN(arn, ":", 6)
	var enabled bool
	if len(m.BucketKeyEnabled) > 0 {
		v := m.BucketKeyEnabled[0]
		enabled = strings.EqualFold(v, "true")
		if !enabled && !strings.EqualFold(v, "false") {
			return invalid("BucketKeyEnabled must be 'true' or 'false'. Invalid value: " + v)
		}
	}
	expected := strings.Split(scope, ":")
	if parts[4] != expected[4] {
		return false, kmsError(
			"AccessDenied",
			"The KMS key must be from the same account as the bucket",
		)
	}
	for _, i := range []int{1, 3} {
		if parts[i] != expected[i] {
			return false, kmsError("KMS.NotFoundException", "Invalid arn "+parts[i])
		}
	}
	id := strings.TrimPrefix(parts[5], "key/")
	if !kmsKeyID.MatchString(id) {
		return false, kmsError("KMS.NotFoundException", "Invalid keyId "+id)
	}
	key, _ := h.backend.KMS.Resolve(scope, arn)
	if msg := key.ExplicitDeny(principal, "kms:Encrypt"); msg != "" {
		return false, kmsError("AccessDenied", msg)
	}
	_, failure := h.resolveKMSKey(scope, arn)
	return enabled, failure
}

func (h *Handler) updateObjectEncryption(
	w http.ResponseWriter,
	r *http.Request,
	bucket, key string,
) {
	v := r.URL.Query().Get("versionId")
	if v != "" && v != backend.NullVersionId && len(v) != 32 {
		backend.WriteInvalidArgument(w, "versionId", &v, "Invalid version id specified")
		return
	}
	method, ok := parseEncryptionMethod(r)
	if !ok {
		backend.WriteDetailedError(w, 400, *malformedConfig)
		return
	}
	if failure := method.validateARN(); failure != nil {
		backend.WriteDetailedError(w, 400, *failure)
		return
	}
	scope := h.kmsScope(r)
	principal := h.backend.PrincipalForAccessKey(extractAccessKey(r))
	var failure *backend.ErrorResponse
	// Check the selected version and update its encryption under one lock.
	err := h.backend.UpdateObject(bucket, key, v, func(obj *backend.Object) {
		switch {
		case obj.IsDeleteMarker:
			failure = kmsError("InvalidRequest", "Unencrypted source objects are not supported.")
		case obj.SSECustomerAlgorithm != "":
			failure = kmsError(
				"InvalidRequest",
				"Source objects with encryption type 'SSE-C' are not supported.",
			)
		case obj.ServerSideEncryption == "aws:kms:dsse":
			failure = kmsError(
				"InvalidRequest",
				"Source objects with encryption type 'DSSE' are not supported.",
			)
		case obj.IsLocked():
			failure = kmsError("AccessDenied", "Access Denied")
		default:
			enabled, problem := h.updateEncryptionKey(scope, principal, method)
			if problem != nil {
				failure = problem
				return
			}
			obj.ServerSideEncryption = "aws:kms"
			obj.SSEKMSKeyId = method.KMSKeyArn[0]
			obj.KMSSettings = backend.KMSSettings{BucketKeyEnabled: enabled}
		}
	})
	switch {
	case err == backend.ErrBucketNotFound:
		backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist")
	case err != nil:
		backend.WriteDetailedError(
			w,
			404,
			backend.ErrorResponse{
				Code:    "NoSuchKey",
				Message: "The specified key does not exist.",
				Key:     bucket + "/" + key,
			},
		)
	case failure != nil:
		status := 400
		if failure.Code == "AccessDenied" {
			status = 403
		}
		backend.WriteDetailedError(w, status, *failure)
	default:
		w.WriteHeader(200)
	}
}
