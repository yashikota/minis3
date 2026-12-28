package handler

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

const (
	directoryKeyChange       = "After an AWS KMS key has been specified for default encryption on a directory bucket, you can’t change the bucket’s default encryption to use a different KMS key"
	directoryKeyRequired     = "S3 Bucket Keys must be set to true for server-side encryption with AWS KMS (SSE-KMS)."
	directoryContextRequired = "The SSE-KMS for this bucket only accepts bucket_ARN as the encryption context value."
)

type (
	directorySessionKey struct{}
	directoryEncryption struct{ algorithm, keyARN string }
)

func directoryDefaultEncryption(b *backend.Bucket) directoryEncryption {
	if cfg := b.EncryptionConfiguration; cfg != nil && len(cfg.Rules) > 0 {
		if d := cfg.Rules[0].ApplyServerSideEncryptionByDefault; d != nil {
			return directoryEncryption{d.SSEAlgorithm, d.KMSMasterKeyID}
		}
	}
	return directoryEncryption{algorithm: backend.SSEAlgorithmAES256}
}

func (h *Handler) directoryDefaultKey(
	r *http.Request,
	c *backend.ServerSideEncryptionConfiguration,
) *backend.ErrorResponse {
	rule := &c.Rules[0]
	d := rule.ApplyServerSideEncryptionByDefault
	if d.SSEAlgorithm == backend.SSEAlgorithmAES256 {
		return nil
	}
	if d.SSEAlgorithm != backend.SSEAlgorithmAWSKMS || d.KMSMasterKeyID == "" ||
		strings.HasPrefix(d.KMSMasterKeyID, "alias/") ||
		strings.Contains(d.KMSMasterKeyID, ":alias/") {
		return kmsError(
			"InvalidRequest",
			"Directory buckets require a customer managed KMS key ID or key ARN for SSE-KMS.",
		)
	}
	scope := h.kmsScope(r)
	arn, problem := h.resolveKMSKey(scope, d.KMSMasterKeyID)
	if problem != nil {
		return kmsError(
			"InvalidRequest",
			problem.Message+" (Service: Kms, Status Code: 400, Request ID: "+backend.NewUUID()+")",
		)
	}
	key, ok := h.backend.KMS.Resolve(scope, arn)
	if !ok || key.KeyManager != "CUSTOMER" {
		return kmsError(
			"InvalidRequest",
			"Directory buckets require a customer managed KMS key for SSE-KMS.",
		)
	}
	if !rule.BucketKeyEnabled {
		return kmsError("InvalidRequest", directoryKeyRequired)
	}
	d.KMSMasterKeyID = arn
	return nil
}

func directoryEncryptionLabel(algorithm string) string {
	if algorithm == "aws:kms" {
		return "SSE-KMS"
	}
	return algorithm
}

func (e directoryEncryption) validate(headers http.Header) string {
	if v := headers.Get(encryptionHeader); v != "" && v != e.algorithm {
		return fmt.Sprintf(
			"Session was created with ServerSideEncryption as %s but request header specifies %s.",
			directoryEncryptionLabel(e.algorithm),
			directoryEncryptionLabel(v),
		)
	}
	if key := headers.Get(
		encryptionHeader + "-aws-kms-key-id",
	); key != "" && key != e.keyARN &&
		!strings.HasSuffix(e.keyARN, ":key/"+key) {
		return directoryKeyChange
	}
	if e.algorithm == "aws:kms" &&
		strings.EqualFold(headers.Get(encryptionHeader+"-bucket-key-enabled"), "false") {
		return directoryKeyRequired
	}
	return ""
}

func (h *Handler) directorySessionEncryption(
	w http.ResponseWriter,
	r *http.Request,
	b *backend.Bucket,
) (directoryEncryption, bool) {
	e := directoryDefaultEncryption(b)
	switch r.Header.Get(encryptionHeader) {
	case "AES256":
		e = directoryEncryption{algorithm: "AES256"}
	case "aws:kms":
		if e.algorithm != "aws:kms" {
			backend.WriteError(
				w,
				400,
				"InvalidRequest",
				"Default Server Side Encryption of Bucket does not specify KMS but request header specifies KMS.",
			)
			return e, false
		}
	}
	if msg := e.validate(r.Header); msg != "" {
		backend.WriteError(w, 400, "InvalidRequest", msg)
		return e, false
	}
	if encoded := r.Header.Get(encryptionHeader + "-context"); encoded != "" {
		var pairs map[string]string
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || json.Unmarshal(raw, &pairs) != nil || e.algorithm != "aws:kms" ||
			!directoryContextMatches(b, pairs) {
			backend.WriteError(w, 400, "InvalidRequest", directoryContextRequired)
			return e, false
		}
	}
	return e, true
}

func directoryContextMatches(b *backend.Bucket, pairs map[string]string) bool {
	return len(pairs) == 1 && pairs["aws:s3express:arn"] == b.DirectoryARN
}
