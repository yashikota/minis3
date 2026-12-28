package handler

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

func (h *Handler) kmsScope(r *http.Request) string { return h.serviceScope(r, "kms") }
func (h *Handler) serviceScope(r *http.Request, service string) string {
	region, _ := signingScope(r)
	if region == "" {
		region = "us-east-1"
	}
	p := h.backend.PrincipalForAccessKey(extractAccessKey(r))
	account := p.AccountID
	if account == "" || p.CanonicalID == backend.DefaultOwner().ID {
		account = backend.DefaultAccountID
	}
	return "arn:aws:" + service + ":" + region + ":" + account + ":"
}

func (h *Handler) handleKMS(w http.ResponseWriter, r *http.Request, op string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	fail := func(code, msg string) {
		w.Header().Set("x-amzn-errortype", code)
		w.WriteHeader(400)
		_ = json.NewEncoder(w).Encode(map[string]string{"__type": code, "message": msg})
	}
	var in struct {
		KeyId, KeySpec, CustomerMasterKeySpec, KeyUsage, Description, AliasName, TargetKeyId string
		Policy, PolicyName                                                                   string
		PendingWindowInDays                                                                  *int
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail("SerializationException", "Invalid JSON request")
		return
	}
	scope := h.kmsScope(r)
	kms := &h.backend.KMS
	out := map[string]any{}
	if in.Policy != "" {
		var doc backend.BucketPolicy
		if json.Unmarshal([]byte(in.Policy), &doc) != nil || len(doc.Statement) == 0 {
			fail("MalformedPolicyDocumentException", "Invalid key policy")
			return
		}
	}
	switch op {
	case "PutKeyPolicy":
		if in.Policy == "" || in.PolicyName != "" && in.PolicyName != "default" {
			fail("ValidationException", "Invalid key policy")
			return
		}
		if !kms.SetPolicy(scope, in.KeyId, in.Policy) {
			fail("NotFoundException", "Key '"+in.KeyId+"' does not exist")
			return
		}
	case "GenerateDataKey", "Encrypt":
		key, ok := kms.Resolve(scope, in.KeyId)
		if !ok {
			fail("NotFoundException", "Key '"+in.KeyId+"' does not exist")
			return
		}
		if msg := key.ExplicitDeny(
			h.backend.PrincipalForAccessKey(extractAccessKey(r)),
			"kms:"+op,
		); msg != "" {
			fail("AccessDeniedException", msg)
			return
		}
		if _, problem := h.resolveKMSKey(scope, in.KeyId); problem != nil {
			fail(strings.TrimPrefix(problem.Code, "KMS."), problem.Message)
			return
		}
		// Model authorization and response shape only. The opaque token has
		// no relationship to plaintext and cannot be used for decryption.
		out["KeyId"] = key.Arn
		out["CiphertextBlob"] = []byte(rand.Text())
		if op == "GenerateDataKey" {
			size := 32
			if in.KeySpec == "AES_128" {
				size = 16
			}
			placeholder := make([]byte, size)
			rand.Read(placeholder)
			out["Plaintext"] = placeholder
		} else {
			out["EncryptionAlgorithm"] = "SYMMETRIC_DEFAULT"
		}

	case "CreateKey":
		if in.KeySpec == "" {
			in.KeySpec = in.CustomerMasterKeySpec
		}
		out["KeyMetadata"] = kms.CreateWithPolicy(
			scope,
			in.Description,
			in.KeySpec,
			in.KeyUsage,
			in.Policy,
		)
	case "DescribeKey":
		key, ok := kms.Resolve(scope, in.KeyId)
		if !ok {
			fail("NotFoundException", "Key '"+in.KeyId+"' does not exist")
			return
		}
		out["KeyMetadata"] = key
	case "CreateAlias", "DeleteAlias":
		if code := kms.Alias(scope, in.AliasName, in.TargetKeyId, op == "DeleteAlias"); code != "" {
			fail(code, "Cannot modify alias "+in.AliasName)
			return
		}
	case "DisableKey", "EnableKey", "ScheduleKeyDeletion", "CancelKeyDeletion":
		days := 30
		if in.PendingWindowInDays != nil {
			days = *in.PendingWindowInDays
		}
		key, code := kms.Transition(scope, in.KeyId, op, days)
		if code != "" {
			fail(code, "Cannot perform "+op+" on key "+in.KeyId)
			return
		}
		switch op {
		case "ScheduleKeyDeletion":
			out["KeyId"] = key.Arn
			out["KeyState"] = key.KeyState
			out["PendingWindowInDays"] = days
			out["DeletionDate"] = key.DeletionDate
		case "CancelKeyDeletion":
			out["KeyId"] = key.Arn
		}
	default:
		fail("UnknownOperationException", "Unsupported KMS operation")
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (h *Handler) usableKey(w http.ResponseWriter, r *http.Request, id string) (string, bool) {
	arn, failure := h.resolveKMSKey(h.kmsScope(r), id)
	if failure != nil {
		backend.WriteDetailedError(w, 400, *failure)
		return "", false
	}
	return arn, true
}

func kmsError(code, message string) *backend.ErrorResponse {
	return &backend.ErrorResponse{Code: code, Message: message}
}

func (h *Handler) resolveKMSKey(scope, id string) (string, *backend.ErrorResponse) {
	if id == "" {
		id = "alias/aws/s3"
	}
	key, ok := h.backend.KMS.Resolve(scope, id)
	switch {
	case !ok:
		if !strings.HasPrefix(id, "arn:") {
			if !strings.HasPrefix(id, "alias/") {
				id = "key/" + id
			}
			id = scope + id
		}
		return "", kmsError("KMS.NotFoundException", fmt.Sprintf("Key '%s' does not exist", id))
	case key.KeyState == "PendingDeletion":
		return "", kmsError("KMS.KMSInvalidStateException", key.Arn+" is pending deletion.")
	case !key.Enabled:
		return "", kmsError("KMS.DisabledException", key.Arn+" is disabled.")
	case key.KeySpec != "SYMMETRIC_DEFAULT" || key.KeyUsage != "ENCRYPT_DECRYPT":
		return "", kmsError(
			"KMS.InvalidKeyUsageException",
			"You cannot generate a data key with an asymmetric CMK",
		)
	default:
		return key.Arn, nil
	}
}

func encryptionContext(w http.ResponseWriter, r *http.Request) (map[string]string, bool) {
	var pairs map[string]string
	if v := r.Header.Get(encryptionHeader + "-context"); v != "" {
		raw, err := base64.StdEncoding.DecodeString(v)
		if err != nil || json.Unmarshal(raw, &pairs) != nil || pairs == nil {
			backend.WriteInvalidArgument(
				w,
				encryptionHeader+"-context",
				&v,
				"The header 'x-amz-server-side-encryption-context' shall be Base64-encoded UTF-8 string holding JSON which represents a string-string map",
			)
			return nil, false
		}
	}
	return pairs, true
}

// Resolve at write time, so changing a bucket default or alias cannot rekey old data.
func (h *Handler) resolveObjectKMS(
	w http.ResponseWriter,
	r *http.Request,
	bucket, key string,
	algorithm, id *string,
	customer string,
	settings *backend.KMSSettings,
) bool {
	pairs, valid := encryptionContext(w, r)
	if !valid {
		return false
	}
	if customer != "" {
		return true
	}
	b, ok := h.backend.GetBucket(bucket)
	if !ok {
		return true
	}
	if b.DirectoryZone != "" {
		e := directoryDefaultEncryption(b)
		if session, ok := r.Context().Value(directorySessionKey{}).(*directorySession); ok {
			e = session.encryption
		}
		if msg := e.validate(r.Header); msg != "" {
			backend.WriteError(w, 400, "InvalidRequest", msg)
			return false
		}
		if pairs != nil && !directoryContextMatches(b, pairs) {
			backend.WriteError(w, 400, "InvalidRequest", directoryContextRequired)
			return false
		}
		*algorithm, *id = e.algorithm, e.keyARN
	}
	if *algorithm == "AES256" {
		return true
	}
	if cfg := b.EncryptionConfiguration; cfg != nil && len(cfg.Rules) > 0 {
		rule := cfg.Rules[0]
		settings.BucketKeyEnabled = rule.BucketKeyEnabled
		if d := rule.ApplyServerSideEncryptionByDefault; *algorithm == "" && d != nil {
			*algorithm = d.SSEAlgorithm
			*id = d.KMSMasterKeyID
		}
	}
	if *algorithm != "aws:kms" && *algorithm != "aws:kms:dsse" {
		settings.BucketKeyEnabled = false
		return true
	}
	if v := r.Header.Get(encryptionHeader + "-bucket-key-enabled"); v != "" {
		settings.BucketKeyEnabled = strings.EqualFold(v, "true")
	}
	if b.DirectoryZone != "" {
		settings.BucketKeyEnabled = true
	}
	if *algorithm == "aws:kms:dsse" {
		settings.BucketKeyEnabled = false
	}
	arn, ok := h.usableKey(w, r, *id)
	if !ok {
		return false
	}
	*id = arn
	if pairs != nil && b.DirectoryZone != "" {
		settings.SSEKMSEncryptionContext = r.Header.Get(encryptionHeader + "-context")
	} else if pairs != nil {
		resource := bucketARN(bucket)
		if !settings.BucketKeyEnabled {
			resource += "/" + key
		}
		pairs["aws:s3:arn"] = resource
		raw, _ := json.Marshal(pairs)
		settings.SSEKMSEncryptionContext = base64.StdEncoding.EncodeToString(raw)
	}
	return true
}
