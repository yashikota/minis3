package handler

import (
	"fmt"
	"net/http"

	"github.com/yashikota/minis3/internal/backend"
)

func defaultEncryptionRule() backend.ServerSideEncryptionRule {
	return backend.ServerSideEncryptionRule{
		ApplyServerSideEncryptionByDefault: &backend.ServerSideEncryptionByDefault{
			SSEAlgorithm: backend.SSEAlgorithmAES256,
		},
		BlockedEncryptionTypes: &backend.BlockedEncryptionTypes{
			Types: []string{"SSE-C"},
		},
	}
}

func normalizeEncryption(c *backend.ServerSideEncryptionConfiguration) *backend.ErrorResponse {
	if len(c.Rules) != 1 {
		return malformedConfig
	}
	rule := &c.Rules[0]
	if len(rule.Unknown) > 0 {
		return malformedConfig
	}
	defaults := defaultEncryptionRule()
	if rule.ApplyServerSideEncryptionByDefault == nil {
		rule.ApplyServerSideEncryptionByDefault = defaults.ApplyServerSideEncryptionByDefault
	}
	d := rule.ApplyServerSideEncryptionByDefault
	switch d.SSEAlgorithm {
	case backend.SSEAlgorithmAES256:
		if d.KMSMasterKeyID != "" {
			return &backend.ErrorResponse{
				Code:         "InvalidArgument",
				ArgumentName: "ApplyServerSideEncryptionByDefault",
				Message:      "a KMSMasterKeyID is not applicable if the default sse algorithm is not aws:kms or aws:kms:dsse",
			}
		}
	case backend.SSEAlgorithmAWSKMS, backend.SSEAlgorithmKMSDSSE:
	default:
		return malformedConfig
	}
	if rule.BlockedEncryptionTypes == nil {
		rule.BlockedEncryptionTypes = defaults.BlockedEncryptionTypes
	}
	types := rule.BlockedEncryptionTypes.Types
	if len(types) == 0 {
		return &backend.ErrorResponse{
			Code:         "InvalidArgument",
			ArgumentName: "BlockedEncryptionTypes must contain at least one encryption type when specified",
			Message:      "if BlockedEncryptionTypes is specified, it must contain at least one encryption type",
		}
	}
	for _, kind := range types {
		switch kind {
		case "NONE":
			if len(types) != 1 {
				return &backend.ErrorResponse{
					Code:         "InvalidArgument",
					ArgumentName: "BlockedEncryptionTypes cant have any other field if NONE is present",
					Message:      "if NONE is specified as a blocked encryption type, it must be the only entry in the list",
				}
			}
		case "SSE-C":
		default:
			return malformedConfig
		}
	}
	return nil
}

// An SSE-C block applies to new writes only. Objects stored with a customer
// key remain readable after changing the bucket configuration.
func (h *Handler) allowCustomerEncryption(
	w http.ResponseWriter,
	r *http.Request,
	bucket, key string,
) bool {
	if r.Header.Get(encryptionHeader+"-customer-algorithm") == "" {
		return true
	}
	config, err := h.backend.GetBucketEncryption(bucket)
	if h.options.LegacyBucketDefaults &&
		err == backend.ErrServerSideEncryptionConfigurationNotFound {
		return true
	}
	if err == backend.ErrBucketNotFound {
		return true
	}
	if config != nil && len(config.Rules) == 1 {
		blocked := config.Rules[0].BlockedEncryptionTypes
		if blocked != nil && len(blocked.Types) == 1 && blocked.Types[0] == "NONE" {
			return true
		}
	}
	arn := h.backend.PrincipalForAccessKey(extractAccessKey(r)).ARN
	if arn == "" {
		arn = "arn:aws:iam::" + backend.DefaultAccountID + ":root"
	}
	backend.WriteError(
		w,
		403,
		"AccessDenied",
		fmt.Sprintf(
			"User: %s is not authorized to perform: s3:PutObject on resource: %q because this bucket has blocked upload requests that specify Server Side Encryption with Customer provided keys (SSE-C). Please specify a different server-side encryption type.",
			arn,
			bucketARN(bucket)+"/"+key,
		),
	)
	return false
}
