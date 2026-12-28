package handler

import (
	"crypto/hmac"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

type postError struct {
	status int
	detail backend.ErrorResponse
}

func invalidPost(message string) *postError {
	return &postError{400, backend.ErrorResponse{Code: "InvalidArgument", Message: message}}
}

func deniedPolicy(reason string) *postError {
	return &postError{
		403,
		backend.ErrorResponse{
			Code:    "AccessDenied",
			Message: "Invalid according to Policy: " + reason,
		},
	}
}

func failedCondition(op, field, value string) *postError {
	return deniedPolicy(fmt.Sprintf("Policy Condition failed: [%q, %q, %q]", op, field, value))
}

// Browser uploads sign the encoded POST policy instead of an HTTP canonical request.
func verifyPostForm(r *http.Request, fields map[string]string) (string, *postError) {
	policy := fields["policy"]
	access, signature := fields["awsaccesskeyid"], fields["signature"]
	if fields["x-amz-credential"] == "" && fields["x-amz-signature"] == "" &&
		fields["x-amz-algorithm"] == "" &&
		fields["x-amz-date"] == "" {
		if access == "" && signature == "" && policy == "" {
			return "", nil
		}
		if access == "" || signature == "" || policy == "" {
			return "", invalidPost("Missing required POST policy fields")
		}
		if !verifyPostPolicySignature(r, access, signature, policy) {
			return "", &postError{
				403,
				backend.ErrorResponse{Code: "AccessDenied", Message: "Access Denied"},
			}
		}
		return access, nil
	}
	if access != "" || signature != "" {
		return "", invalidPost("Conflicting POST authentication fields")
	}
	for _, name := range []string{"X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "Policy", "X-Amz-Signature"} {
		if fields[strings.ToLower(name)] == "" {
			return "", invalidPost(
				"Bucket POST must contain a field named '" + name + "'.  If it is specified, please check the order of the fields.",
			)
		}
	}
	scope := strings.Split(fields["x-amz-credential"], "/")
	date, err := time.Parse("20060102T150405Z", fields["x-amz-date"])
	if fields["x-amz-algorithm"] != "AWS4-HMAC-SHA256" || len(scope) != 5 || err != nil ||
		date.Format("20060102") != scope[1] ||
		scope[2] == "" ||
		scope[3] != "s3" ||
		scope[4] != "aws4_request" {
		return "", invalidPost("Invalid POST signing parameters")
	}
	secret, ok := lookupCredential(r, scope[0])
	if !ok {
		return "", &postError{
			403,
			backend.ErrorResponse{
				Code:    "InvalidAccessKeyId",
				Message: "The AWS Access Key Id you provided does not exist in our records.",
			},
		}
	}
	expected := hmacSHA256Hex(getSignatureKey(secret, scope[1], scope[2], scope[3]), policy)
	if !hmac.Equal([]byte(expected), []byte(fields["x-amz-signature"])) {
		return "", &postError{
			403,
			backend.ErrorResponse{
				Code:    "SignatureDoesNotMatch",
				Message: "The request signature we calculated does not match the signature you provided. Check your key and signing method.",
			},
		}
	}
	return scope[0], nil
}
