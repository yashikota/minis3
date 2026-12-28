package handler

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"regexp"

	"github.com/yashikota/minis3/internal/backend"
)

type createBucketDocument struct {
	XMLName xml.Name `xml:"CreateBucketConfiguration"`
	directoryConfiguration
	LocationConstraint []string
	ObjectOwnership    string
	Tags               []struct {
		Tag     []bucketTag
		Unknown []struct{} `xml:",any"`
	}
	Unknown []struct{} `xml:",any"`
}

func validateCreateRegion(
	w http.ResponseWriter,
	r *http.Request,
	location string,
	tagged bool,
) bool {
	region, _ := signingScope(r)
	if region == "" {
		region = bucketRegion(location)
	}
	switch {
	case tagged && (location == "us-east-1" || region != bucketRegion(location)):
		backend.WriteDetailedError(
			w,
			400,
			backend.ErrorResponse{
				Code:               "InvalidLocationConstraint",
				LocationConstraint: location,
				Message:            "The specified location-constraint is not valid with tagging in this region.",
			},
		)
	case location == "us-east-1":
		backend.WriteDetailedError(
			w,
			400,
			backend.ErrorResponse{
				Code:               "InvalidLocationConstraint",
				LocationConstraint: location,
				Message:            "The specified location-constraint is not valid",
			},
		)
	case !validRegion(bucketRegion(location)) || region != "us-east-1" && region != bucketRegion(location):
		if location == "" {
			location = "unspecified"
		}
		backend.WriteError(
			w,
			400,
			"IllegalLocationConstraintException",
			"The "+location+" location constraint is incompatible for the region specific endpoint this request was sent to.",
		)
	default:
		return true
	}
	return false
}

var namespaceSuffix = regexp.MustCompile(`-([0-9]{12})-([a-z0-9-]+-[0-9]+)-an$`)

func (h *Handler) validateBucketNamespace(
	w http.ResponseWriter,
	r *http.Request,
	name, namespace string,
) bool {
	suffix := namespaceSuffix.FindStringSubmatch(name)
	if suffix == nil && namespace != "account-regional" {
		return true
	}
	const intro = "The requested bucket is an account-regional namespace bucket, but "
	if namespace == "" {
		backend.WriteDetailedError(
			w,
			400,
			backend.ErrorResponse{
				Code:    "MissingNamespaceHeader",
				Header:  "x-amz-bucket-namespace",
				Message: intro + "your request is missing the required x-amz-bucket-namespace header.",
			},
		)
		return false
	}
	account := h.backend.PrincipalForAccessKey(extractAccessKey(r)).AccountID
	region, _ := signingScope(r)
	var msg string
	switch {
	case suffix == nil || namespace != "account-regional":
		msg = "The specified bucket name does not match the requested bucket namespace."
	case account != suffix[1]:
		msg = fmt.Sprintf(
			"%sthe requested AWS Account ID '%s' does not match the caller's AWS Account ID '%s'. Specify the caller's AWS Account ID in the bucket name.",
			intro,
			suffix[1],
			account,
		)
	case region != "" && suffix[2] != region:
		msg = intro + "the requested region does not match the endpoint region."
	default:
		return true
	}
	backend.WriteDetailedError(
		w,
		400,
		backend.ErrorResponse{Code: "InvalidBucketNamespace", BucketNamespace: name, Message: msg},
	)
	return false
}

func rejectBucketDeleteSubresource(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodDelete {
		return false
	}
	for sub, resource := range map[string]string{"acl": "ACL", "location": "LOCATION", "requestPayment": "REQUEST_PAYMENT", "accelerate": "ACCELERATE", "logging": "LOGGING_STATUS", "object-lock": "OBJECT_LOCK_CONFIGURATION", "policyStatus": "POLICY_STATUS", "versioning": "VERSIONING"} {
		if r.URL.Query().Has(sub) {
			backend.WriteDetailedError(
				w,
				405,
				backend.ErrorResponse{
					Code:         "MethodNotAllowed",
					Method:       r.Method,
					ResourceType: resource,
					Message:      "The specified method is not allowed against this resource.",
				},
			)
			return true
		}
	}
	return false
}

// Local endpoints should never direct SDK clients to an AWS production host.
func bucketEndpoint(r *http.Request, name string) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return (&url.URL{Scheme: scheme, Host: r.Host, Path: "/" + name}).String()
}
