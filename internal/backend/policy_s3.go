package backend

import (
	"fmt"
	"strings"
)

func validateS3Statement(stmt map[string]any, index int, roles map[string]*IAMRole) error {
	id, _ := stmt["Sid"].(string)
	if id == "" {
		id = fmt.Sprintf("NO_ID-%d", index)
	}
	_, hasResource := stmt["Resource"]
	_, hasNotResource := stmt["NotResource"]
	if !hasResource && !hasNotResource {
		return &PolicyValidationError{
			Message: "Statement is missing required element",
			Detail:  fmt.Sprintf("Statement %q is missing %q element", id, "Resource"),
		}
	}
	if list, ok := stmt["Action"].([]any); ok && len(list) == 0 {
		return policyError("Missing required field Action cannot be empty!")
	}
	for kind, values := range principalValues(stmt["Principal"]) {
		for _, value := range values {
			if !validS3Principal(kind, value, roles) {
				return &PolicyValidationError{
					Message: "Invalid principal in policy",
					Detail:  fmt.Sprintf("%q : %q", strings.ToUpper(kind), value),
				}
			}
		}
	}
	if resources, ok := policyStrings(stmt["Resource"]); ok {
		object, bucket := false, false
		for _, resource := range resources {
			if resource == "*" {
				object = true
				bucket = true
				break
			}
			if strings.Contains(resource, "/") {
				object = true
			} else {
				bucket = true
			}
		}
		actions, _ := policyStrings(stmt["Action"])
		for _, action := range actions {
			applies := true
			switch strings.ToLower(action) {
			case "s3:getobject",
				"s3:putobject",
				"s3:deleteobject",
				"s3:getobjectversion",
				"s3:deleteobjectversion",
				"s3:getobjectacl",
				"s3:putobjectacl",
				"s3:getobjecttagging",
				"s3:putobjecttagging",
				"s3:deleteobjecttagging":
				applies = object
			case "s3:listbucket",
				"s3:listbucketversions",
				"s3:getbucketlocation",
				"s3:getbucketpolicy",
				"s3:putbucketpolicy":
				applies = bucket
			}
			if !applies {
				return &PolicyValidationError{
					Message: "Action does not apply to any resource(s) in statement",
					Detail:  fmt.Sprintf("Action %q in Statement %q", action, id),
				}
			}
		}
	}
	if conditions, ok := stmt["Condition"].(map[string]any); ok {
		for _, raw := range conditions {
			keys, _ := raw.(map[string]any)
			for k := range keys {
				if key, ok := strings.CutPrefix(
					strings.ToLower(k),
					"s3:",
				); ok &&
					!s3ConditionKey(key) {
					return policyError("Policy has an invalid condition key")
				}
			}
		}
	}
	return nil
}

func validS3Principal(kind, value string, roles map[string]*IAMRole) bool {
	switch kind {
	case "Service":
		return strings.HasSuffix(value, ".amazonaws.com") ||
			strings.HasSuffix(value, ".amazonaws.com.cn")
	case "AWS":
		parts := strings.SplitN(value, ":", 6)
		if len(parts) == 6 && parts[2] == "iam" && strings.HasPrefix(parts[5], "role/") {
			name := parts[5][strings.LastIndexByte(parts[5], '/')+1:]
			role := roles[roleKey(parts[4], name)]
			return role != nil && role.Arn == value
		}
	}
	return true
}

// Condition keys defined for S3 in the Service Authorization Reference.
func s3ConditionKey(key string) bool {
	for _, prefix := range []string{"existingobjecttag/", "requestobjecttag/", "resourcetag/", "objecttag/", "accesspointtag/", "buckettag/"} {
		if strings.HasPrefix(key, prefix) && len(key) > len(prefix) {
			return true
		}
	}
	switch key {
	case "accessgrantsinstancearn",
		"accesspointnetworkorigin",
		"authtype",
		"bucketlocation",
		"dataaccesspointaccount",
		"dataaccesspointarn",
		"delimiter",
		"if-match",
		"if-none-match",
		"locationconstraint",
		"max-keys",
		"objectcreationoperation",
		"object-lock-legal-hold",
		"object-lock-mode",
		"object-lock-remaining-retention-days",
		"object-lock-retain-until-date",
		"prefix",
		"requestobjecttagkeys",
		"resourceaccount",
		"signatureage",
		"signatureversion",
		"tlsversion",
		"versionid",
		"x-amz-acl",
		"x-amz-content-sha256",
		"x-amz-copy-source",
		"x-amz-grant-full-control",
		"x-amz-grant-read",
		"x-amz-grant-read-acp",
		"x-amz-grant-write",
		"x-amz-grant-write-acp",
		"x-amz-metadata-directive",
		"x-amz-object-ownership",
		"x-amz-server-side-encryption",
		"x-amz-server-side-encryption-aws-kms-key-id",
		"x-amz-server-side-encryption-customer-algorithm",
		"x-amz-storage-class",
		"x-amz-website-redirect-location":
		return true
	}
	return false
}
