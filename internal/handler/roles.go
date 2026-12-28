package handler

import (
	"encoding/xml"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

var iamRoleName = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{1,64}$`)

type roleResult struct {
	XMLName        xml.Name
	Role           *backend.IAMRole
	RoleName       string `xml:",omitempty"`
	PolicyName     string `xml:",omitempty"`
	PolicyDocument string `xml:",omitempty"`
	Names          *struct {
		Member []string `xml:"member"`
	} `xml:"PolicyNames"`
}

func (h *Handler) handleRoleAction(w http.ResponseWriter, r *http.Request, action string) {
	caller := h.backend.PrincipalForAccessKey(extractAccessKey(r))
	if r.Header.Get("Authorization") == "" || caller.Anonymous ||
		caller.ARN != "arn:aws:iam::"+caller.AccountID+":root" {
		writeIAMError(w, 403, "AccessDenied", "Access denied")
		return
	}
	if action == "ListRoles" {
		h.handleIAMListRoles(w, r)
		return
	}
	if action == "AssumeRole" {
		h.assumeRole(w, r, caller)
		return
	}
	account := caller.AccountID
	name, policy := iamFormValue(r, "RoleName"), iamFormValue(r, "PolicyName")
	if !iamRoleName.MatchString(name) ||
		(action == "PutRolePolicy" || action == "DeleteRolePolicy" || action == "GetRolePolicy") &&
			!backend.IsValidIAMPolicyName(policy) {
		writeIAMError(w, 400, "ValidationError", "Invalid role or policy name")
		return
	}
	var err error
	result := &roleResult{XMLName: xml.Name{Local: action + "Result"}}
	switch action {
	case "CreateRole":
		path := iamFormValue(r, "Path")
		if path == "" {
			path = "/"
		}
		seconds := 3600
		if raw := iamFormValue(r, "MaxSessionDuration"); raw != "" {
			seconds, _ = strconv.Atoi(raw)
		}
		if !strings.HasPrefix(path, "/") || !strings.HasSuffix(path, "/") || len(path) > 512 ||
			seconds < 3600 ||
			seconds > 43200 {
			writeIAMError(w, 400, "ValidationError", "Invalid role path or session duration")
			return
		}
		var role backend.IAMRole
		role, err = h.backend.CreateRole(
			account,
			name,
			path,
			iamFormValue(r, "AssumeRolePolicyDocument"),
			seconds,
		)
		result.Role = &role
	case "AttachRolePolicy", "DetachRolePolicy":
		err = h.backend.SetRoleAttachment(
			account,
			name,
			iamFormValue(r, "PolicyArn"),
			action == "AttachRolePolicy",
		)
		result = nil
	case "DeleteRole":
		err = h.backend.DeleteRole(account, name)
		result = nil
	case "PutRolePolicy", "DeleteRolePolicy":
		var document *string
		if action == "PutRolePolicy" {
			document = new(iamFormValue(r, "PolicyDocument"))
		}
		err = h.backend.SetRolePolicy(account, name, policy, document)
		result = nil
	default:
		role, ok := h.backend.GetRole(account, name)
		if !ok {
			err = backend.ErrRoleMissing
			break
		}
		switch action {
		case "GetRole":
			result.Role = &role
		case "GetRolePolicy":
			doc, found := role.Policies[policy]
			if !found {
				err = backend.ErrIAMPolicyNotFound
			}
			result.RoleName, result.PolicyName, result.PolicyDocument = name, policy, url.PathEscape(
				doc,
			)
		case "ListRolePolicies":
			result.Names = &struct {
				Member []string `xml:"member"`
			}{slices.Sorted(maps.Keys(role.Policies))}
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, backend.ErrRoleExists):
			writeIAMError(w, 409, "EntityAlreadyExists", err.Error())
		case errors.Is(err, backend.ErrRoleConflict):
			writeIAMError(w, 409, "DeleteConflict", err.Error())
		case errors.Is(err, backend.ErrMalformedPolicyDocument):
			writeIAMError(w, 400, "MalformedPolicyDocument", err.Error())
		default:
			writeIAMError(w, 404, "NoSuchEntity", err.Error())
		}
		return
	}
	if result != nil && result.Role != nil {
		result.Role.AssumeRolePolicyDocument = url.PathEscape(result.Role.AssumeRolePolicyDocument)
	}
	h.writeIAMResponse(w, struct {
		XMLName          xml.Name
		Xmlns            string `xml:"xmlns,attr"`
		Result           *roleResult
		ResponseMetadata iamResponseMetadata
	}{xml.Name{Local: action + "Response"}, iamXmlns, result, iamResponseMetadata{RequestID: generateRequestId()}})
}

func (h *Handler) assumeRole(
	w http.ResponseWriter,
	r *http.Request,
	caller *backend.PolicyPrincipal,
) {
	name := iamFormValue(r, "RoleSessionName")
	seconds := 3600
	if raw := iamFormValue(r, "DurationSeconds"); raw != "" {
		seconds, _ = strconv.Atoi(raw)
	}
	if !iamRoleName.MatchString(name) || len(name) < 2 || seconds < 900 || seconds > 43200 {
		writeIAMError(w, 400, "ValidationError", "Invalid session name or duration")
		return
	}
	if iamFormValue(r, "Policy") != "" || iamFormValue(r, "PolicyArns.member.1.arn") != "" {
		writeIAMError(w, 400, "InvalidParameterValue", "Session policies are not supported")
		return
	}
	tags := make(map[string]string)
	for i := 1; ; i++ {
		prefix := "Tags.member." + strconv.Itoa(i) + "."
		if !r.Form.Has(prefix+"Key") && !r.Form.Has(prefix+"Value") {
			break
		}
		key := strings.ToLower(r.Form.Get(prefix + "Key"))
		value := r.Form.Get(prefix + "Value")
		if _, exists := tags[key]; exists || i > 50 || key == "" || len(key) > 128 ||
			len(value) > 256 ||
			strings.HasPrefix(key, "aws:") {
			writeIAMError(w, 400, "ValidationError", "Invalid session tag")
			return
		}
		tags[key] = value
	}
	s, err := h.backend.AssumeRole(caller, iamFormValue(r, "RoleArn"), name, seconds, tags)
	if err != nil {
		writeIAMError(w, 403, "AccessDenied", err.Error())
		return
	}
	type credentials struct{ AccessKeyId, SecretAccessKey, SessionToken, Expiration string }
	var resp struct {
		XMLName          xml.Name    `xml:"https://sts.amazonaws.com/doc/2011-06-15/ AssumeRoleResponse"`
		Credentials      credentials `xml:"AssumeRoleResult>Credentials"`
		ID               string      `xml:"AssumeRoleResult>AssumedRoleUser>AssumedRoleId"`
		ARN              string      `xml:"AssumeRoleResult>AssumedRoleUser>Arn"`
		ResponseMetadata iamResponseMetadata
	}
	resp.Credentials = credentials{
		s.AccessKeyId,
		s.SecretAccessKey,
		s.SessionToken,
		s.Expiration.Format(time.RFC3339),
	}
	resp.ID, resp.ARN = s.RoleID+":"+name, s.AssumedARN()
	resp.ResponseMetadata.RequestID = generateRequestId()
	h.writeIAMResponse(w, resp)
}
