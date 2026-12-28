package handler

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

// handleService handles service-level operations (ListBuckets).
func (h *Handler) handleService(w http.ResponseWriter, r *http.Request) {
	action := iamAction(r)
	if action, ok := strings.CutPrefix(
		r.Header.Get("X-Amz-Target"),
		"Logs_20140328.",
	); ok &&
		r.Method == "POST" {
		h.handleLogGroup(w, r, action)
		return
	}
	if _, ok := h.backend.RoleSession(extractAccessKey(r)); ok && action != "GetCallerIdentity" {
		writeIAMError(w, 403, "AccessDenied", "Access denied")
		return
	}
	if op, ok := strings.CutPrefix(
		r.Header.Get("X-Amz-Target"),
		"AmazonSQS.",
	); ok &&
		r.Method == http.MethodPost {
		h.handleQueue(w, r, op)
		return
	}
	if action != "" {
		switch action {
		case "CreateStack",
			"DescribeStacks",
			"DeleteStack",
			"DescribeStackResource",
			"DescribeStackResources",
			"ListStacks",
			"UpdateStack",
			"DescribeStackEvents":
			h.handleBucketStack(w, r, action)
			return
		case "DescribeRegions":
			describeRegions(w)
			return
		case "CreateTopic", "SetTopicAttributes", "DeleteTopic":
			h.handleTopic(w, r, action)
			return
		}
		if action == "DescribeAvailabilityZones" {
			describeAvailabilityZones(w, r)
			return
		}
		h.handleIAMAction(w, r, action)
		return
	}

	if r.Method != http.MethodGet {
		backend.WriteError(
			w,
			http.StatusMethodNotAllowed,
			"MethodNotAllowed",
			"The specified method is not allowed against this resource.",
		)
		return
	}

	query := r.URL.Query()

	_, service := signingScope(r)
	if service == "s3express" || query.Get("x-id") == "ListDirectoryBuckets" ||
		query.Has("max-directory-buckets") {
		h.listDirectoryBuckets(w, r)
		return
	}

	// Parse query parameters per S3 ListBuckets API
	opts := backend.ListBucketsOptions{
		Prefix:            query.Get("prefix"),
		ContinuationToken: query.Get("continuation-token"),
	}

	if raw := query.Get("max-buckets"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 32)
		if err != nil {
			backend.WriteInvalidArgument(
				w,
				"max-buckets",
				&raw,
				"Provided max-buckets not an integer or within integer range",
			)
			return
		}
		if n < 1 || n > 10000 {
			backend.WriteInvalidArgument(
				w,
				"max-buckets",
				&raw,
				"Argument max-buckets must be an integer between 1 and 10000",
			)
			return
		}
		opts.MaxBuckets = int(n)
	}
	region := query.Get("bucket-region")
	if query.Has("bucket-region") && !validRegion(region) {
		backend.WriteInvalidArgument(
			w,
			"bucket-region",
			nil,
			fmt.Sprintf("Argument value %s is not a valid AWS Region", region),
		)
		return
	}
	if signed, _ := signingScope(r); region != "" && signed != "" && signed != region {
		backend.WriteInvalidArgument(
			w,
			"bucket-region",
			nil,
			"Requests with bucket-region specified must be made to the corresponding regional endpoint",
		)
		return
	}
	marker, ok := pageMarker(w, "", opts.ContinuationToken)
	if !ok {
		return
	}
	accessKey := extractAccessKey(r)
	type bucketView struct {
		name   string
		bucket *backend.Bucket
	}
	allBuckets := h.backend.ListBuckets()
	views := make([]bucketView, 0, len(allBuckets))
	for _, b := range allBuckets {
		if b.DirectoryZone != "" {
			continue
		}
		if accessKey != "" && b.OwnerAccessKey != accessKey {
			continue
		}
		if region != "" && bucketRegion(b.Location) != region {
			continue
		}
		displayName := displayBucketName(b.Name)
		if opts.Prefix != "" && !strings.HasPrefix(displayName, opts.Prefix) {
			continue
		}
		views = append(views, bucketView{name: displayName, bucket: b})
	}
	sort.Slice(views, func(i, j int) bool {
		return views[i].name < views[j].name
	})
	startIdx := 0
	if opts.ContinuationToken != "" {
		startIdx = sort.Search(len(views), func(i int) bool {
			return views[i].name > marker
		})
	}
	maxBuckets := opts.MaxBuckets
	if maxBuckets <= 0 {
		maxBuckets = 10000
	}
	endIdx := startIdx + maxBuckets
	if endIdx > len(views) {
		endIdx = len(views)
	}
	isTruncated := endIdx < len(views)

	resp := backend.ListAllMyBucketsResult{
		Owner:  backend.OwnerForAccessKey(accessKey),
		Prefix: opts.Prefix,
	}
	if query.Has("usage") {
		resp.Summary = &backend.UsageSummary{
			QuotaMaxBytes:             "-1",
			QuotaMaxBuckets:           "1000",
			QuotaMaxObjCount:          "-1",
			QuotaMaxBytesPerBucket:    "-1",
			QuotaMaxObjCountPerBucket: "-1",
		}
	}

	endpoint, _ := signingScope(r)
	includeRegion := query.Has("prefix") || query.Has("bucket-region") ||
		query.Has("max-buckets") ||
		query.Has("continuation-token")
	for _, view := range views[startIdx:endIdx] {
		var listedRegion string
		if includeRegion {
			listedRegion = bucketRegion(view.bucket.Location)
		}
		created := view.bucket.CreationDate
		if endpoint != "" && endpoint != "us-east-1" &&
			!view.bucket.ConfigurationModified.IsZero() {
			created = view.bucket.ConfigurationModified
		}

		resp.Buckets = append(resp.Buckets, backend.BucketInfo{
			Name: view.name,
			CreationDate: created.UTC().
				Truncate(time.Second).
				Format(s3Timestamp),
			BucketRegion: listedRegion,
			BucketArn:    bucketARN(view.name),
		})
	}

	if isTruncated && endIdx > startIdx {
		resp.ContinuationToken = pageToken("", views[endIdx-1].name)
	}

	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	output, err := h.hooks.xmlMarshal(resp)
	if err != nil {
		backend.WriteError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_, _ = w.Write(output)
}

func iamAction(r *http.Request) string {
	if action := strings.TrimSpace(r.URL.Query().Get("Action")); action != "" {
		return action
	}
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		if action := strings.TrimSpace(r.Form.Get("Action")); action != "" {
			return action
		}
	}
	return ""
}

func (h *Handler) handleIAMAction(w http.ResponseWriter, r *http.Request, action string) {
	switch action {
	case "ListRoles",
		"CreateRole",
		"DeleteRole",
		"GetRole",
		"AttachRolePolicy", "DetachRolePolicy", "PutRolePolicy",
		"GetRolePolicy",
		"DeleteRolePolicy",
		"ListRolePolicies",
		"AssumeRole":
		h.handleRoleAction(w, r, action)
	case "GetCallerIdentity":
		h.handleGetCallerIdentity(w, r)
	case "GetUser":
		h.handleIAMGetUser(w, r)
	case "CreateUser":
		h.handleIAMCreateUser(w, r)
	case "CreateAccessKey":
		h.handleIAMCreateAccessKey(w, r)
	case "UpdateAccessKey":
		h.handleIAMUpdateAccessKey(w, r)
	case "DeleteAccessKey":
		h.handleIAMDeleteAccessKey(w, r)
	case "DeleteUser":
		h.handleIAMDeleteUser(w, r)
	case "ListUsers":
		h.handleIAMListUsers(w, r)
	case "ListAccessKeys":
		h.handleIAMListAccessKeys(w, r)
	case "ListUserPolicies":
		h.handleIAMListUserPolicies(w, r)
	case "PutUserPolicy":
		h.handleIAMPutUserPolicy(w, r)
	case "GetUserPolicy":
		h.handleIAMGetUserPolicy(w, r)
	case "DeleteUserPolicy":
		h.handleIAMDeleteUserPolicy(w, r)
	case "ListAttachedUserPolicies":
		h.handleIAMListAttachedUserPolicies(w, r)
	case "ListGroupsForUser":
		if _, err := h.backend.ListIAMUserPolicies(iamFormValue(r, "UserName")); err != nil {
			writeIAMError(w, 404, "NoSuchEntity", "The user cannot be found.")
			return
		}
		h.writeIAMResponse(w, struct {
			XMLName                 xml.Name `xml:"ListGroupsForUserResponse"`
			Xmlns                   string   `xml:"xmlns,attr"`
			ListGroupsForUserResult iamListGroupsResult
			ResponseMetadata        iamResponseMetadata
		}{Xmlns: iamXmlns, ResponseMetadata: iamResponseMetadata{RequestID: backend.NewUUID()}})
	case "ListGroups":
		h.handleIAMListGroups(w, r)

	case "ListOpenIDConnectProviders":
		h.handleIAMListOpenIDConnectProviders(w, r)
	default:
		writeIAMError(w, http.StatusBadRequest, "Unknown", "Unknown")
	}
}

type iamGetUserResponse struct {
	XMLName          xml.Name            `xml:"GetUserResponse"`
	Xmlns            string              `xml:"xmlns,attr,omitempty"`
	GetUserResult    iamGetUserResult    `xml:"GetUserResult"`
	ResponseMetadata iamResponseMetadata `xml:"ResponseMetadata"`
}

type iamGetUserResult struct {
	User iamUser `xml:"User"`
}

type iamUser struct {
	Path       string `xml:"Path"`
	UserName   string `xml:"UserName"`
	UserID     string `xml:"UserId"`
	Arn        string `xml:"Arn"`
	CreateDate string `xml:"CreateDate"`
}

type iamResponseMetadata struct {
	RequestID string `xml:"RequestId"`
}

func (h *Handler) handleIAMGetUser(w http.ResponseWriter, r *http.Request) {
	accessKey := extractAccessKey(r)
	owner := h.hooks.ownerForAccessKey(accessKey)
	if owner == nil {
		owner = backend.DefaultOwner()
	}
	accountID := owner.ID
	userName := owner.DisplayName
	if userName == "" {
		userName = "user"
	}
	arn := "arn:aws:iam::" + accountID + ":user/" + userName
	switch {
	case accessKey == "root-access-key" || userName == "root":
		accountID = "123456789012"
		arn = "arn:aws:iam::" + accountID + ":root"
	case accessKey == "altroot-access-key" || userName == "altroot":
		accountID = "210987654321"
		arn = "arn:aws:iam::" + accountID + ":root"
	}
	resp := iamGetUserResponse{
		Xmlns: iamXmlns,
		GetUserResult: iamGetUserResult{
			User: iamUser{
				Path:       "/",
				UserName:   userName,
				UserID:     accountID,
				Arn:        arn,
				CreateDate: time.Now().UTC().Format(time.RFC3339),
			},
		},
		ResponseMetadata: iamResponseMetadata{
			RequestID: backend.NewUUID(),
		},
	}
	h.writeIAMResponse(w, resp)
}

const iamXmlns = "https://iam.amazonaws.com/doc/2010-05-08/"

func (h *Handler) writeIAMResponse(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "text/xml")
	_, _ = w.Write([]byte(xml.Header))
	output, err := h.hooks.xmlMarshal(v)
	if err != nil {
		writeIAMError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_, _ = w.Write(output)
}

func iamFormValue(r *http.Request, key string) string {
	_ = r.ParseForm()
	if v := r.Form.Get(key); v != "" {
		return v
	}
	return r.URL.Query().Get(key)
}

// writeIAMError writes an IAM Query-protocol error response. Unlike S3 REST
// errors (bare <Error>), IAM errors nest inside <ErrorResponse> with a Type
// element; SDKs cannot extract the Code otherwise.
func writeIAMError(w http.ResponseWriter, status int, code, message string) {
	errorType := "Sender"
	if status >= 500 {
		errorType = "Receiver"
	}
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(
		w,
		`<?xml version="1.0" encoding="UTF-8"?>`+
			`<ErrorResponse><Error><Type>%s</Type><Code>%s</Code><Message>%s</Message></Error>`+
			`<RequestId>%s</RequestId></ErrorResponse>`,
		errorType,
		code,
		message,
		backend.NewUUID(),
	)
}

// --- CreateUser ---

type iamCreateUserResponse struct {
	XMLName          xml.Name            `xml:"CreateUserResponse"`
	Xmlns            string              `xml:"xmlns,attr,omitempty"`
	CreateUserResult iamCreateUserResult `xml:"CreateUserResult"`
	ResponseMetadata iamResponseMetadata `xml:"ResponseMetadata"`
}

type iamCreateUserResult struct {
	User iamUser `xml:"User"`
}

func (h *Handler) handleIAMCreateUser(w http.ResponseWriter, r *http.Request) {
	userName := iamFormValue(r, "UserName")
	path := iamFormValue(r, "Path")
	if path == "" {
		path = "/"
	}

	var user *backend.IAMUser
	var err error
	if account := h.backend.PrincipalForAccessKey(
		extractAccessKey(r),
	).AccountID; validExpectedOwner(account) &&
		len(account) == 12 {
		user, err = h.backend.CreateIAMUserInAccount(account, userName, path)
	} else {
		user, err = h.backend.CreateIAMUser(userName, path)
	}
	if err != nil {
		writeIAMError(w, http.StatusConflict, "EntityAlreadyExists",
			"User with name "+userName+" already exists.")
		return
	}

	resp := iamCreateUserResponse{
		Xmlns: iamXmlns,
		CreateUserResult: iamCreateUserResult{
			User: iamUser{
				Path:       user.Path,
				UserName:   user.UserName,
				UserID:     user.UserID,
				Arn:        user.Arn,
				CreateDate: user.CreateDate.Format(time.RFC3339),
			},
		},
		ResponseMetadata: iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

// --- CreateAccessKey ---

type iamCreateAccessKeyResponse struct {
	XMLName               xml.Name                 `xml:"CreateAccessKeyResponse"`
	Xmlns                 string                   `xml:"xmlns,attr,omitempty"`
	CreateAccessKeyResult iamCreateAccessKeyResult `xml:"CreateAccessKeyResult"`
	ResponseMetadata      iamResponseMetadata      `xml:"ResponseMetadata"`
}

type iamCreateAccessKeyResult struct {
	AccessKey iamAccessKeyDetail `xml:"AccessKey"`
}

type iamAccessKeyDetail struct {
	UserName        string `xml:"UserName"`
	AccessKeyId     string `xml:"AccessKeyId"`
	Status          string `xml:"Status"`
	SecretAccessKey string `xml:"SecretAccessKey"`
	CreateDate      string `xml:"CreateDate"`
}

func (h *Handler) handleIAMCreateAccessKey(w http.ResponseWriter, r *http.Request) {
	userName := iamFormValue(r, "UserName")

	key, err := h.backend.CreateIAMAccessKey(userName)
	if err != nil {
		writeIAMError(w, http.StatusNotFound, "NoSuchEntity",
			"The user with name "+userName+" cannot be found.")
		return
	}

	resp := iamCreateAccessKeyResponse{
		Xmlns: iamXmlns,
		CreateAccessKeyResult: iamCreateAccessKeyResult{
			AccessKey: iamAccessKeyDetail{
				UserName:        key.UserName,
				AccessKeyId:     key.AccessKeyId,
				Status:          key.Status,
				SecretAccessKey: key.SecretAccessKey,
				CreateDate:      key.CreateDate.Format(time.RFC3339),
			},
		},
		ResponseMetadata: iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

func (h *Handler) handleIAMUpdateAccessKey(w http.ResponseWriter, r *http.Request) {
	caller := h.backend.PrincipalForAccessKey(extractAccessKey(r))
	if caller.Anonymous || caller.ARN != "arn:aws:iam::"+caller.AccountID+":root" {
		writeIAMError(w, 403, "AccessDenied", "Access denied")
		return
	}
	err := h.backend.UpdateIAMAccessKey(
		caller.AccountID,
		iamFormValue(r, "UserName"),
		iamFormValue(r, "AccessKeyId"),
		iamFormValue(r, "Status"),
	)
	if err == backend.ErrInvalidRequest {
		writeIAMError(w, 400, "ValidationError", "Status must be Active or Inactive.")
		return
	}
	if err != nil {
		writeIAMError(w, 404, "NoSuchEntity", "The access key cannot be found.")
		return
	}
	var resp struct {
		XMLName          xml.Name `xml:"UpdateAccessKeyResponse"`
		Xmlns            string   `xml:"xmlns,attr"`
		ResponseMetadata iamResponseMetadata
	}
	resp.Xmlns = iamXmlns
	resp.ResponseMetadata.RequestID = backend.NewUUID()
	h.writeIAMResponse(w, resp)
}

// --- DeleteAccessKey ---

type iamDeleteAccessKeyResponse struct {
	XMLName          xml.Name            `xml:"DeleteAccessKeyResponse"`
	Xmlns            string              `xml:"xmlns,attr,omitempty"`
	ResponseMetadata iamResponseMetadata `xml:"ResponseMetadata"`
}

func (h *Handler) handleIAMDeleteAccessKey(w http.ResponseWriter, r *http.Request) {
	userName := iamFormValue(r, "UserName")
	accessKeyID := iamFormValue(r, "AccessKeyId")

	_ = h.backend.DeleteIAMAccessKey(userName, accessKeyID)

	resp := iamDeleteAccessKeyResponse{
		Xmlns:            iamXmlns,
		ResponseMetadata: iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

// --- DeleteUser ---

type iamDeleteUserResponse struct {
	XMLName          xml.Name            `xml:"DeleteUserResponse"`
	Xmlns            string              `xml:"xmlns,attr,omitempty"`
	ResponseMetadata iamResponseMetadata `xml:"ResponseMetadata"`
}

func (h *Handler) handleIAMDeleteUser(w http.ResponseWriter, r *http.Request) {
	userName := iamFormValue(r, "UserName")

	_ = h.backend.DeleteIAMUser(userName)

	resp := iamDeleteUserResponse{
		Xmlns:            iamXmlns,
		ResponseMetadata: iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

// --- PutUserPolicy ---

type iamPutUserPolicyResponse struct {
	XMLName          xml.Name            `xml:"PutUserPolicyResponse"`
	Xmlns            string              `xml:"xmlns,attr,omitempty"`
	ResponseMetadata iamResponseMetadata `xml:"ResponseMetadata"`
}

func (h *Handler) handleIAMPutUserPolicy(w http.ResponseWriter, r *http.Request) {
	userName := iamFormValue(r, "UserName")
	policyName := iamFormValue(r, "PolicyName")
	document := iamFormValue(r, "PolicyDocument")

	if !backend.IsValidIAMPolicyName(policyName) {
		writeIAMError(w, http.StatusBadRequest, "ValidationError",
			"Policy name "+policyName+" is not valid.")
		return
	}
	if err := backend.ValidateIAMUserPolicyDocument(document); err != nil {
		writeIAMError(w, http.StatusBadRequest, "MalformedPolicyDocument",
			"The policy document is malformed.")
		return
	}
	if err := h.backend.PutIAMUserPolicy(userName, policyName, document); err != nil {
		writeIAMError(w, http.StatusNotFound, "NoSuchEntity",
			"The user with name "+userName+" cannot be found.")
		return
	}

	resp := iamPutUserPolicyResponse{
		Xmlns:            iamXmlns,
		ResponseMetadata: iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

// --- GetUserPolicy ---

type iamGetUserPolicyResponse struct {
	XMLName             xml.Name               `xml:"GetUserPolicyResponse"`
	Xmlns               string                 `xml:"xmlns,attr,omitempty"`
	GetUserPolicyResult iamGetUserPolicyResult `xml:"GetUserPolicyResult"`
	ResponseMetadata    iamResponseMetadata    `xml:"ResponseMetadata"`
}

type iamGetUserPolicyResult struct {
	UserName       string `xml:"UserName"`
	PolicyName     string `xml:"PolicyName"`
	PolicyDocument string `xml:"PolicyDocument"`
}

func (h *Handler) handleIAMGetUserPolicy(w http.ResponseWriter, r *http.Request) {
	userName := iamFormValue(r, "UserName")
	policyName := iamFormValue(r, "PolicyName")

	document, err := h.backend.GetIAMUserPolicy(userName, policyName)
	if err != nil {
		writeIAMError(w, http.StatusNotFound, "NoSuchEntity",
			"The user policy with name "+policyName+" cannot be found.")
		return
	}

	resp := iamGetUserPolicyResponse{
		Xmlns: iamXmlns,
		GetUserPolicyResult: iamGetUserPolicyResult{
			UserName:       userName,
			PolicyName:     policyName,
			PolicyDocument: document,
		},
		ResponseMetadata: iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

// --- DeleteUserPolicy ---

type iamDeleteUserPolicyResponse struct {
	XMLName          xml.Name            `xml:"DeleteUserPolicyResponse"`
	Xmlns            string              `xml:"xmlns,attr,omitempty"`
	ResponseMetadata iamResponseMetadata `xml:"ResponseMetadata"`
}

func (h *Handler) handleIAMDeleteUserPolicy(w http.ResponseWriter, r *http.Request) {
	userName := iamFormValue(r, "UserName")
	policyName := iamFormValue(r, "PolicyName")

	if err := h.backend.DeleteIAMUserPolicy(userName, policyName); err != nil {
		writeIAMError(w, http.StatusNotFound, "NoSuchEntity",
			"The user policy with name "+policyName+" cannot be found.")
		return
	}

	resp := iamDeleteUserPolicyResponse{
		Xmlns:            iamXmlns,
		ResponseMetadata: iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

// --- ListUsers ---

type iamListUsersResponse struct {
	XMLName          xml.Name            `xml:"ListUsersResponse"`
	Xmlns            string              `xml:"xmlns,attr,omitempty"`
	ListUsersResult  iamListUsersResult  `xml:"ListUsersResult"`
	ResponseMetadata iamResponseMetadata `xml:"ResponseMetadata"`
}

type iamListUsersResult struct {
	Users       []iamUserMember `xml:"Users>member,omitempty"`
	IsTruncated bool            `xml:"IsTruncated"`
}

type iamUserMember struct {
	Path       string `xml:"Path"`
	UserName   string `xml:"UserName"`
	UserID     string `xml:"UserId"`
	Arn        string `xml:"Arn"`
	CreateDate string `xml:"CreateDate"`
}

func (h *Handler) handleIAMListUsers(w http.ResponseWriter, r *http.Request) {
	pathPrefix := iamFormValue(r, "PathPrefix")
	users := h.backend.ListIAMUsers(pathPrefix)

	result := iamListUsersResult{IsTruncated: false}
	for _, u := range users {
		result.Users = append(result.Users, iamUserMember{
			Path:       u.Path,
			UserName:   u.UserName,
			UserID:     u.UserID,
			Arn:        u.Arn,
			CreateDate: u.CreateDate.Format(time.RFC3339),
		})
	}

	resp := iamListUsersResponse{
		Xmlns:            iamXmlns,
		ListUsersResult:  result,
		ResponseMetadata: iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

// --- ListAccessKeys ---

type iamListAccessKeysResponse struct {
	XMLName              xml.Name                `xml:"ListAccessKeysResponse"`
	Xmlns                string                  `xml:"xmlns,attr,omitempty"`
	ListAccessKeysResult iamListAccessKeysResult `xml:"ListAccessKeysResult"`
	ResponseMetadata     iamResponseMetadata     `xml:"ResponseMetadata"`
}

type iamListAccessKeysResult struct {
	AccessKeyMetadata []iamAccessKeyMetadata `xml:"AccessKeyMetadata>member,omitempty"`
	IsTruncated       bool                   `xml:"IsTruncated"`
}

type iamAccessKeyMetadata struct {
	UserName    string `xml:"UserName"`
	AccessKeyId string `xml:"AccessKeyId"`
	Status      string `xml:"Status"`
	CreateDate  string `xml:"CreateDate"`
}

func (h *Handler) handleIAMListAccessKeys(w http.ResponseWriter, r *http.Request) {
	userName := iamFormValue(r, "UserName")
	keys := h.backend.ListIAMAccessKeys(userName)

	result := iamListAccessKeysResult{IsTruncated: false}
	for _, k := range keys {
		result.AccessKeyMetadata = append(result.AccessKeyMetadata, iamAccessKeyMetadata{
			UserName:    k.UserName,
			AccessKeyId: k.AccessKeyId,
			Status:      k.Status,
			CreateDate:  k.CreateDate.Format(time.RFC3339),
		})
	}

	resp := iamListAccessKeysResponse{
		Xmlns:                iamXmlns,
		ListAccessKeysResult: result,
		ResponseMetadata:     iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

// --- Stub IAM list actions (return empty lists) ---

type iamListUserPoliciesResponse struct {
	XMLName                xml.Name                  `xml:"ListUserPoliciesResponse"`
	Xmlns                  string                    `xml:"xmlns,attr,omitempty"`
	ListUserPoliciesResult iamListUserPoliciesResult `xml:"ListUserPoliciesResult"`
	ResponseMetadata       iamResponseMetadata       `xml:"ResponseMetadata"`
}

type iamListUserPoliciesResult struct {
	PolicyNames []string `xml:"PolicyNames>member,omitempty"`
	IsTruncated bool     `xml:"IsTruncated"`
}

func (h *Handler) handleIAMListUserPolicies(w http.ResponseWriter, r *http.Request) {
	names, err := h.backend.ListIAMUserPolicies(iamFormValue(r, "UserName"))
	if err != nil {
		writeIAMError(w, http.StatusNotFound, "NoSuchEntity",
			"The user with the requested name cannot be found.")
		return
	}
	members := make([]string, 0, len(names))
	members = append(members, names...)
	resp := iamListUserPoliciesResponse{
		Xmlns: iamXmlns,
		ListUserPoliciesResult: iamListUserPoliciesResult{
			PolicyNames: members,
			IsTruncated: false,
		},
		ResponseMetadata: iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

type iamListAttachedUserPoliciesResponse struct {
	XMLName                        xml.Name                          `xml:"ListAttachedUserPoliciesResponse"`
	Xmlns                          string                            `xml:"xmlns,attr,omitempty"`
	ListAttachedUserPoliciesResult iamListAttachedUserPoliciesResult `xml:"ListAttachedUserPoliciesResult"`
	ResponseMetadata               iamResponseMetadata               `xml:"ResponseMetadata"`
}

type iamListAttachedUserPoliciesResult struct {
	AttachedPolicies []string `xml:"AttachedPolicies>member,omitempty"`
	IsTruncated      bool     `xml:"IsTruncated"`
}

func (h *Handler) handleIAMListAttachedUserPolicies(w http.ResponseWriter, r *http.Request) {
	resp := iamListAttachedUserPoliciesResponse{
		Xmlns:                          iamXmlns,
		ListAttachedUserPoliciesResult: iamListAttachedUserPoliciesResult{IsTruncated: false},
		ResponseMetadata:               iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

type iamListGroupsResponse struct {
	XMLName          xml.Name            `xml:"ListGroupsResponse"`
	Xmlns            string              `xml:"xmlns,attr,omitempty"`
	ListGroupsResult iamListGroupsResult `xml:"ListGroupsResult"`
	ResponseMetadata iamResponseMetadata `xml:"ResponseMetadata"`
}

type iamListGroupsResult struct {
	Groups      []string `xml:"Groups>member,omitempty"`
	IsTruncated bool     `xml:"IsTruncated"`
}

func (h *Handler) handleIAMListGroups(w http.ResponseWriter, r *http.Request) {
	resp := iamListGroupsResponse{
		Xmlns:            iamXmlns,
		ListGroupsResult: iamListGroupsResult{IsTruncated: false},
		ResponseMetadata: iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

type iamListRolesResponse struct {
	XMLName          xml.Name            `xml:"ListRolesResponse"`
	Xmlns            string              `xml:"xmlns,attr,omitempty"`
	ListRolesResult  iamListRolesResult  `xml:"ListRolesResult"`
	ResponseMetadata iamResponseMetadata `xml:"ResponseMetadata"`
}

type iamListRolesResult struct {
	Roles       []backend.IAMRole `xml:"Roles>member,omitempty"`
	IsTruncated bool              `xml:"IsTruncated"`
}

func (h *Handler) handleIAMListRoles(w http.ResponseWriter, r *http.Request) {
	resp := iamListRolesResponse{
		Xmlns: iamXmlns,
		ListRolesResult: iamListRolesResult{
			Roles: h.backend.ListRoles(
				h.backend.PrincipalForAccessKey(extractAccessKey(r)).AccountID,
				iamFormValue(r, "PathPrefix"),
			),
		},
		ResponseMetadata: iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

type iamListOpenIDConnectProvidersResponse struct {
	XMLName                          xml.Name                            `xml:"ListOpenIDConnectProvidersResponse"`
	Xmlns                            string                              `xml:"xmlns,attr,omitempty"`
	ListOpenIDConnectProvidersResult iamListOpenIDConnectProvidersResult `xml:"ListOpenIDConnectProvidersResult"`
	ResponseMetadata                 iamResponseMetadata                 `xml:"ResponseMetadata"`
}

type iamListOpenIDConnectProvidersResult struct {
	OpenIDConnectProviderList []string `xml:"OpenIDConnectProviderList>member,omitempty"`
}

func (h *Handler) handleIAMListOpenIDConnectProviders(w http.ResponseWriter, r *http.Request) {
	resp := iamListOpenIDConnectProvidersResponse{
		Xmlns:                            iamXmlns,
		ListOpenIDConnectProvidersResult: iamListOpenIDConnectProvidersResult{},
		ResponseMetadata:                 iamResponseMetadata{RequestID: backend.NewUUID()},
	}
	h.writeIAMResponse(w, resp)
}

func (h *Handler) handleGetCallerIdentity(w http.ResponseWriter, r *http.Request) {
	principal := h.backend.PrincipalForAccessKey(extractAccessKey(r))
	account, arn, user := principal.AccountID, principal.ARN, principal.AccessKey
	if principal.Anonymous || principal.CanonicalID == backend.DefaultOwner().ID {
		account = backend.DefaultAccountID
		arn = "arn:aws:iam::" + account + ":root"
		user = account
	}
	var resp struct {
		XMLName  xml.Name            `xml:"GetCallerIdentityResponse"`
		Xmlns    string              `xml:"xmlns,attr"`
		UserID   string              `xml:"GetCallerIdentityResult>UserId"`
		Account  string              `xml:"GetCallerIdentityResult>Account"`
		ARN      string              `xml:"GetCallerIdentityResult>Arn"`
		Metadata iamResponseMetadata `xml:"ResponseMetadata"`
	}
	resp.Xmlns = "https://sts.amazonaws.com/doc/2011-06-15/"
	if s, ok := h.backend.RoleSession(extractAccessKey(r)); ok {
		account, arn, user = s.Account, s.AssumedARN(), s.RoleID+":"+s.SessionName
	}
	resp.Account, resp.ARN, resp.UserID = account, arn, user
	resp.Metadata.RequestID = w.Header().Get("x-amz-request-id")
	h.writeIAMResponse(w, resp)
}
