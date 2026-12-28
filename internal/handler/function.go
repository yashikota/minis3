package handler

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

const lambdaRoot = "/2015-03-31/functions"

var (
	functionName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	grantID      = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,100}$`)
)

func functionJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
}

func functionError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("x-amzn-errortype", code)
	if code == "ValidationException" {
		functionJSON(w, status, map[string]string{"message": message})
		return
	}
	functionJSON(w, status, map[string]string{"Type": "User", "Message": message})
}

// This local Lambda API only manages S3 destinations. The archive is hashed
// as opaque bytes and never extracted, stored or executed.
func (h *Handler) createFunction(w http.ResponseWriter, r *http.Request, scope string) {
	var in struct {
		FunctionName, Role, Runtime, Handler, Description string
		Timeout, MemorySize                               int
		Code                                              struct{ ZipFile []byte }
	}
	in.MemorySize = 128
	in.Timeout = 3
	if json.NewDecoder(io.LimitReader(r.Body, 72<<20)).Decode(&in) != nil ||
		!functionName.MatchString(in.FunctionName) ||
		in.Runtime == "" ||
		in.Handler == "" ||
		len(in.Code.ZipFile) == 0 {
		functionError(w, 400, "InvalidParameterValueException", "Invalid function configuration")
		return
	}
	account := strings.Split(scope, ":")[4]
	role, ok := h.backend.GetRole(account, in.Role[strings.LastIndexByte(in.Role, '/')+1:])
	trust := backend.PolicyEvalContext{
		Principal: &backend.PolicyPrincipal{Service: "lambda.amazonaws.com"},
		Action:    "sts:AssumeRole",
		Resource:  in.Role,
	}
	if !ok || role.Arn != in.Role ||
		backend.EvaluateBucketPolicyAccess(
			role.AssumeRolePolicyDocument,
			trust,
		) != backend.PolicyEffectAllow {
		functionError(
			w,
			400,
			"InvalidParameterValueException",
			"The role defined for the function cannot be assumed by Lambda.",
		)
		return
	}
	arn := scope + "function:" + in.FunctionName
	codeHash := sha256.Sum256(in.Code.ZipFile)
	runtimeARN := strings.TrimSuffix(scope, account+":") + ":runtime:" + sha256Hash(in.Runtime)
	config := map[string]any{
		"FunctionName":         in.FunctionName,
		"FunctionArn":          arn,
		"Description":          in.Description,
		"Handler":              in.Handler,
		"Role":                 in.Role,
		"Runtime":              in.Runtime,
		"PackageType":          "Zip",
		"CodeSha256":           base64.StdEncoding.EncodeToString(codeHash[:]),
		"CodeSize":             len(in.Code.ZipFile),
		"State":                "Active",
		"LastUpdateStatus":     "Successful",
		"Version":              "$LATEST",
		"MemorySize":           in.MemorySize,
		"Timeout":              in.Timeout,
		"RevisionId":           backend.NewUUID(),
		"LastModified":         time.Now().UTC().Format("2006-01-02T15:04:05.000-0700"),
		"Architectures":        []string{"x86_64"},
		"EphemeralStorage":     map[string]int{"Size": 512},
		"RuntimeVersionConfig": map[string]string{"RuntimeVersionArn": runtimeARN},
		"SnapStart":            map[string]string{"OptimizationStatus": "Off", "ApplyOn": "None"},
		"TracingConfig":        map[string]string{"Mode": "PassThrough"},
		"LoggingConfig": map[string]string{
			"LogFormat": "Text",
			"LogGroup":  "/aws/lambda/" + in.FunctionName,
		},
	}
	data, _ := json.Marshal(config)
	if !h.backend.CreateDestination(arn, map[string]string{"Configuration": string(data)}, nil) {
		functionError(
			w,
			409,
			"ResourceConflictException",
			"Function already exist: "+in.FunctionName,
		)
		return
	}
	functionJSON(w, 201, config)
}

func (h *Handler) handleFunction(w http.ResponseWriter, r *http.Request) {
	caller := h.backend.PrincipalForAccessKey(extractAccessKey(r))
	if caller.Anonymous || caller.ARN != "arn:aws:iam::"+caller.AccountID+":root" {
		functionError(w, 403, "AccessDeniedException", "Access denied")
		return
	}
	scope := h.serviceScope(r, "lambda")
	if r.URL.Path == lambdaRoot && r.Method == http.MethodPost {
		h.createFunction(w, r, scope)
		return
	}
	name, operation, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, lambdaRoot+"/"), "/")
	name = strings.TrimPrefix(name, scope+"function:")
	arn := scope + "function:" + name
	attrs := h.backend.DestinationAttributes(arn, nil, nil)
	if attrs == nil {
		functionError(w, 404, "ResourceNotFoundException", "Function not found: "+arn)
		return
	}
	switch {
	case r.Method == http.MethodGet && operation == "configuration":
		functionJSON(w, 200, json.RawMessage(attrs["Configuration"]))
	case r.Method == http.MethodDelete && operation == "":
		h.backend.DeleteDestination(arn)
		functionJSON(w, 204, nil)
	case r.Method == http.MethodGet && operation == "policy":
		if attrs["Policy"] == "" {
			functionError(
				w,
				404,
				"ResourceNotFoundException",
				"The resource you requested does not exist.",
			)
			return
		}
		functionJSON(
			w,
			200,
			map[string]any{
				"Policy":              attrs["Policy"],
				"RevisionId":          attrs["PolicyRevision"],
				"PublicAccessAllowed": false,
			},
		)
	case r.Method == http.MethodPost && operation == "policy":
		h.addFunctionPermission(w, r, arn)
	case r.Method == http.MethodDelete && strings.HasPrefix(operation, "policy/"):
		if err := h.backend.SetFunctionGrant(
			arn,
			strings.TrimPrefix(operation, "policy/"),
			nil,
		); err != nil {
			functionError(w, 404, "ResourceNotFoundException", err.Error())
			return
		}
		functionJSON(w, 204, nil)
	default:
		functionError(w, 404, "ResourceNotFoundException", "Unsupported function operation")
	}
}

func (h *Handler) addFunctionPermission(w http.ResponseWriter, r *http.Request, arn string) {
	var in struct{ StatementId, Principal, Action, SourceArn, SourceAccount string }
	if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in) != nil ||
		!grantID.MatchString(in.StatementId) ||
		in.Principal != "s3.amazonaws.com" ||
		in.Action != "lambda:InvokeFunction" {
		functionError(w, 400, "ValidationException", "Invalid S3 invocation permission")
		return
	}
	grant := backend.FunctionGrant{
		Sid:       in.StatementId,
		Effect:    "Allow",
		Principal: map[string]string{"Service": in.Principal},
		Action:    in.Action,
		Resource:  arn,
		Condition: map[string]map[string]string{},
	}
	if in.SourceArn != "" {
		grant.Condition["ArnLike"] = map[string]string{"AWS:SourceArn": in.SourceArn}
	}
	if in.SourceAccount != "" {
		if len(in.SourceAccount) != 12 || !validExpectedOwner(in.SourceAccount) {
			functionError(
				w,
				400,
				"ValidationException",
				fmt.Sprintf(
					`1 validation error detected: Value '%s' at 'sourceAccount' failed to satisfy constraint: Member must satisfy regular expression pattern: \d{12}`,
					in.SourceAccount,
				),
			)
			return
		}
		grant.Condition["StringEquals"] = map[string]string{"AWS:SourceAccount": in.SourceAccount}
	}
	if err := h.backend.SetFunctionGrant(arn, in.StatementId, &grant); err != nil {
		if err == backend.ErrGrantExists {
			functionError(w, 409, "ResourceConflictException", err.Error())
		} else {
			functionError(w, 404, "ResourceNotFoundException", err.Error())
		}
		return
	}
	data, _ := json.Marshal(grant)
	functionJSON(w, 201, map[string]string{"Statement": string(data)})
}

// Lambda logging destinations have an independent lifetime. A function which
// has never run does not implicitly create its log group.
func (h *Handler) handleLogGroup(w http.ResponseWriter, r *http.Request, action string) {
	caller := h.backend.PrincipalForAccessKey(extractAccessKey(r))
	if caller.Anonymous || caller.ARN != "arn:aws:iam::"+caller.AccountID+":root" {
		logGroupError(w, 403, "AccessDeniedException", "Access denied")
		return
	}
	var in struct {
		LogGroupName string
		Tags         map[string]string
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil || in.LogGroupName == "" {
		logGroupError(w, 400, "InvalidParameterException", "Invalid log group name")
		return
	}
	arn := h.serviceScope(r, "logs") + "log-group:" + in.LogGroupName
	switch action {
	case "CreateLogGroup":
		if !h.backend.CreateDestination(arn, nil, in.Tags) {
			logGroupError(
				w,
				400,
				"ResourceAlreadyExistsException",
				"The specified log group already exists.",
			)
			return
		}
	case "DeleteLogGroup":
		if !h.backend.DeleteDestination(arn) {
			logGroupError(
				w,
				400,
				"ResourceNotFoundException",
				"The specified log group does not exist.",
			)
			return
		}
	default:
		writeNotImplemented(w)
		return
	}
	functionJSON(w, 200, struct{}{})
}

func logGroupError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"__type": code, "message": message})
}
