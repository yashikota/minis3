package handler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

// Handler handles HTTP requests for S3 operations.
type Handler struct {
	stackMu sync.Mutex
	stacks  map[string]*bucketStack
	options Options
	backend *backend.Backend

	lifecycleMu        sync.Mutex
	lastLifecycleApply time.Time

	loggingMu         sync.Mutex
	pendingLogBatches map[string]*serverAccessLogBatch

	credentialsMu     sync.RWMutex
	extraCredentials  map[string]string
	directorySessions map[string]directorySession

	hooks handlerHooks
}

const serverAccessLogRollInterval = 5 * time.Second

var errLogFlushAccessDenied = errors.New("bucket logging access denied")

type requestContextKey string

const deleteLogKeysContextKey requestContextKey = "deleteLogKeys"

type serverAccessLogEntry struct {
	SourceBucket  string
	SourceAccount string
	Line          string
}

type serverAccessLogBatch struct {
	TargetBucket     string
	TargetPrefix     string
	LoggingType      string
	RollInterval     time.Duration
	RecordsBatchSize int
	Filter           *backend.LoggingFilter
	ObjectKeyFormat  *backend.TargetObjectKeyFormat
	TargetGrants     *backend.TargetGrants
	FirstEventAt     time.Time
	Entries          []serverAccessLogEntry
}

type recordingResponseWriter struct {
	http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
	request     *http.Request
}

func (rw *recordingResponseWriter) WriteHeader(statusCode int) {
	rw.status = statusCode
	rw.wroteHeader = true
	rw.ResponseWriter.WriteHeader(statusCode)
}

func (rw *recordingResponseWriter) Write(b []byte) (int, error) {
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	n, err := rw.ResponseWriter.Write(b)
	rw.bytes += int64(n)
	return n, err
}

var (
	lifecycleIntervalOnce  sync.Once
	lifecycleIntervalValue time.Duration
	lifecycleDayDuration   time.Duration
)

// New creates a new Handler with the given backend.
func New(b *backend.Backend) *Handler { return NewWithOptions(b, Options{}) }

// Options selects compatibility settings for non-AWS deployments.
type Options struct {
	// LegacyBucketDefaults enables ACLs without public access blocks and permits SSE-C by default.
	LegacyBucketDefaults bool
	// Ceph selects RGW protocol conventions where they differ from Amazon S3.
	Ceph bool
}

func NewWithOptions(b *backend.Backend, options Options) *Handler {
	return &Handler{
		options:           options,
		backend:           b,
		hooks:             defaultHooks(),
		pendingLogBatches: make(map[string]*serverAccessLogBatch),
	}
}

// generateRequestId generates a random request ID (16 hex characters).
func generateRequestId() string {
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

// ServeHTTP implements http.Handler interface.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := generateRequestId()
	hostID := generateRequestId()
	w.Header().Set("x-amz-request-id", requestID)
	w.Header().Set("x-amz-id-2", hostID)
	rw := &recordingResponseWriter{
		ResponseWriter: w, request: r,
		status: http.StatusOK,
	}
	h.handleRequest(rw, r)
	h.emitServerAccessLog(r, rw.status, rw.bytes, requestID, hostID)
}

// lookupCredential resolves an access key against the static test
// credentials, credentials added with addCredential and this handler's
// dynamic IAM access keys.
func (h *Handler) lookupCredential(accessKey string) (string, bool) {
	if secret, ok := DefaultCredentials()[accessKey]; ok {
		return secret, true
	}
	h.credentialsMu.RLock()
	secret, ok := h.extraCredentials[accessKey]
	h.credentialsMu.RUnlock()
	if ok {
		return secret, true
	}
	return h.backend.LookupCredential(accessKey)
}

// addCredential makes this handler accept accessKey with secretKey, in
// addition to the default and IAM credentials.
func (h *Handler) addCredential(accessKey, secretKey string) {
	h.credentialsMu.Lock()
	defer h.credentialsMu.Unlock()
	if h.extraCredentials == nil {
		h.extraCredentials = map[string]string{}
	}
	h.extraCredentials[accessKey] = secretKey
}

// handleRequest is the main dispatch point.
func (h *Handler) handleRequest(w http.ResponseWriter, r *http.Request) {
	// In S3 object paths a raw plus represents a space. Preserve %2B as
	// a literal plus and use the same path for signing, authorization and storage.
	if _, service := signingScope(r); service == "s3" || service == "s3express" {
		if escaped := r.URL.EscapedPath(); strings.Contains(escaped, "+") {
			r.URL.RawPath = strings.ReplaceAll(escaped, "+", "%20")
			r.URL.Path, _ = url.PathUnescape(r.URL.RawPath)
		}
	}
	h.applyLifecycleIfDue(time.Now().UTC())
	if path, ok := strings.CutPrefix(r.URL.Path, websiteRoot); ok {
		h.serveWebsite(w, r, path)
		return
	}
	r = r.WithContext(context.WithValue(
		r.Context(),
		credentialLookupContextKey{},
		h.lookupCredential,
	))

	if r.Method == http.MethodOptions {
		origin := r.Header.Get("Origin")
		requestMethod := r.Header.Get("Access-Control-Request-Method")
		requestHeaders := r.Header.Get("Access-Control-Request-Headers")
		if origin == "" || h.options.Ceph && requestMethod == "" {
			backend.WriteError(
				w,
				http.StatusBadRequest,
				"InvalidRequest",
				"Invalid CORS preflight request",
			)
			return
		}
		pathValue := r.URL.Path
		if pathValue == "/" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		bucketName, key := extractBucketAndKey(pathValue)
		bucketName = h.normalizeBucketNameForRequestAccessKey(bucketName, extractAccessKey(r))
		config, _ := h.backend.GetBucketCORS(bucketName)
		if applyCORSRule(w.Header(), config, origin, requestMethod, requestHeaders) {
			w.WriteHeader(http.StatusOK)
		} else {
			resource := "OBJECT"
			if config == nil || key == "" {
				resource = "BUCKET"
			}
			message := "CORSResponse: This CORS request is not allowed. This is usually because the evalution of Origin, request method / Access-Control-Request-Method or Access-Control-Request-Headers are not whitelisted by the resource's CORS spec."
			if config == nil {
				message = "CORSResponse: CORS is not enabled for this bucket."
			}
			backend.WriteDetailedError(
				w,
				403,
				backend.ErrorResponse{
					Code:         "AccessForbidden",
					Message:      message,
					ResourceType: resource,
					Method:       requestMethod,
				},
			)
		}
		return
	}

	// Admin endpoints (no S3 auth required)
	if strings.HasPrefix(r.URL.Path, "/_minis3/") {
		h.handleAdmin(w, r)
		return
	}

	// Health endpoint (no S3 auth required)
	if r.URL.Path == "/health" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			backend.WriteError(
				w,
				http.StatusMethodNotAllowed,
				"MethodNotAllowed",
				"The specified method is not allowed against this resource.",
			)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("ok\n"))
		}
		return
	}

	session, ok := h.prepareDirectorySession(w, r)
	if !ok {
		return
	}
	if session != nil {
		r = r.WithContext(
			context.WithValue(r.Context(), credentialLookupContextKey{}, session.lookup),
		)
	}

	role, assumed := h.backend.RoleSession(extractAccessKey(r))
	if assumed {
		token := r.Header.Get("X-Amz-Security-Token")
		if token == "" {
			token = r.URL.Query().Get("X-Amz-Security-Token")
		}
		if token != role.SessionToken ||
			(r.Header.Get("Authorization") == "" && !isPresignedURL(r)) {
			backend.WriteError(
				w,
				403,
				"InvalidToken",
				"The provided token is malformed or otherwise invalid.",
			)
			return
		}
		lookup := func(key string) (string, bool) { return role.SecretAccessKey, key == role.AccessKeyId }
		r = r.WithContext(context.WithValue(r.Context(), credentialLookupContextKey{}, lookup))
	}
	// The browser also needs the matching grant to read a signature error.
	if origin := r.Header.Get("Origin"); origin != "" && r.URL.Path != "/" {
		bucket, _ := extractBucketAndKey(r.URL.Path)
		caller := extractAccessKey(r)
		if session != nil {
			caller = session.caller
		}
		method := r.Header.Get("Access-Control-Request-Method")
		if method == "" {
			method = r.Method
		}
		h.setCORSHeadersForRequest(
			w,
			h.normalizeBucketNameForRequestAccessKey(bucket, caller),
			origin,
			method,
			r.Header.Get("Access-Control-Request-Headers"),
		)
	}
	// Verify presigned URL if applicable
	if isPresignedURL(r) {
		// Keep literal dot segments, but reject paths that would escape the URL root.
		depth := 0
		for part := range strings.SplitSeq(r.URL.Path, "/") {
			switch part {
			case "", ".":
			case "..":
				depth--
				if depth < 0 {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			default:
				depth++
			}
		}
		if err := h.hooks.verifyPresignedURL(r); err != nil {
			if pe, ok := err.(*presignedError); ok {
				pe.write(w, h.options.Ceph)
			} else {
				backend.WriteError(w, http.StatusForbidden, "AccessDenied", err.Error())
			}
			return
		}
	}
	if err := h.hooks.verifyAuthorizationHeader(r); err != nil {
		if pe, ok := err.(*presignedError); ok {
			pe.write(w, h.options.Ceph)
		} else {
			backend.WriteError(w, http.StatusForbidden, "AccessDenied", err.Error())
		}
		return
	}

	if session != nil {
		r = withCallerAccessKey(r, session.caller)
		r = r.WithContext(context.WithValue(r.Context(), directorySessionKey{}, session))
	}
	path := r.URL.Path
	if name, found := strings.CutPrefix(path, "/v20180820/tags/arn:aws:s3:::"); found && r.Header.Get("x-amz-account-id") != "" {
		h.handleResourceTags(w, r, name)
		return
	}
	if name, found := strings.CutPrefix(
		path,
		accessPointPath,
	); found && r.Header.Get("x-amz-account-id") != "" &&
		!strings.Contains(name, "/") {
		h.handleAccessPoint(w, r, name)
		return
	}
	path, ok = h.accessPointPath(w, r)
	if !ok {
		return
	}
	if _, service := signingScope(
		r,
	); service == "s3tables" &&
		strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
		h.handleManagedTables(w, r)
		return
	}
	if _, service := signingScope(
		r,
	); service == "lambda" && strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") &&
		(path == lambdaRoot || strings.HasPrefix(path, lambdaRoot+"/")) {
		h.handleFunction(w, r)
		return
	}
	if path == "/" {
		if op, ok := strings.CutPrefix(
			r.Header.Get("X-Amz-Target"),
			"TrentService.",
		); ok &&
			r.Method == http.MethodPost {
			h.handleKMS(w, r, op)
			return
		}
		h.handleService(w, r)
		return
	}

	accessKey := extractAccessKey(r)
	bucketName, key := extractBucketAndKey(path)
	bucketName = h.normalizeBucketNameForRequestAccessKey(bucketName, accessKey)
	if !h.validBucketScope(w, r, bucketName) {
		return
	}
	if expected := r.Header.Get(
		"x-amz-expected-bucket-owner",
	); !h.ownerMatches(
		bucketName,
		expected,
	) {
		if !h.options.Ceph && !validExpectedOwner(expected) {
			backend.WriteError(
				w,
				400,
				"InvalidBucketOwnerAWSAccountID",
				"The value of the expected bucket owner parameter must be an AWS Account ID... ["+expected+"]",
			)
			return
		}
		backend.WriteError(w, http.StatusForbidden, "AccessDenied", "Access Denied")
		return
	}
	q := r.URL.Query()
	// ACL, tagging, lock and in-progress multipart subresources resolve
	// their own target and do not create a new key.
	if len(key) > 1024 && !q.Has("tagging") && !q.Has("acl") && !q.Has("retention") &&
		!q.Has("legal-hold") &&
		!q.Has("uploadId") {
		backend.WriteError(w, http.StatusBadRequest, "KeyTooLongError", "Your key is too long")
		return
	}

	op := resolveS3Operation(r, key)
	if strings.HasSuffix(bucketName, "--x-s3") && key == "" && r.Method == http.MethodGet &&
		r.URL.Query().Has("session") {
		op = routerOp("CreateSession", "s3express:CreateSession")
	}
	if assumed && (op.Auth == authNone || strings.HasSuffix(bucketName, "--x-s3")) {
		backend.WriteError(w, 403, "AccessDenied", "Access Denied")
		return
	}
	if op.Auth == authRouter &&
		!h.authorizeOperation(r, bucketName, key, op) {
		h.writeDeniedOperation(w, r, bucketName, op.action(r.URL.Query()), key)
		return
	}

	if strings.HasSuffix(bucketName, "--x-s3") && h.handleDirectoryRequest(w, r, bucketName, key) {
		return
	}
	if key == "" {
		h.handleBucket(w, r, bucketName)
		if rw, ok := w.(*recordingResponseWriter); ok && rw.status >= 200 && rw.status < 300 &&
			(r.Method == http.MethodPut || r.Method == http.MethodDelete) &&
			op.Name != "CreateBucket" &&
			op.Name != "DeleteBucket" {
			h.backend.RecordBucketConfigurationWrite(bucketName, time.Now().UTC())
		}
	} else {
		h.handleObject(w, r, bucketName, key)
	}
}

func (h *Handler) applyLifecycleIfDue(now time.Time) {
	interval := lifecycleDebugInterval()

	h.lifecycleMu.Lock()
	if !h.lastLifecycleApply.IsZero() && now.Sub(h.lastLifecycleApply) < interval {
		h.lifecycleMu.Unlock()
		return
	}
	h.lastLifecycleApply = now
	h.lifecycleMu.Unlock()

	h.backend.ApplyLifecycle(now, lifecycleDayDuration)
}

func lifecycleDebugInterval() time.Duration {
	lifecycleIntervalOnce.Do(func() {
		const defaultSeconds = 10
		seconds := defaultSeconds
		lifecycleDayDuration = 24 * time.Hour
		if raw := strings.TrimSpace(os.Getenv("MINIS3_LC_DEBUG_INTERVAL_SECONDS")); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
				seconds = parsed
				lifecycleDayDuration = time.Duration(seconds) * time.Second
			}
		}
		lifecycleIntervalValue = time.Duration(seconds) * time.Second
	})
	return lifecycleIntervalValue
}

// handleAdmin handles non-S3 admin endpoints for test server management.
func (h *Handler) handleAdmin(w http.ResponseWriter, r *http.Request) {
	const bucketPrefix = "/_minis3/buckets/"
	if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, bucketPrefix) {
		name := strings.TrimPrefix(r.URL.Path, bucketPrefix)
		if name == "" {
			http.NotFound(w, r)
			return
		}
		if err := h.backend.ForceDeleteBucket(name); err != nil {
			backend.WriteError(w, http.StatusNotFound, "NoSuchBucket",
				"The specified bucket does not exist.")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.NotFound(w, r)
}

// extractAccessKey extracts the AWS access key from the Authorization header.
// callerAccessKeyContextKey overrides the caller identity of a request whose
// credentials are not in its headers (a POST Object form's AWSAccessKeyId).
type callerAccessKeyContextKey struct{}

// withCallerAccessKey returns r with its caller identified by accessKey.
func withCallerAccessKey(r *http.Request, accessKey string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), callerAccessKeyContextKey{}, accessKey))
}

func callerAccessKeyOverride(r *http.Request) (string, bool) {
	accessKey, ok := r.Context().Value(callerAccessKeyContextKey{}).(string)
	return accessKey, ok
}

func extractAccessKey(r *http.Request) string {
	if accessKey, ok := callerAccessKeyOverride(r); ok {
		return accessKey
	}
	auth := r.Header.Get("Authorization")
	if auth == "" {
		// Check query parameter for presigned URLs
		if ak := r.URL.Query().Get("X-Amz-Credential"); ak != "" {
			parts := strings.SplitN(ak, "/", 2)
			return parts[0]
		}
		if ak := r.URL.Query().Get("AWSAccessKeyId"); ak != "" {
			return ak
		}
		return ""
	}
	// AWS4-HMAC-SHA256 Credential=ACCESS_KEY/date/region/s3/aws4_request, ...
	if strings.HasPrefix(auth, "AWS4-HMAC-SHA256") {
		parts := strings.SplitN(auth, "Credential=", 2)
		if len(parts) < 2 {
			return ""
		}
		credParts := strings.SplitN(parts[1], "/", 2)
		return credParts[0]
	}
	// AWS ACCESS_KEY:signature
	if strings.HasPrefix(auth, "AWS ") {
		parts := strings.SplitN(auth[4:], ":", 2)
		return parts[0]
	}
	return ""
}

func (h *Handler) tenantFromAccessKey(accessKey string) string {
	if accessKey == "" {
		return ""
	}
	owner := h.hooks.ownerForAccessKey(accessKey)
	if owner == nil {
		return ""
	}
	if i := strings.Index(owner.ID, "$"); i > 0 {
		return owner.ID[:i]
	}
	return ""
}

func (h *Handler) normalizeBucketNameForRequestAccessKey(bucketName, accessKey string) string {
	if bucketName == "" {
		return bucketName
	}
	// Path-style tenant override for accessing global buckets from tenant-scoped clients.
	// e.g. ":bucket" should resolve to "bucket".
	if strings.HasPrefix(bucketName, ":") {
		return strings.TrimPrefix(bucketName, ":")
	}
	if strings.Contains(bucketName, ":") {
		return bucketName
	}
	tenant := h.tenantFromAccessKey(accessKey)
	if tenant == "" {
		return bucketName
	}
	return tenant + ":" + bucketName
}

func displayBucketName(bucketName string) string {
	if i := strings.Index(bucketName, ":"); i >= 0 && i+1 < len(bucketName) {
		return bucketName[i+1:]
	}
	return bucketName
}

func defaultLogField(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func queryHasInsensitive(r *http.Request, key string) bool {
	if r == nil {
		return false
	}
	for k := range r.URL.Query() {
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

func queryValueInsensitive(r *http.Request, key string) string {
	if r == nil {
		return ""
	}
	for k, values := range r.URL.Query() {
		if !strings.EqualFold(k, key) || len(values) == 0 {
			continue
		}
		return values[0]
	}
	return ""
}

func normalizeLoggingType(loggingType string) string {
	if strings.EqualFold(loggingType, backend.BucketLoggingTypeJournal) {
		return backend.BucketLoggingTypeJournal
	}
	return backend.BucketLoggingTypeStandard
}

func loggingRollInterval(logging *backend.LoggingEnabled) time.Duration {
	if logging == nil || logging.ObjectRollTime <= 0 {
		return serverAccessLogRollInterval
	}
	return time.Duration(logging.ObjectRollTime) * time.Second
}

func loggingFilterSignature(filter *backend.LoggingFilter) string {
	if filter == nil || filter.Key == nil || len(filter.Key.FilterRules) == 0 {
		return "nofilter"
	}
	var b strings.Builder
	for _, rule := range filter.Key.FilterRules {
		if b.Len() > 0 {
			b.WriteByte('|')
		}
		b.WriteString(strings.ToLower(strings.TrimSpace(rule.Name)))
		b.WriteByte('=')
		b.WriteString(rule.Value)
	}
	return b.String()
}

func matchesLoggingFilter(key string, filter *backend.LoggingFilter) bool {
	if key == "-" || filter == nil || filter.Key == nil {
		return true
	}
	for _, rule := range filter.Key.FilterRules {
		name := strings.ToLower(strings.TrimSpace(rule.Name))
		switch name {
		case "prefix":
			if !strings.HasPrefix(key, rule.Value) {
				return false
			}
		case "suffix":
			if !strings.HasSuffix(key, rule.Value) {
				return false
			}
		}
	}
	return true
}

func shouldLogJournalOperation(op string) bool {
	switch op {
	case "REST.PUT.ACL",
		"REST.PUT.LEGAL_HOLD",
		"REST.PUT.RETENTION",
		"REST.PUT.OBJECT_TAGGING",
		"REST.DELETE.OBJECT_TAGGING":
		return true
	}
	return strings.Contains(op, ".OBJECT")
}

func (h *Handler) loggingJournalMetadata(
	bucketName, key string,
	r *http.Request,
) (string, string, string) {
	versionID := queryValueInsensitive(r, "versionId")
	obj, err := h.hooks.getObjectVersionForLogging(h, bucketName, key, versionID)
	if err != nil && versionID != "" {
		obj, err = h.hooks.getObjectVersionForLogging(h, bucketName, key, "")
	}
	if err != nil || obj == nil {
		return "-", "-", "-"
	}
	size := strconv.FormatInt(obj.Size, 10)
	etag := obj.ETag
	if etag == "" {
		etag = "-"
	}
	if obj.VersionId == "" || obj.VersionId == "null" {
		return size, "-", etag
	}
	return size, obj.VersionId, etag
}

func (h *Handler) emitServerAccessLog(
	r *http.Request,
	statusCode int,
	responseBytes int64,
	requestID, hostID string,
) {
	accessKey := extractAccessKey(r)
	bucketName, key := extractBucketAndKey(r.URL.Path)
	bucketName = h.normalizeBucketNameForRequestAccessKey(bucketName, accessKey)
	if bucketName == "" {
		return
	}
	logging, err := h.hooks.getBucketLogging(h, bucketName)
	if err != nil || logging == nil || logging.LoggingEnabled == nil {
		return
	}
	sourceBucket, ok := h.hooks.getBucketForLogging(h, bucketName)
	if !ok {
		return
	}
	targetBucket := logging.LoggingEnabled.TargetBucket
	prefix := logging.LoggingEnabled.TargetPrefix
	if targetBucket == "" {
		return
	}
	loggingType := normalizeLoggingType(logging.LoggingEnabled.LoggingType)
	now := time.Now().UTC()

	bucketOwnerID := "-"
	if owner := backend.OwnerForAccessKey(sourceBucket.OwnerAccessKey); owner != nil &&
		owner.ID != "" {
		bucketOwnerID = owner.ID
	}

	remoteAddr := r.RemoteAddr
	if idx := strings.LastIndex(remoteAddr, ":"); idx != -1 {
		remoteAddr = remoteAddr[:idx]
	}
	if remoteAddr == "" {
		remoteAddr = "-"
	}
	requester := accessKey
	if requester == "" {
		requester = "-"
	}
	op := mapRequestToLoggingOperation(r, key)
	if loggingType == backend.BucketLoggingTypeJournal && !shouldLogJournalOperation(op) {
		return
	}
	requestURI := h.hooks.requestURIForLogging(r)
	if requestURI == "" {
		requestURI = r.URL.Path
	}

	referrer := r.Referer()
	if referrer == "" {
		referrer = "-"
	}
	userAgent := r.UserAgent()
	if userAgent == "" {
		userAgent = "-"
	}
	objectSize := "-"
	if r.ContentLength >= 0 {
		objectSize = strconv.FormatInt(r.ContentLength, 10)
	}
	errorCode := "-"
	if statusCode >= 400 {
		errorCode = "Error"
	}
	sigVersion := "-"
	if strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256") ||
		queryHasInsensitive(r, "X-Amz-Signature") {
		sigVersion = "SigV4"
	} else if strings.HasPrefix(r.Header.Get("Authorization"), "AWS ") ||
		queryHasInsensitive(r, "Signature") {
		sigVersion = "SigV2"
	}
	authType := loggingAuthType(r)
	aclRequired := h.loggingACLRequired(r, bucketName, key)
	requestLine := fmt.Sprintf("%s %s %s", r.Method, requestURI, r.Proto)
	recordBucketName := displayBucketName(bucketName)
	keysToLog := []string{"-"}
	if key != "" {
		keysToLog = []string{key}
	}
	if r.Method == http.MethodPost && queryHasInsensitive(r, "delete") {
		if deleteKeys, ok := r.Context().Value(deleteLogKeysContextKey).([]string); ok &&
			len(deleteKeys) > 0 {
			keysToLog = deleteKeys
		}
	}
	if loggingType == backend.BucketLoggingTypeJournal {
		filtered := make([]string, 0, len(keysToLog))
		for _, loggedKey := range keysToLog {
			if matchesLoggingFilter(loggedKey, logging.LoggingEnabled.Filter) {
				filtered = append(filtered, loggedKey)
			}
		}
		if len(filtered) == 0 {
			return
		}
		keysToLog = filtered
	}

	objectKeyFormat := logging.LoggingEnabled.TargetObjectKeyFormat
	if objectKeyFormat == nil {
		objectKeyFormat = &backend.TargetObjectKeyFormat{
			SimplePrefix: &backend.SimplePrefix{},
		}
	}
	formatKey := "simple"
	if objectKeyFormat.PartitionedPrefix != nil {
		formatKey = "partitioned:" + objectKeyFormat.PartitionedPrefix.PartitionDateSource
	}
	// Keep grants isolated per source and configuration revision.
	grantsKey := ""
	if logging.LoggingEnabled.TargetGrants != nil {
		grantsKey = bucketName + ":" + sourceBucket.LoggingConfigModifiedAt.Format(time.RFC3339Nano)
	}
	batchKey := strings.Join(
		[]string{
			targetBucket,
			prefix,
			formatKey,
			grantsKey,
			loggingType,
			strconv.Itoa(int(loggingRollInterval(logging.LoggingEnabled) / time.Second)),
			strconv.Itoa(logging.LoggingEnabled.RecordsBatchSize),
			loggingFilterSignature(logging.LoggingEnabled.Filter),
		},
		"|",
	)

	h.loggingMu.Lock()
	defer h.loggingMu.Unlock()
	batch, ok := h.pendingLogBatches[batchKey]
	if !ok {
		batch = &serverAccessLogBatch{
			TargetBucket:     targetBucket,
			TargetPrefix:     prefix,
			LoggingType:      loggingType,
			RollInterval:     loggingRollInterval(logging.LoggingEnabled),
			RecordsBatchSize: logging.LoggingEnabled.RecordsBatchSize,
			Filter:           logging.LoggingEnabled.Filter,
			ObjectKeyFormat:  objectKeyFormat,
			TargetGrants:     logging.LoggingEnabled.TargetGrants,
			FirstEventAt:     now,
		}
		h.pendingLogBatches[batchKey] = batch
	}
	sourceAccount := sourceAccountIDForLogging(sourceBucket.OwnerAccessKey)
	for _, loggedKey := range keysToLog {
		logLine := ""
		if loggingType == backend.BucketLoggingTypeJournal {
			journalSize, journalVersionID, journalETag := h.loggingJournalMetadata(
				bucketName,
				loggedKey,
				r,
			)
			logLine = fmt.Sprintf(
				"%s %s [%s] %s %s %s %s %s",
				bucketOwnerID,
				recordBucketName,
				now.Format("02/Jan/2006:15:04:05 +0000"),
				op,
				loggedKey,
				journalSize,
				journalVersionID,
				journalETag,
			)
		} else {
			logLine = fmt.Sprintf(
				"%s %s [%s] %s %s %s %s %s \"%s\" %d %s %d %s %s %s \"%s\" \"%s\" %s %s %s %s %s %s %s %s %s",
				bucketOwnerID,
				recordBucketName,
				now.Format("02/Jan/2006:15:04:05 +0000"),
				remoteAddr,
				requester,
				defaultLogField(requestID, "-"),
				op,
				loggedKey,
				requestLine,
				statusCode,
				errorCode,
				responseBytes,
				objectSize,
				"0",
				"0",
				referrer,
				userAgent,
				"-",
				defaultLogField(hostID, "-"),
				sigVersion,
				"-",
				authType,
				defaultLogField(r.Host, "-"),
				"-",
				"-",
				aclRequired,
			)
		}
		batch.Entries = append(batch.Entries, serverAccessLogEntry{
			SourceBucket:  bucketName,
			SourceAccount: sourceAccount,
			Line:          logLine,
		})
	}
}

func (h *Handler) flushServerAccessLogsIfDue(sourceBucketName string) error {
	now := time.Now().UTC()

	h.loggingMu.Lock()
	defer h.loggingMu.Unlock()

	for key, batch := range h.pendingLogBatches {
		interval := batch.RollInterval
		if interval <= 0 {
			interval = serverAccessLogRollInterval
		}
		if now.Sub(batch.FirstEventAt) < interval {
			continue
		}
		matchesSource := false
		for _, entry := range batch.Entries {
			if entry.SourceBucket == sourceBucketName {
				matchesSource = true
				break
			}
		}
		if !matchesSource {
			continue
		}
		if _, err := h.flushServerAccessLogBatch(batch, now); err != nil {
			return err
		}
		delete(h.pendingLogBatches, key)
	}
	return nil
}

func (h *Handler) flushServerAccessLogBatch(
	batch *serverAccessLogBatch,
	now time.Time,
) (string, error) {
	if batch == nil || len(batch.Entries) == 0 {
		return "", nil
	}
	seenSource := make(map[string]struct{})
	for _, entry := range batch.Entries {
		if entry.SourceBucket == "" {
			continue
		}
		if _, exists := seenSource[entry.SourceBucket]; exists {
			continue
		}
		seenSource[entry.SourceBucket] = struct{}{}
		sourceAccount := entry.SourceAccount
		if sourceAccount == "" {
			if sourceBucket, ok := h.backend.GetBucket(entry.SourceBucket); ok {
				sourceAccount = sourceAccountIDForLogging(sourceBucket.OwnerAccessKey)
			}
		}
		allowed, denyCode := h.bucketLoggingTargetPolicyAllowed(
			entry.SourceBucket,
			sourceAccount,
			batch.TargetBucket,
			batch.TargetPrefix,
		)
		if !allowed {
			if denyCode == "NoSuchKey" || denyCode == "NoSuchBucket" {
				return "", nil
			}
			return "", errLogFlushAccessDenied
		}
	}

	sourceBucketName := batch.Entries[0].SourceBucket
	sourceAccount := batch.Entries[0].SourceAccount
	if sourceAccount == "" {
		if sourceBucket, ok := h.backend.GetBucket(sourceBucketName); ok {
			sourceAccount = sourceAccountIDForLogging(sourceBucket.OwnerAccessKey)
		}
	}

	suffix := fmt.Sprintf(
		"%s-%019d-%s",
		now.Format("2006-01-02-15-04-05"),
		now.UnixNano(),
		generateRequestId(),
	)
	logKey := batch.TargetPrefix + suffix
	if batch.ObjectKeyFormat != nil && batch.ObjectKeyFormat.PartitionedPrefix != nil {
		logKey = fmt.Sprintf(
			"%s%s/default/%s/%04d/%02d/%02d/%s",
			batch.TargetPrefix,
			sourceAccount,
			displayBucketName(sourceBucketName),
			now.Year(),
			now.Month(),
			now.Day(),
			suffix,
		)
	}

	var body strings.Builder
	for _, entry := range batch.Entries {
		body.WriteString(entry.Line)
		body.WriteByte('\n')
	}
	owner := h.bucketOwner(batch.TargetBucket)
	var acl *backend.AccessControlPolicy
	if batch.TargetGrants != nil {
		target, ok := h.backend.GetBucket(batch.TargetBucket)
		if !ok || target.ObjectOwnership == backend.ObjectOwnershipBucketOwnerEnforced {
			return "", errLogFlushAccessDenied
		}
		acl = backend.NewDefaultACLForOwner(owner)
		acl.AccessControlList.Grants = append(
			acl.AccessControlList.Grants,
			batch.TargetGrants.Grants...)
		if target.PublicAccessBlock != nil && target.PublicAccessBlock.BlockPublicAcls &&
			isPublicACL(acl) {
			return "", errLogFlushAccessDenied
		}
	}
	_, err := h.hooks.putObjectForLogging(
		h,
		batch.TargetBucket,
		logKey,
		[]byte(body.String()),
		backend.PutObjectOptions{
			ContentType: "text/plain",
			Owner:       owner, ACL: acl,
		},
	)
	if err != nil {
		if errors.Is(err, backend.ErrBucketNotFound) {
			return "", nil
		}
		return "", err
	}
	return logKey, nil
}

// forceFlushServerAccessLogs flushes all pending log batches for the given
// source bucket unconditionally (ignoring the roll interval).
func (h *Handler) forceFlushServerAccessLogs(sourceBucketName string) (string, error) {
	now := time.Now().UTC()

	h.loggingMu.Lock()
	defer h.loggingMu.Unlock()

	var flushedKey string
	for key, batch := range h.pendingLogBatches {
		matchesSource := false
		for _, entry := range batch.Entries {
			if entry.SourceBucket == sourceBucketName {
				matchesSource = true
				break
			}
		}
		if !matchesSource {
			continue
		}
		logKey, err := h.flushServerAccessLogBatch(batch, now)
		if err != nil {
			return "", err
		}
		if logKey != "" {
			flushedKey = logKey
		}
		delete(h.pendingLogBatches, key)
	}
	return flushedKey, nil
}

func mapRequestToLoggingOperation(r *http.Request, key string) string {
	if key == "" {
		switch {
		case r.Method == http.MethodPut && queryHasInsensitive(r, "logging"):
			return "REST.PUT.BUCKET_LOGGING"
		case r.Method == http.MethodGet && queryHasInsensitive(r, "logging"):
			return "REST.GET.BUCKET_LOGGING"
		case r.Method == http.MethodPost && queryHasInsensitive(r, "delete"):
			return "REST.POST.DELETE_MULTI_OBJECT"
		case r.Method == http.MethodDelete:
			return "REST.DELETE.BUCKET"
		case r.Method == http.MethodPut:
			return "REST.PUT.BUCKET"
		case r.Method == http.MethodGet:
			return "REST.GET.BUCKET"
		default:
			return "REST.BUCKET"
		}
	}
	switch {
	case r.Method == http.MethodPut && queryHasInsensitive(r, "uploadId"):
		return "REST.PUT.PART"
	case r.Method == http.MethodPost && queryHasInsensitive(r, "uploadId"):
		return "REST.POST.UPLOAD"
	case r.Method == http.MethodPost && queryHasInsensitive(r, "uploads"):
		return "REST.POST.UPLOADS"
	case r.Method == http.MethodPost && queryHasInsensitive(r, "restore"):
		return "REST.POST.OBJECT_RESTORE"
	case r.Method == http.MethodPost && queryHasInsensitive(r, "delete"):
		return "REST.POST.DELETE_MULTI_OBJECT"
	case r.Method == http.MethodPut && queryHasInsensitive(r, "acl"):
		return "REST.PUT.ACL"
	case r.Method == http.MethodPut && queryHasInsensitive(r, "tagging"):
		return "REST.PUT.OBJECT_TAGGING"
	case r.Method == http.MethodDelete && queryHasInsensitive(r, "tagging"):
		return "REST.DELETE.OBJECT_TAGGING"
	case r.Method == http.MethodPut && queryHasInsensitive(r, "legal-hold"):
		return "REST.PUT.LEGAL_HOLD"
	case r.Method == http.MethodPut && queryHasInsensitive(r, "retention"):
		return "REST.PUT.RETENTION"
	case r.Method == http.MethodPut && r.Header.Get("x-amz-copy-source") != "":
		return "REST.PUT.OBJECT_COPY"
	case r.Method == http.MethodPut:
		return "REST.PUT.OBJECT"
	case r.Method == http.MethodGet:
		return "REST.GET.OBJECT"
	case r.Method == http.MethodHead:
		return "REST.HEAD.OBJECT"
	case r.Method == http.MethodDelete:
		return "REST.DELETE.OBJECT"
	default:
		return "REST.OBJECT"
	}
}

func loggingAuthType(r *http.Request) string {
	if isPresignedURL(r) || queryHasInsensitive(r, "X-Amz-Credential") ||
		(queryHasInsensitive(r, "AWSAccessKeyId") && queryHasInsensitive(r, "Signature")) {
		return "QueryString"
	}
	if r.Header.Get("Authorization") != "" {
		return "AuthHeader"
	}
	return "-"
}

func loggingActionFromRequest(r *http.Request, key string) string {
	if key == "" {
		switch r.Method {
		case http.MethodGet:
			return "s3:ListBucket"
		case http.MethodPut:
			return "s3:PutBucketLogging"
		default:
			return ""
		}
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		return "s3:GetObject"
	case http.MethodPut:
		return "s3:PutObject"
	default:
		return ""
	}
}

func (h *Handler) loggingACLRequired(r *http.Request, bucketName, key string) string {
	action := loggingActionFromRequest(r, key)
	if action == "" {
		return "-"
	}
	bucket, ok := h.backend.GetBucket(bucketName)
	if !ok {
		return "-"
	}
	accessKey := extractAccessKey(r)
	isAnonymous := isAnonymousRequest(r)
	if accessKey == bucket.OwnerAccessKey {
		return "-"
	}

	ctx := h.fillPolicyContext(r, bucketName, action, key, backend.PolicyEvalContext{})
	effect := backend.EvaluateBucketPolicyAccess(bucket.Policy, ctx)
	if effect == backend.PolicyEffectAllow {
		return "-"
	}
	requesterCanonicalID := ""
	if !isAnonymous {
		requesterCanonicalID = backend.OwnerForAccessKey(accessKey).ID
	}

	switch action {
	case "s3:ListBucket":
		acl, err := h.backend.GetBucketACL(bucketName)
		if err == nil && aclAllowsRead(acl, requesterCanonicalID, isAnonymous) {
			return "Yes"
		}
	case "s3:GetObject":
		acl, err := h.backend.GetObjectACL(bucketName, key, "")
		if err == nil && aclAllowsRead(acl, requesterCanonicalID, isAnonymous) {
			return "Yes"
		}
	}
	return "-"
}

// checkAccess evaluates bucket policy for the current request.
// Returns true if access is allowed, false if denied.
func (h *Handler) checkAccess(r *http.Request, bucketName, action, key string) bool {
	return h.checkAccessWithContext(r, bucketName, action, key, backend.PolicyEvalContext{})
}

// checkAccessWithContext evaluates bucket policy with additional context (tags, etc.).
func (h *Handler) checkAccessWithContext(
	r *http.Request,
	bucketName, action, key string,
	ctx backend.PolicyEvalContext,
) bool {
	bucket, ok := h.backend.GetBucket(bucketName)
	if !ok {
		return true // bucket doesn't exist yet, allow
	}

	accessKey := extractAccessKey(r)
	isAnonymous := isAnonymousRequest(r)
	isOwner := accessKey == bucket.OwnerAccessKey
	if bucket.RequestPaymentPayer == backend.RequestPayerRequester {
		if isAnonymous ||
			(!isOwner && r.Header.Get("x-amz-request-payer") != "requester" && r.URL.Query().Get("x-amz-request-payer") != "requester") {
			return false
		}
	}
	ownerImplicit := bucket.OwnerAccessKey == "" && isAnonymous
	requesterCanonicalID := ""
	if !isAnonymous {
		requesterCanonicalID = backend.OwnerForAccessKey(accessKey).ID
	}

	ctx = h.fillPolicyContext(r, bucketName, action, key, ctx)
	if bucket.DirectoryZone != "" {
		session, _ := r.Context().Value(directorySessionKey{}).(*directorySession)
		if action == "s3express:CreateSession" || session != nil && session.bucket == bucketName {
			if isAnonymous {
				return false
			}
			ctx.Action = "s3express:CreateSession"
			ctx.Resource = bucket.DirectoryARN
			mode := "ReadWrite"
			if session != nil && session.readOnly ||
				session == nil &&
					strings.EqualFold(r.Header.Get("x-amz-create-session-mode"), "ReadOnly") {
				mode = "ReadOnly"
			}
			ctx.ConditionKeys["s3express:sessionmode"] = []string{mode}
		}
	}

	identity, managed := h.identityPolicyEffect(bucket, ctx)
	effect := backend.EvaluateBucketPolicyAccess(bucket.Policy, ctx)
	if managed {
		if identity == backend.PolicyEffectDeny || effect == backend.PolicyEffectDeny {
			return false
		}
		if ctx.Principal.AccountID == h.backend.PrincipalForAccessKey(
			bucket.OwnerAccessKey,
		).AccountID {
			return identity == backend.PolicyEffectAllow || effect == backend.PolicyEffectAllow
		}
		if _, assumed := h.backend.RoleSession(accessKey); assumed {
			return identity == backend.PolicyEffectAllow && effect == backend.PolicyEffectAllow
		}
	}
	// Explicit Deny overrides everything, even for owner —
	// UNLESS the owner is managing bucket policy operations and the policy
	// was NOT set with ConfirmRemoveSelfBucketAccess.
	if effect == backend.PolicyEffectDeny {
		if isOwner && !bucket.PolicyDenySelfAccess && isBucketPolicyAction(action) {
			// Owner exempt from deny for bucket policy management
		} else {
			return false
		}
	}

	publicBlock := h.getBucketPublicAccessBlock(bucketName)
	ignorePublicACLs := publicBlock != nil && publicBlock.IgnorePublicAcls
	restrictPublicBuckets := publicBlock != nil && publicBlock.RestrictPublicBuckets
	hasPublicPolicy := backend.IsPolicyPublic(bucket.Policy)

	// RestrictPublicBuckets blocks non-owner access granted by public policy.
	if restrictPublicBuckets && hasPublicPolicy && !isOwner && !ownerImplicit {
		return false
	}

	// Non-owner can be allowed by explicit policy allow.
	if effect == backend.PolicyEffectAllow {
		return true
	}
	// Bucket owner access is preserved unless explicitly denied.
	if isOwner &&
		(key == "" || ownerImplicit || bucket.ObjectOwnership == backend.ObjectOwnershipBucketOwnerEnforced || ownerBypassesObjectACL(action)) {
		return true
	}
	// If there is a matching Allow statement but conditions did not match,
	// the request is denied rather than falling back to ACLs.
	if backend.HasAllowStatementForRequest(bucket.Policy, ctx) {
		return false
	}

	// When ACLs are disabled (BucketOwnerEnforced), only owner/policy can grant access.
	if strings.EqualFold(bucket.ObjectOwnership, backend.ObjectOwnershipBucketOwnerEnforced) {
		return false
	}

	switch action {
	case "s3:ListBucket", "s3:ListBucketVersions", "s3:ListBucketMultipartUploads",
		"s3:ListMultipartUploadParts":
		acl, err := h.hooks.getBucketACLForAccessCheck(h, bucketName)
		if err != nil {
			return false
		}
		acl = effectiveACLForResponse(acl, ignorePublicACLs)
		return aclAllowsRead(acl, requesterCanonicalID, isAnonymous)
	case "s3:PutObject", "s3:AbortMultipartUpload":
		acl, err := h.hooks.getBucketACLForAccessCheck(h, bucketName)
		if err != nil {
			return false
		}
		acl = effectiveACLForResponse(acl, ignorePublicACLs)
		return aclAllowsWrite(acl, requesterCanonicalID, isAnonymous)
	case "s3:GetBucketAcl":
		acl, err := h.hooks.getBucketACLForAccessCheck(h, bucketName)
		if err != nil {
			return false
		}
		acl = effectiveACLForResponse(acl, ignorePublicACLs)
		return aclAllowsACP(acl, requesterCanonicalID, isAnonymous, backend.PermissionReadACP)
	case "s3:PutBucketAcl":
		acl, err := h.hooks.getBucketACLForAccessCheck(h, bucketName)
		if err != nil {
			return false
		}
		acl = effectiveACLForResponse(acl, ignorePublicACLs)
		return aclAllowsACP(acl, requesterCanonicalID, isAnonymous, backend.PermissionWriteACP)
	case "s3:GetObjectAcl", "s3:GetObjectVersionAcl":
		if key == "" {
			return false
		}
		acl, err := h.hooks.getObjectACLForAccessCheck(
			h,
			bucketName,
			key,
			r.URL.Query().Get("versionId"),
		)
		if err != nil {
			if errors.Is(err, backend.ErrObjectNotFound) ||
				errors.Is(err, backend.ErrVersionNotFound) {
				bucketACL, bucketErr := h.hooks.getBucketACLForAccessCheck(h, bucketName)
				if bucketErr != nil {
					return false
				}
				bucketACL = effectiveACLForResponse(bucketACL, ignorePublicACLs)
				return aclAllowsACP(
					bucketACL,
					requesterCanonicalID,
					isAnonymous,
					backend.PermissionReadACP,
				)
			}
			return false
		}
		acl = effectiveACLForResponse(acl, ignorePublicACLs)
		return aclAllowsACP(acl, requesterCanonicalID, isAnonymous, backend.PermissionReadACP)
	case "s3:PutObjectAcl", "s3:PutObjectVersionAcl":
		if key == "" {
			return false
		}
		acl, err := h.hooks.getObjectACLForAccessCheck(
			h,
			bucketName,
			key,
			r.URL.Query().Get("versionId"),
		)
		if err != nil {
			if errors.Is(err, backend.ErrObjectNotFound) ||
				errors.Is(err, backend.ErrVersionNotFound) {
				bucketACL, bucketErr := h.hooks.getBucketACLForAccessCheck(h, bucketName)
				if bucketErr != nil {
					return false
				}
				bucketACL = effectiveACLForResponse(bucketACL, ignorePublicACLs)
				return aclAllowsACP(
					bucketACL,
					requesterCanonicalID,
					isAnonymous,
					backend.PermissionWriteACP,
				)
			}
			return false
		}
		acl = effectiveACLForResponse(acl, ignorePublicACLs)
		return aclAllowsACP(acl, requesterCanonicalID, isAnonymous, backend.PermissionWriteACP)
	case "s3:GetObject", "s3:GetObjectVersion",
		"s3:GetObjectAttributes", "s3:GetObjectVersionAttributes":
		if key == "" {
			return false
		}
		acl, err := h.hooks.getObjectACLForAccessCheck(
			h,
			bucketName,
			key,
			r.URL.Query().Get("versionId"),
		)
		if err == nil {
			acl = effectiveACLForResponse(acl, ignorePublicACLs)
			return aclAllowsRead(acl, requesterCanonicalID, isAnonymous)
		}
		// Missing objects (including latest delete marker) should be authorized
		// by bucket read ACL so the caller gets 404 instead of 403.
		if errors.Is(err, backend.ErrObjectNotFound) || errors.Is(err, backend.ErrVersionNotFound) {
			bucketACL, bucketErr := h.hooks.getBucketACLForAccessCheck(h, bucketName)
			if bucketErr != nil {
				return false
			}
			bucketACL = effectiveACLForResponse(bucketACL, ignorePublicACLs)
			return aclAllowsRead(bucketACL, requesterCanonicalID, isAnonymous)
		}
		return false
	case "s3:GetObjectTagging", "s3:GetObjectVersionTagging":
		if key == "" {
			return false
		}
		acl, err := h.hooks.getObjectACLForAccessCheck(
			h,
			bucketName,
			key,
			r.URL.Query().Get("versionId"),
		)
		if err == nil {
			acl = effectiveACLForResponse(acl, ignorePublicACLs)
			return aclAllowsRead(acl, requesterCanonicalID, isAnonymous)
		}
		if errors.Is(err, backend.ErrObjectNotFound) || errors.Is(err, backend.ErrVersionNotFound) {
			bucketACL, bucketErr := h.hooks.getBucketACLForAccessCheck(h, bucketName)
			if bucketErr != nil {
				return false
			}
			bucketACL = effectiveACLForResponse(bucketACL, ignorePublicACLs)
			return aclAllowsRead(bucketACL, requesterCanonicalID, isAnonymous)
		}
		return false
	case "s3:RestoreObject":
		if key == "" {
			return false
		}
		acl, err := h.hooks.getBucketACLForAccessCheck(h, bucketName)
		if err != nil {
			return false
		}
		acl = effectiveACLForResponse(acl, ignorePublicACLs)
		return aclAllowsWrite(acl, requesterCanonicalID, isAnonymous)
	case "s3:PutObjectTagging",
		"s3:PutObjectVersionTagging",
		"s3:DeleteObjectTagging",
		"s3:DeleteObjectVersionTagging",
		"s3:DeleteObject",
		"s3:DeleteObjectVersion":
		if key == "" {
			return false
		}
		acl, err := h.hooks.getObjectACLForAccessCheck(
			h,
			bucketName,
			key,
			r.URL.Query().Get("versionId"),
		)
		if err == nil {
			acl = effectiveACLForResponse(acl, ignorePublicACLs)
			return aclAllowsWrite(acl, requesterCanonicalID, isAnonymous)
		}
		if errors.Is(err, backend.ErrObjectNotFound) || errors.Is(err, backend.ErrVersionNotFound) {
			bucketACL, bucketErr := h.hooks.getBucketACLForAccessCheck(h, bucketName)
			if bucketErr != nil {
				return false
			}
			bucketACL = effectiveACLForResponse(bucketACL, ignorePublicACLs)
			return aclAllowsWrite(bucketACL, requesterCanonicalID, isAnonymous)
		}
		return false
	default:
		return false
	}
}

// authorizeOperation checks the IAM action of a router-authorized operation.
// Object operations see the object's existing tags (s3:ExistingObjectTag).
func (h *Handler) authorizeOperation(
	r *http.Request,
	bucketName, key string,
	op s3Operation,
) bool {
	action := op.action(r.URL.Query())
	if key == "" {
		return h.checkAccess(r, bucketName, action, key)
	}
	versionID := r.URL.Query().Get("versionId")
	return h.checkAccessWithContext(r, bucketName, action, key, backend.PolicyEvalContext{
		ExistingObjectTags: h.existingObjectTagsForPolicy(bucketName, key, versionID),
	})
}

func policyResourceARN(bucketName, key string) string {
	bucketForPolicy := displayBucketName(bucketName)
	if key != "" {
		return fmt.Sprintf("arn:aws:s3:::%s/%s", bucketForPolicy, key)
	}
	return fmt.Sprintf("arn:aws:s3:::%s", bucketForPolicy)
}

func ownerBypassesObjectACL(action string) bool {
	switch action {
	case "s3:GetObjectAcl", "s3:PutObjectAcl", "s3:GetObjectVersionAcl", "s3:PutObjectVersionAcl":
		return false
	default:
		return true
	}
}

// isBucketPolicyAction returns true for bucket policy management actions.
// The bucket owner is exempt from Deny for these actions unless
// ConfirmRemoveSelfBucketAccess was set.
func isBucketPolicyAction(action string) bool {
	switch action {
	case "s3:GetBucketPolicy", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy":
		return true
	default:
		return false
	}
}

func (h *Handler) getBucketPublicAccessBlock(
	bucketName string,
) *backend.PublicAccessBlockConfiguration {
	config, err := h.backend.GetPublicAccessBlock(bucketName)
	if err != nil {
		return nil
	}
	return config
}

func (h *Handler) requesterOwner(r *http.Request) *backend.Owner {
	return h.hooks.ownerForAccessKey(extractAccessKey(r))
}

func (h *Handler) bucketOwner(bucketName string) *backend.Owner {
	bucket, ok := h.backend.GetBucket(bucketName)
	if !ok {
		return backend.DefaultOwner()
	}
	return h.hooks.ownerForAccessKey(bucket.OwnerAccessKey)
}

func isPublicACL(acl *backend.AccessControlPolicy) bool {
	if acl == nil {
		return false
	}
	for _, grant := range acl.AccessControlList.Grants {
		if grant.Grantee == nil {
			continue
		}
		if grant.Grantee.URI != backend.AllUsersURI &&
			grant.Grantee.URI != backend.AuthenticatedUsersURI {
			continue
		}
		switch grant.Permission {
		case backend.PermissionRead, backend.PermissionWrite, backend.PermissionFullControl:
			return true
		}
	}
	return false
}

func effectiveACLForResponse(
	acl *backend.AccessControlPolicy,
	ignorePublicACLs bool,
) *backend.AccessControlPolicy {
	if acl == nil || !ignorePublicACLs {
		return acl
	}

	filtered := *acl
	filtered.AccessControlList = backend.AccessControlList{
		Grants: make([]backend.Grant, 0, len(acl.AccessControlList.Grants)),
	}

	for _, grant := range acl.AccessControlList.Grants {
		if grant.Grantee != nil &&
			(grant.Grantee.URI == backend.AllUsersURI ||
				grant.Grantee.URI == backend.AuthenticatedUsersURI) {
			continue
		}
		filtered.AccessControlList.Grants = append(filtered.AccessControlList.Grants, grant)
	}

	return &filtered
}

func aclAllowsRead(
	acl *backend.AccessControlPolicy,
	requesterCanonicalID string,
	isAnonymous bool,
) bool {
	if acl == nil {
		return false
	}
	for _, grant := range acl.AccessControlList.Grants {
		if grant.Grantee == nil {
			continue
		}
		if grant.Permission != backend.PermissionRead &&
			grant.Permission != backend.PermissionFullControl {
			continue
		}
		if grant.Grantee.URI == backend.AllUsersURI {
			return true
		}
		if !isAnonymous && grant.Grantee.URI == backend.AuthenticatedUsersURI {
			return true
		}
		if requesterCanonicalID != "" && grant.Grantee.ID == requesterCanonicalID {
			return true
		}
	}
	return false
}

func aclAllowsWrite(
	acl *backend.AccessControlPolicy,
	requesterCanonicalID string,
	isAnonymous bool,
) bool {
	if acl == nil {
		return false
	}
	for _, grant := range acl.AccessControlList.Grants {
		if grant.Grantee == nil {
			continue
		}
		if grant.Permission != backend.PermissionWrite &&
			grant.Permission != backend.PermissionFullControl {
			continue
		}
		if grant.Grantee.URI == backend.AllUsersURI {
			return true
		}
		if !isAnonymous && grant.Grantee.URI == backend.AuthenticatedUsersURI {
			return true
		}
		if requesterCanonicalID != "" && grant.Grantee.ID == requesterCanonicalID {
			return true
		}
	}
	return false
}

func aclAllowsACP(
	acl *backend.AccessControlPolicy,
	requesterCanonicalID string,
	isAnonymous bool,
	permission string,
) bool {
	if acl == nil {
		return false
	}
	// Object and bucket owners retain ACP privileges even when explicit
	// owner grants are omitted from the ACL.
	if !isAnonymous &&
		requesterCanonicalID != "" &&
		acl.Owner != nil &&
		acl.Owner.ID == requesterCanonicalID {
		return true
	}
	for _, grant := range acl.AccessControlList.Grants {
		if grant.Grantee == nil {
			continue
		}
		if grant.Permission != permission && grant.Permission != backend.PermissionFullControl {
			continue
		}
		if grant.Grantee.URI == backend.AllUsersURI {
			return true
		}
		if !isAnonymous && grant.Grantee.URI == backend.AuthenticatedUsersURI {
			return true
		}
		if requesterCanonicalID != "" && grant.Grantee.ID == requesterCanonicalID {
			return true
		}
	}
	return false
}

type aclValidationError struct {
	code      string
	message   string
	invalidID *string
}

func (e *aclValidationError) write(w http.ResponseWriter, source string) {
	if e.invalidID != nil {
		backend.WriteInvalidArgument(w, source, e.invalidID, e.message)
		return
	}
	backend.WriteError(w, 400, e.code, e.message)
}

func normalizeAndValidateACL(acl *backend.AccessControlPolicy) *aclValidationError {
	if acl == nil {
		return nil
	}
	if len(acl.AccessControlList.Grants) > 100 {
		return &aclValidationError{code: "MalformedACLError", message: malformedConfig.Message}
	}
	if acl.Owner != nil && acl.Owner.ID != "" {
		owner := backend.OwnerForCanonicalID(acl.Owner.ID)
		if owner == nil {
			return &aclValidationError{code: "InvalidArgument", message: "Invalid argument"}
		}
		if acl.Owner.DisplayName == "" {
			acl.Owner.DisplayName = owner.DisplayName
		}
	}

	for i := range acl.AccessControlList.Grants {
		grantee := acl.AccessControlList.Grants[i].Grantee
		if grantee == nil {
			continue
		}

		isEmailGrantee := grantee.Type == "AmazonCustomerByEmail" ||
			(grantee.Type == "" && grantee.EmailAddress != "")
		if isEmailGrantee {
			owner := backend.OwnerForEmail(grantee.EmailAddress)
			if owner == nil {
				return &aclValidationError{
					code:    "UnresolvableGrantByEmailAddress",
					message: "The e-mail address you provided does not match any account on record.",
				}
			}
			grantee.Type = "CanonicalUser"
			grantee.ID = owner.ID
			grantee.DisplayName = owner.DisplayName
			grantee.EmailAddress = ""
		}

		isCanonicalGrantee := grantee.Type == "CanonicalUser" ||
			(grantee.Type == "" && grantee.ID != "")
		if isCanonicalGrantee {
			if grantee.ID == "" {
				return &aclValidationError{code: "InvalidArgument", message: "Invalid argument"}
			}
			owner := backend.OwnerForCanonicalID(grantee.ID)
			if owner == nil {
				return &aclValidationError{
					code:      "InvalidArgument",
					message:   "Invalid id",
					invalidID: &grantee.ID,
				}
			}
			grantee.Type = "CanonicalUser"
			if grantee.DisplayName == "" {
				grantee.DisplayName = owner.DisplayName
			}
		}
	}
	return nil
}

func aclFromGrantHeaders(
	r *http.Request,
	owner *backend.Owner,
) (*backend.AccessControlPolicy, *aclValidationError) {
	headerPermissions := []struct {
		header     string
		permission string
	}{
		{header: "x-amz-grant-read", permission: backend.PermissionRead},
		{header: "x-amz-grant-write", permission: backend.PermissionWrite},
		{header: "x-amz-grant-read-acp", permission: backend.PermissionReadACP},
		{header: "x-amz-grant-write-acp", permission: backend.PermissionWriteACP},
		{header: "x-amz-grant-full-control", permission: backend.PermissionFullControl},
	}

	grants := make([]backend.Grant, 0)
	for _, hp := range headerPermissions {
		raw := r.Header.Get(hp.header)
		if raw == "" {
			continue
		}
		parts := strings.Split(raw, ",")
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				return nil, &aclValidationError{
					code:    "InvalidArgument",
					message: "Invalid argument",
				}
			}
			grantKey := strings.ToLower(strings.TrimSpace(kv[0]))
			grantValue := strings.Trim(strings.TrimSpace(kv[1]), "\"")
			if grantValue == "" {
				return nil, &aclValidationError{
					code:    "InvalidArgument",
					message: "Invalid argument",
				}
			}
			grant := backend.Grant{
				Grantee:    &backend.Grantee{},
				Permission: hp.permission,
			}
			switch grantKey {
			case "id":
				grant.Grantee.Type = "CanonicalUser"
				grant.Grantee.ID = grantValue
			case "uri":
				grant.Grantee.Type = "Group"
				grant.Grantee.URI = grantValue
			case "emailaddress":
				grant.Grantee.Type = "AmazonCustomerByEmail"
				grant.Grantee.EmailAddress = grantValue
			default:
				return nil, &aclValidationError{
					code:    "InvalidArgument",
					message: "Invalid argument",
				}
			}
			grants = append(grants, grant)
		}
	}

	if len(grants) == 0 {
		return nil, nil
	}
	if owner == nil {
		owner = backend.DefaultOwner()
	}

	acl := &backend.AccessControlPolicy{
		Owner: owner,
		AccessControlList: backend.AccessControlList{
			Grants: grants,
		},
	}
	if err := normalizeAndValidateACL(acl); err != nil {
		return nil, err
	}
	return acl, nil
}

// extractPolicyHeaders extracts relevant headers for policy evaluation.
func extractPolicyHeaders(r *http.Request) map[string]string {
	headers := make(map[string]string)
	for _, h := range []string{
		"x-amz-server-side-encryption",
		"x-amz-server-side-encryption-aws-kms-key-id",
		"x-amz-server-side-encryption-customer-algorithm",
		"x-amz-acl",
		"x-amz-copy-source",
		"x-amz-metadata-directive",
		"x-amz-tagging",
		"x-amz-tagging-directive",
		"x-amz-grant-full-control",
		"x-amz-grant-read",
		"x-amz-grant-write",
		"x-amz-grant-read-acp",
		"x-amz-grant-write-acp",
	} {
		if v := headerValueAnyCase(r.Header, h); v != "" {
			headers[h] = v
		}
	}
	// Every other x-amz-* header is available as an s3:x-amz-* condition key.
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		if !strings.HasPrefix(lower, "x-amz-") || len(values) == 0 || values[0] == "" {
			continue
		}
		if _, ok := headers[lower]; !ok {
			headers[lower] = values[0]
		}
	}

	// Also capture Referer for aws:Referer conditions
	if v := headerValueAnyCase(r.Header, "Referer"); v != "" {
		headers["referer"] = v
	}
	return headers
}

func headerValueAnyCase(hdr http.Header, name string) string {
	if v := hdr.Get(name); v != "" {
		return v
	}
	for k, values := range hdr {
		if !strings.EqualFold(k, name) || len(values) == 0 {
			continue
		}
		return values[0]
	}
	return ""
}

// extractBucketAndKey parses the path into bucket and key components.
func extractBucketAndKey(path string) (string, string) {
	if len(path) > 0 && path[0] == '/' {
		path = path[1:]
	}
	for i := 0; i < len(path); i++ {
		if path[i] == '/' {
			return path[:i], path[i+1:]
		}
	}
	return path, ""
}

// Expected-owner headers carry an AWS account number. Local credentials also
// support their canonical ID for callers that use the ACL representation.
// Accept local canonical IDs in addition to twelve-digit AWS account IDs.
func validExpectedOwner(value string) bool {
	if len(value) == 64 {
		_, err := hex.DecodeString(value)
		return err == nil
	}
	return len(value) == 12 && strings.Trim(value, "0123456789") == ""
}

func (h *Handler) ownerMatches(bucket, expected string) bool {
	if expected == "" {
		return true
	}
	b, ok := h.backend.GetBucket(bucket)
	if !ok {
		return true // Resolve missing buckets before comparing ownership.
	}
	owner := backend.OwnerForAccessKey(b.OwnerAccessKey)
	account := h.backend.PrincipalForAccessKey(b.OwnerAccessKey)
	if owner.ID == backend.DefaultOwner().ID && expected == backend.DefaultAccountID {
		return true
	}
	return expected == owner.ID || account != nil && account.AccountID == expected
}

// PopulateError supplies the resource identifiers used by the S3 REST XML protocol.
func (rw *recordingResponseWriter) PopulateError(e *backend.ErrorResponse) {
	r := rw.request
	if r == nil {
		return
	}
	if e.Code == "MethodNotAllowed" && rw.Header().Get("x-amz-delete-marker") == "true" {
		e.Method = r.Method
		e.ResourceType = "DeleteMarker"
	}
	bucket, key := extractBucketAndKey(r.URL.Path)
	if strings.HasSuffix(bucket, "--x-s3") {
		switch e.Code {
		case "MethodNotAllowed":
			e.Method = r.Method
		case "NoSuchBucketPolicy":
			e.Message = "The bucket policy does not exist"
		case "NoSuchLifecycleConfiguration":
			e.Message = "The bucket lifecycle configuration does not exist"
		case "NoSuchBucket":
			e.Message = "The specified bucket does not exist."
		case "NoSuchUpload":
			e.Message = "The specified multipart upload does not exist. The upload ID might be invalid, or the multipart upload might have been aborted or completed."
		case "InvalidPart":
			e.Message = "One or more of the specified parts could not be found. The part might not have been uploaded, or the specified entity tag might not have matched the part's entity tag."
		case "InvalidPartOrder":
			e.Message = "The list of parts was not in ascending order or did not have consecutive part numbers. The parts list must be specified in order by part number, and must not have any gaps."
		}
	}
	switch e.Code {
	case "ObjectLockConfigurationNotFoundError",
		"NoSuchCORSConfiguration",
		"NoSuchWebsiteConfiguration",
		"NoSuchTagSet",
		"OwnershipControlsNotFoundError",
		"NoSuchPublicAccessBlockConfiguration",
		"NoSuchBucket",
		"InvalidBucketName",
		"BucketAlreadyOwnedByYou",
		"NoSuchBucketPolicy",
		"NoSuchLifecycleConfiguration",
		"ReplicationConfigurationNotFoundError",
		"MetadataConfigurationNotFound":
		if e.BucketName == "" {
			e.BucketName = bucket
		}
	case "NoSuchVersion":
		if e.VersionId == "" {
			e.VersionId = r.URL.Query().Get("versionId")
		}
		fallthrough
	case "NoSuchKey":
		if e.Key == "" {
			e.Key = key
		}
	case "NoSuchUpload":
		e.UploadId = r.URL.Query().Get("uploadId")
		if r.URL.Query().Has("part") {
			e.Message = "The specified upload does not exist. The upload ID may be invalid, or the upload may have been aborted or deleted."
		}
	case "KeyTooLongError":
		if e.Size == 0 {
			e.Size = len(key)
		}
		e.MaxSizeAllowed = 1024
	case "InvalidStorageClass":
		e.StorageClassRequested = r.Header.Get("x-amz-storage-class")
	case "PreconditionFailed":
		if e.Condition != "" {
			return
		}
		for _, k := range []string{"If-Match", "If-None-Match", "If-Unmodified-Since", "x-amz-copy-source-If-Match", "x-amz-copy-source-If-None-Match", "x-amz-copy-source-If-Unmodified-Since", "x-amz-copy-source-If-Modified-Since"} {
			if r.Header.Get(k) != "" {
				e.Condition = k
				break
			}
		}
	}
}

func (h *Handler) denyAccess(
	w http.ResponseWriter,
	r *http.Request,
	action, bucket, key, reason string,
) {
	backend.WriteError(
		w,
		http.StatusForbidden,
		"AccessDenied",
		h.accessDeniedMessage(r, action, bucket, key, reason),
	)
}

func (h *Handler) accessDeniedMessage(r *http.Request, action, bucket, key, reason string) string {
	if isAnonymousRequest(r) {
		if b, ok := h.backend.GetBucket(
			bucket,
		); ok &&
			b.RequestPaymentPayer == backend.RequestPayerRequester {
			return "Anonymous users cannot invoke requests against Requester Pays buckets. Please authenticate."
		}
	}
	arn := h.backend.PrincipalForAccessKey(extractAccessKey(r)).ARN
	if s, ok := h.backend.RoleSession(extractAccessKey(r)); ok {
		arn = s.AssumedARN()
	}
	message := "Access Denied"
	if arn != "" && reason != "" {
		message = fmt.Sprintf(
			"User: %s is not authorized to perform: %s on resource: %q %s",
			arn,
			action,
			policyResourceARN(bucket, key),
			reason,
		)
	}
	return message
}

// Enhanced S3 denial messages are limited to requests from the owning account.
func (h *Handler) writeDeniedOperation(
	w http.ResponseWriter,
	r *http.Request,
	bucket, action, key string,
) {
	// ListBucket authorizes disclosure of absence, never the object's bytes.
	if action == "s3:GetObject" && (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		!r.URL.Query().Has("versionId") {
		if _, err := h.backend.ObjectACLTarget(
			bucket,
			key,
			"",
		); errors.Is(err, backend.ErrObjectNotFound) &&
			h.checkAccess(r, bucket, "s3:ListBucket", "") {
			backend.WriteError(w, 404, "NoSuchKey", "The specified key does not exist.")
			return
		}
	}
	backend.WriteError(
		w,
		http.StatusForbidden,
		"AccessDenied",
		h.operationDenial(r, bucket, action, key),
	)
}

// Populate tag condition keys once for both identity and bucket policy evaluation.
func (h *Handler) identityPolicyEffect(
	bucket *backend.Bucket,
	ctx backend.PolicyEvalContext,
) (backend.PolicyEffect, bool) {
	role, assumed := h.backend.RoleSession(ctx.AccessKey)
	for name, value := range role.Tags {
		ctx.ConditionKeys["aws:principaltag/"+name] = []string{value}
	}
	if bucket.ABACEnabled {
		for name, value := range bucket.Tags {
			ctx.ConditionKeys["aws:resourcetag/"+strings.ToLower(name)] = []string{value}
		}
	}
	if assumed {
		return h.backend.RoleEffect(role, ctx), true
	}
	return h.backend.UserPolicyEffect(ctx)
}

func (h *Handler) operationDenial(r *http.Request, bucket, action, key string) string {
	b, ok := h.backend.GetBucket(bucket)
	if !ok || isAnonymousRequest(r) {
		return h.accessDeniedMessage(r, action, bucket, key, "")
	}
	ctx := h.fillPolicyContext(r, bucket, action, key, backend.PolicyEvalContext{})
	if ctx.Principal.AccountID != h.backend.PrincipalForAccessKey(b.OwnerAccessKey).AccountID {
		return "Access Denied"
	}
	identity, managed := h.identityPolicyEffect(b, ctx)
	reason := ""
	switch {
	case backend.EvaluateBucketPolicyAccess(b.Policy, ctx) == backend.PolicyEffectDeny:
		reason = "with an explicit deny in a resource-based policy"
	case identity == backend.PolicyEffectDeny:
		reason = "with an explicit deny in an identity-based policy"
	case managed && identity != backend.PolicyEffectAllow:
		reason = "because no identity-based policy allows the " + action + " action"
	}
	return h.accessDeniedMessage(r, action, bucket, key, reason)
}
