package handler

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

// Availability Zone IDs from the S3 Express One Zone endpoints table.
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-express-Endpoints.html
var directoryZones = map[string]string{
	"use1-az1":  "us-east-1",
	"use1-az4":  "us-east-1",
	"use1-az5":  "us-east-1",
	"use1-az6":  "us-east-1",
	"use2-az1":  "us-east-2",
	"use2-az2":  "us-east-2",
	"usw1-az1":  "us-west-1",
	"usw2-az1":  "us-west-2",
	"usw2-az3":  "us-west-2",
	"usw2-az4":  "us-west-2",
	"aps1-az1":  "ap-south-1",
	"aps1-az3":  "ap-south-1",
	"aps2-az2":  "ap-south-2",
	"apne1-az1": "ap-northeast-1",
	"apne1-az4": "ap-northeast-1",
	"apne2-az3": "ap-northeast-2",
	"apne3-az3": "ap-northeast-3",
	"apse1-az1": "ap-southeast-1",
	"apse2-az1": "ap-southeast-2",
	"apse3-az1": "ap-southeast-3",
	"apse4-az2": "ap-southeast-4",
	"apse7-az1": "ap-southeast-7",
	"ape1-az1":  "ap-east-1",
	"euc1-az1":  "eu-central-1",
	"euc1-az2":  "eu-central-1",
	"euw1-az1":  "eu-west-1",
	"euw1-az3":  "eu-west-1",
	"euw2-az1":  "eu-west-2",
	"euw3-az1":  "eu-west-3",
	"eun1-az1":  "eu-north-1",
	"eun1-az2":  "eu-north-1",
	"eun1-az3":  "eu-north-1",
	"eus1-az3":  "eu-south-1",
	"afs1-az1":  "af-south-1",
	"cac1-az1":  "ca-central-1",
	"ilc1-az1":  "il-central-1",
	"sae1-az1":  "sa-east-1",
}

type directoryConfiguration struct {
	Location *struct {
		Type, Name string
		Unknown    []xml.Name `xml:",any"`
	}
	Bucket *struct {
		Type, DataRedundancy string
		Unknown              []xml.Name `xml:",any"`
	}
}

func (c directoryConfiguration) validate(zone string) string {
	switch {
	case c.Location == nil:
		return "Missing Location element in Bucket Configuration."
	case c.Bucket == nil:
		return "Missing Bucket element in Bucket Configuration."
	case c.Location.Type == "":
		return "Missing Type in Location Configuration."
	case c.Bucket.Type == "":
		return "Missing Bucket Type in Bucket Configuration."
	case c.Bucket.DataRedundancy == "":
		return "Missing DataRedundancy in Bucket Configuration."
	case c.Bucket.Type != "Directory":
		return "Invalid Bucket Type value for Bucket configuration."
	case c.Bucket.DataRedundancy != "SingleAvailabilityZone":
		return "Invalid Data Redundancy value for Bucket configuration."
	case c.Location.Type != "AvailabilityZone":
		return "Invalid Type value for Location configuration."
	case c.Location.Name == "":
		return "Missing Name value in Location Configuration."
	case c.Location.Name != zone:
		return "Invalid Name value for Location configuration."
	}
	return ""
}

func (h *Handler) directoryARN(b *backend.Bucket) string {
	return fmt.Sprintf(
		"arn:aws:s3express:%s:%s:bucket/%s",
		b.Location,
		h.backend.PrincipalForAccessKey(b.OwnerAccessKey).AccountID,
		b.Name,
	)
}

func (h *Handler) createDirectoryBucket(
	w http.ResponseWriter,
	r *http.Request,
	name string,
	c directoryConfiguration,
	location string,
	tags map[string]string,
) {
	if !strings.HasSuffix(name, "--x-s3") || location != "" ||
		c.Bucket != nil && c.Bucket.Type == "" && c.Bucket.DataRedundancy == "" ||
		c.Bucket != nil && len(c.Bucket.Unknown) > 0 ||
		c.Location != nil && len(c.Location.Unknown) > 0 {
		backend.WriteError(w, 400, "MalformedXML", malformedConfig.Message)
		return
	}
	stem := strings.TrimSuffix(name, "--x-s3")
	zone := ""
	if index := strings.LastIndex(stem, "--"); index >= 0 {
		zone = stem[index+2:]
	}
	region := directoryZones[zone]
	if region == "" {
		backend.WriteError(w, 400, "InvalidBucketName", "The specified bucket is not valid.")
		return
	}
	if msg := c.validate(zone); msg != "" {
		backend.WriteError(w, 400, "InvalidRequest", msg)
		return
	}
	if err := h.backend.CreateDirectoryBucket(
		name,
		zone,
		region,
		extractAccessKey(r),
		tags,
	); err != nil {
		if errors.Is(err, backend.ErrInvalidBucketName) {
			backend.WriteError(w, 400, "InvalidBucketName", "The specified bucket is not valid.")
			return
		}
		backend.WriteError(
			w,
			409,
			"BucketAlreadyOwnedByYou",
			"Your previous request to create the named bucket succeeded and you already own it.",
		)
		return
	}
	w.Header().
		Set("x-amz-bucket-arn", h.directoryARN(&backend.Bucket{Name: name, Location: region, OwnerAccessKey: extractAccessKey(r)}))
	w.Header().Set("Location", bucketEndpoint(r, name))
	w.WriteHeader(200)
}

func signingScope(r *http.Request) (region, service string) {
	_, credential, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
	if credential == "" {
		credential = r.URL.Query().Get("X-Amz-Credential")
	}
	fields := strings.Split(credential, "/")
	if len(fields) < 5 {
		return "", ""
	}
	return fields[2], fields[3]
}

func directoryXML(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(value)
}

func (h *Handler) listDirectoryBuckets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 1000
	if v := q.Get("max-directory-buckets"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 1000 {
			backend.WriteInvalidArgument(
				w,
				"max-directory-buckets",
				&v,
				"Argument max-directory-buckets must be an integer between 0 and 1000",
			)
			return
		}
		limit = n
	}
	region, _ := signingScope(r)
	owner := extractAccessKey(r)
	scope := "directory:" + owner + ":" + region
	marker := ""
	if token := q.Get("continuation-token"); token != "" {
		if len(token) > 1024 {
			backend.WriteError(w, 400, "InvalidRequest", "Request invalid")
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(token)
		var ok bool
		marker, ok = strings.CutPrefix(string(raw), scope+"\x00")
		if err != nil || !ok || marker == "" {
			backend.WriteError(w, 400, "InvalidRequest", "Invalid Token")
			return
		}
	}
	var result struct {
		XMLName xml.Name             `xml:"ListAllMyDirectoryBucketsResult"`
		Buckets []backend.BucketInfo `xml:"Buckets>Bucket"`
		Token   string               `xml:"ContinuationToken,omitempty"`
	}
	for _, b := range h.backend.ListBuckets() {
		if b.DirectoryZone == "" || b.OwnerAccessKey != owner || b.Name <= marker ||
			region != "" && b.Location != region {
			continue
		}
		result.Buckets = append(
			result.Buckets,
			backend.BucketInfo{
				Name:         b.Name,
				CreationDate: b.CreationDate.Format(s3Timestamp),
				BucketArn:    h.directoryARN(b),
			},
		)
	}
	sort.Slice(
		result.Buckets,
		func(i, j int) bool { return result.Buckets[i].Name < result.Buckets[j].Name },
	)
	if len(result.Buckets) > limit {
		result.Buckets = result.Buckets[:limit]
		if limit > 0 {
			result.Token = pageToken(scope, result.Buckets[limit-1].Name)
		}
	}
	directoryXML(w, result)
}

type directorySession struct {
	id, secret, token, caller, bucket string
	created, expires                  time.Time
	readOnly                          bool
}

func (s *directorySession) lookup(id string) (string, bool) { return s.secret, id == s.id }

func (h *Handler) createSession(w http.ResponseWriter, r *http.Request, b *backend.Bucket) {
	mode := r.Header.Get("x-amz-create-session-mode")
	if mode != "" && mode != "ReadWrite" && mode != "ReadOnly" {
		backend.WriteError(w, 400, "InvalidRequest", "Invalid header: x-amz-create-session-mode")
		return
	}
	encryption := directoryEncryption(b)
	if r.Header.Get(encryptionHeader) == "aws:kms" && encryption != "aws:kms" {
		backend.WriteError(
			w,
			400,
			"InvalidRequest",
			"Default Server Side Encryption of Bucket does not specify KMS but request header specifies KMS.",
		)
		return
	}
	now := time.Now().UTC()
	var random [72]byte
	_, _ = rand.Read(random[:])
	s := directorySession{
		id:       "ASIA" + base32.StdEncoding.EncodeToString(random[:10]),
		secret:   base64.StdEncoding.EncodeToString(random[10:40]),
		token:    base64.RawURLEncoding.EncodeToString(random[40:]),
		caller:   extractAccessKey(r),
		bucket:   b.Name,
		created:  b.CreationDate,
		expires:  now.Add(5 * time.Minute),
		readOnly: mode == "ReadOnly",
	}
	h.credentialsMu.Lock()
	if h.directorySessions == nil {
		h.directorySessions = make(map[string]directorySession)
	}
	for id, old := range h.directorySessions {
		if !old.expires.After(now) {
			delete(h.directorySessions, id)
		}
	}
	h.directorySessions[s.id] = s
	h.credentialsMu.Unlock()
	w.Header().Set(encryptionHeader, encryption)
	type credentials struct{ AccessKeyId, SecretAccessKey, SessionToken, Expiration string }
	type CreateSessionResult struct{ Credentials credentials }
	directoryXML(
		w,
		CreateSessionResult{credentials{s.id, s.secret, s.token, s.expires.Format(time.RFC3339)}},
	)
}

func (h *Handler) prepareDirectorySession(
	w http.ResponseWriter,
	r *http.Request,
) (*directorySession, bool) {
	accessKey := extractAccessKey(r)
	h.credentialsMu.RLock()
	s, ok := h.directorySessions[accessKey]
	h.credentialsMu.RUnlock()
	if !ok {
		return nil, true
	}
	token := r.Header.Get("x-amz-s3session-token")
	if token == "" {
		token = r.URL.Query().Get("X-Amz-S3session-Token")
	}
	name, key := extractBucketAndKey(r.URL.Path)
	allowed := key != ""
	if key == "" {
		switch resolveS3Operation(r, key).Name {
		case "HeadBucket",
			"ListObjectsV2",
			"ListMultipartUploads",
			"DeleteObjects",
			"GetBucketRequestPayment":
			allowed = true
		}
	}
	if name != s.bucket || token != s.token || !s.expires.After(time.Now()) || !allowed ||
		r.URL.Query().Has("session") ||
		s.readOnly && r.Method != "GET" && r.Method != "HEAD" {
		backend.WriteError(w, 403, "AccessDenied", "Access Denied")
		return nil, false
	}
	b, exists := h.backend.GetBucket(name)
	if !exists {
		backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist.")
		return nil, false
	}
	if !s.created.Equal(b.CreationDate) {
		backend.WriteError(w, 403, "AccessDenied", "Access Denied")
		return nil, false
	}
	return &s, true
}

// handleDirectoryRequest applies zonal restrictions before sharing the regular
// S3 handlers for operations supported by both bucket types.
func (h *Handler) handleDirectoryRequest(
	w http.ResponseWriter,
	r *http.Request,
	name, key string,
) bool {
	q := r.URL.Query()
	b, exists := h.backend.GetBucket(name)
	if !exists {
		if key == "" && r.Method == http.MethodPut && !hasBucketSubresource(q) {
			return false
		}
		backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist.")
		return true
	}
	if key == "" && q.Has("session") && r.Method == http.MethodGet {
		h.createSession(w, r, b)
		return true
	}
	if key == "" && r.Method == http.MethodGet && (q.Has("uploads") || q.Get("list-type") == "2") {
		switch {
		case q.Has("start-after"):
			backend.WriteError(
				w,
				501,
				"NotSupported",
				"This bucket does not support start-after query parameter for ListObjectsV2 API.",
			)
		case q.Get("delimiter") != "" && q.Get("delimiter") != "/":
			backend.WriteError(
				w,
				400,
				"InvalidRequest",
				"This bucket only supports '/' as a delimiter",
			)
		case q.Get("prefix") != "" && !strings.HasSuffix(q.Get("prefix"), "/"):
			backend.WriteError(
				w,
				400,
				"InvalidRequest",
				"This bucket does not support a prefix that does not end in a delimiter. Specify a prefix path ending with a delimiter and try again.",
			)
		default:
			return false
		}
		return true
	}
	if q.Has("object-lock") || q.Has("retention") || q.Has("legal-hold") ||
		r.Header.Get("x-amz-object-lock-mode") != "" || r.Header.Get(eventHoldHeader) != "" ||
		r.Header.Get(holdDaysHeader) != "" || r.Header.Get(holdYearsHeader) != "" ||
		r.Header.Get("x-amz-object-lock-legal-hold") != "" {
		backend.WriteError(w, 501, "NotImplemented", "This bucket does not support Object Locks.")
		return true
	}
	if key == "" {
		for _, resource := range []string{"versioning", "notification", "replication", "acl", "logging", "requestPayment", "ownershipControls", "website", "accelerate", "publicAccessBlock", "default-storage-class"} {
			if !q.Has(resource) {
				continue
			}
			if r.Method == http.MethodPut {
				switch resource {
				case "versioning", "notification", "replication", "accelerate":
					configuration := strings.ToUpper(resource[:1]) + resource[1:] + "Configuration"
					backend.WriteError(
						w,
						400,
						"InvalidArgument",
						configuration+" is not valid, expected CreateBucketConfiguration",
					)
				default:
					backend.WriteError(
						w,
						501,
						"NotImplemented",
						"The information you provided implies functionality that is not implemented.",
					)
				}
			} else {
				writeMethodNotAllowed(w)
			}
			return true
		}
		return false
	}
	if q.Has("encryption") && r.Method == http.MethodPut {
		backend.WriteError(
			w,
			501,
			"NotImplemented",
			"This Put Encryption operation is not supported for S3 directory buckets.",
		)
		return true
	}
	if v := q.Get("versionId"); v != "" && v != "null" {
		backend.WriteError(w, 400, "InvalidArgument", "Invalid version id specified")
		return true
	}
	if r.Header.Get("x-amz-server-side-encryption-customer-algorithm") != "" {
		backend.WriteError(
			w,
			501,
			"NotImplemented",
			"This bucket does not support server side encryption with a customer provided key.",
		)
		return true
	}
	if r.Header.Get("Content-MD5") != "" && r.Method == "PUT" {
		backend.WriteError(
			w,
			501,
			"NotImplemented",
			"This bucket does not support Content Md5 header.",
		)
		return true
	}
	if r.Method == http.MethodDelete && q.Has("uploadId") {
		if raw := r.Header.Get("x-amz-if-match-initiated-time"); raw != "" {
			if u, found := h.backend.GetUpload(
				q.Get("uploadId"),
			); found && u.Bucket == name &&
				u.Key == key {
				t, err := http.ParseTime(raw)
				actual, _ := time.Parse(time.RFC3339, u.Initiated)
				if err != nil || !actual.Equal(t) {
					backend.WriteError(
						w,
						412,
						"PreconditionFailed",
						"At least one of the pre-conditions you specified did not hold",
					)
					return true
				}
			}
		}
	}
	if q.Has("tagging") || r.Header.Get("x-amz-tagging") != "" {
		backend.WriteError(w, 501, "NotImplemented", "This bucket does not support Object Tags.")
		return true
	}
	if r.Method == http.MethodPut || r.Method == http.MethodPost && q.Has("uploads") {
		if v := r.Header.Get(
			encryptionHeader,
		); v != "" && v != directoryEncryption(b) &&
			(v == "AES256" || v == "aws:kms") {
			label := func(algorithm string) string {
				if algorithm == "aws:kms" {
					return "SSE-KMS"
				}
				return algorithm
			}
			backend.WriteError(
				w,
				400,
				"InvalidRequest",
				"Session was created with ServerSideEncryption as "+label(
					directoryEncryption(b),
				)+" but request header specifies "+label(
					v,
				)+".",
			)
			return true
		}
		if v := r.Header.Get("x-amz-storage-class"); v != "" && v != "EXPRESS_ONEZONE" {
			backend.WriteError(
				w,
				400,
				"InvalidStorageClass",
				"The storage class you specified is not valid",
			)
			return true
		}
		if !q.Has("uploadId") && !q.Has("renameObject") {
			r.Header.Del("x-amz-storage-class")
		}
	}
	return false
}

// describeAvailabilityZones exposes the regional zone catalog to clients
// that discover placement through the EC2 Query API before creating a bucket.
func describeAvailabilityZones(w http.ResponseWriter, r *http.Request) {
	region, _ := signingScope(r)
	if region == "" {
		region = "us-east-1"
	}
	type zone struct {
		ID     string `xml:"zoneId"`
		Name   string `xml:"zoneName"`
		Region string `xml:"regionName"`
		Type   string `xml:"zoneType"`
		State  string `xml:"zoneState"`
	}
	var resp struct {
		XMLName   xml.Name `xml:"DescribeAvailabilityZonesResponse"`
		RequestID string   `xml:"requestId"`
		Zones     []zone   `xml:"availabilityZoneInfo>item"`
	}
	resp.RequestID = w.Header().Get("x-amz-request-id")
	for id, home := range directoryZones {
		if home == region {
			resp.Zones = append(
				resp.Zones,
				zone{ID: id, Region: home, Type: "availability-zone", State: "available"},
			)
		}
	}
	sort.Slice(resp.Zones, func(i, j int) bool { return resp.Zones[i].ID < resp.Zones[j].ID })
	for i := range resp.Zones {
		resp.Zones[i].Name = region + string(rune('a'+i))
	}
	directoryXML(w, resp)
}

func directoryLifecycleError(r *http.Request, c *backend.LifecycleConfiguration) string {
	if r.Header.Get(transitionSizeHeader) != "" {
		return "A header you provided implies functionality that is not implemented"
	}
	for _, rule := range c.Rules {
		switch {
		case len(rule.Transition) > 0 || len(rule.NoncurrentVersionTransition) > 0:
			return "Transition rules are not supported in S3 Express lifecycle configurations."
		case rule.Filter != nil && (rule.Filter.Tag != nil || rule.Filter.And != nil && len(rule.Filter.And.Tags) > 0):
			return "Tag filters are not supported in S3 Express lifecycle configurations."
		case rule.Expiration != nil && rule.Expiration.Date != "":
			return "Expiration based on Date is not supported in S3 Express lifecycle configurations."
		case rule.NoncurrentVersionExpiration != nil || rule.Expiration != nil && rule.Expiration.ExpiredObjectDeleteMarker:
			return "Noncurrent version and delete marker expiration rules are not supported in S3 Express lifecycle configurations."
		}
	}
	return ""
}

func directoryEncryption(b *backend.Bucket) string {
	encryption := backend.SSEAlgorithmAES256
	if cfg := b.EncryptionConfiguration; cfg != nil && len(cfg.Rules) > 0 &&
		cfg.Rules[0].ApplyServerSideEncryptionByDefault != nil {
		encryption = cfg.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm
	}
	return encryption
}

// describeRegions reports regions for which the local EC2 endpoint has a zone catalog.
func describeRegions(w http.ResponseWriter) {
	type region struct {
		Name     string `xml:"regionName"`
		Endpoint string `xml:"regionEndpoint"`
		Status   string `xml:"optInStatus"`
	}
	var resp struct {
		XMLName   xml.Name `xml:"DescribeRegionsResponse"`
		RequestID string   `xml:"requestId"`
		Regions   []region `xml:"regionInfo>item"`
	}
	resp.RequestID = w.Header().Get("x-amz-request-id")
	seen := map[string]bool{}
	for _, name := range directoryZones {
		if seen[name] {
			continue
		}
		seen[name] = true
		status := "opted-in"
		switch name {
		case "ap-south-1",
			"ap-northeast-1",
			"ap-northeast-2",
			"ap-northeast-3",
			"ap-southeast-1",
			"ap-southeast-2",
			"ca-central-1",
			"eu-central-1",
			"eu-west-1",
			"eu-west-2",
			"eu-west-3",
			"eu-north-1",
			"sa-east-1",
			"us-east-1",
			"us-east-2",
			"us-west-1",
			"us-west-2":
			status = "opt-in-not-required"
		}
		resp.Regions = append(
			resp.Regions,
			region{Name: name, Endpoint: "ec2." + name + ".amazonaws.com", Status: status},
		)
	}
	sort.Slice(
		resp.Regions,
		func(i, j int) bool { return resp.Regions[i].Name < resp.Regions[j].Name },
	)
	directoryXML(w, resp)
}
