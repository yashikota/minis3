package handler

import (
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

// Bucket configurations are replaced in full. The same descriptor drives
// routing and IAM resolution so that a write never falls through to CreateBucket.
type configuration struct {
	query, root string
	listRoot    string // empty for singletons
}

func configurationFor(q url.Values) (configuration, bool) {
	for _, c := range []configuration{
		{"metrics", "MetricsConfiguration", "ListMetricsConfigurationsResult"},
		{"inventory", "InventoryConfiguration", "ListInventoryConfigurationsResult"},
		{"analytics", "AnalyticsConfiguration", "ListBucketAnalyticsConfigurationsResult"},
		{"intelligent-tiering", "IntelligentTieringConfiguration", "ListIntelligentTieringConfigurationsResult"},
		{"abac", "AbacStatus", ""},
		{"default-storage-class", "DefaultStorageClassConfiguration", ""},
		{"replication", "ReplicationConfiguration", ""},
		{"notification", "NotificationConfiguration", ""},
		{"metadataTable", "MetadataTableConfiguration", ""},
		{"metadataConfiguration", "MetadataConfiguration", ""},
		{"metadataInventoryTable", "InventoryTableConfiguration", ""},
		{"metadataJournalTable", "JournalTableConfiguration", ""},
		{"metadataAnnotationTable", "AnnotationTableConfiguration", ""},
		{"accelerate", "AccelerateConfiguration", ""},
	} {
		if q.Has(c.query) {
			return c, true
		}
	}
	return configuration{}, false
}

func (c configuration) operation(method, id string) s3Operation {
	operation, action := "Bucket"+c.root, c.root
	switch c.query {
	case "metadataConfiguration", "metadataTable":
		verb := map[string]string{"GET": "Get", "POST": "Create", "DELETE": "Delete"}[method]
		if verb == "" {
			return unauthorizedOp
		}
		return routerOp(verb+operation, "s3:"+verb+"BucketMetadataTableConfiguration")
	case "metadataAnnotationTable", "metadataInventoryTable", "metadataJournalTable":
		if method != http.MethodPut {
			return unauthorizedOp
		}
		name := "UpdateBucketMetadata" + c.root
		return routerOp(name, "s3:"+name)
	case "replication":
		operation = "BucketReplication"
	case "notification":
		action = "BucketNotification"
	case "abac":
		operation, action = "BucketAbac", "BucketABAC"
	case "default-storage-class":
		operation, action = "BucketDefaultStorageClass", "BucketDefaultStorageClass"
	}
	switch method {
	case http.MethodGet:
		if c.listRoot != "" && id == "" {
			return routerOp("ListBucket"+c.root+"s", "s3:Get"+c.root)
		}
		return routerOp("Get"+operation, "s3:Get"+action)
	case http.MethodPut:
		return routerOp("Put"+operation, "s3:Put"+action)
	case http.MethodDelete:
		if c.listRoot != "" || c.query == "replication" {
			return routerOp("Delete"+operation, "s3:Put"+action)
		}
	}
	return unauthorizedOp
}

func (h *Handler) handleConfiguration(
	w http.ResponseWriter,
	r *http.Request,
	name string,
	c configuration,
) {
	q := r.URL.Query()
	id := q.Get("id")
	if c.listRoot == "" {
		id = ""
	}
	if c.operation(r.Method, id).Auth == authNone {
		writeMethodNotAllowed(w)
		return
	}
	bucket, ok := h.backend.GetBucket(name)
	if !ok {
		backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist")
		return
	}
	if strings.HasPrefix(c.query, "metadata") {
		h.handleMetadata(w, r, bucket, c)
		return
	}
	if c.query == "abac" || c.query == "default-storage-class" {
		h.handleBucketSetting(w, r, bucket, c)
		return
	}
	if c.query == "notification" && r.Method == http.MethodPut {
		if err := h.putNotifications(r, name); err != nil {
			status := 400
			if err.Code == "NoSuchBucket" {
				status = 404
			}
			backend.WriteDetailedError(w, status, *err)
			return
		}
		w.WriteHeader(200)
		return
	}
	if (c.query == "inventory" || c.query == "intelligent-tiering") && len(q["id"]) > 1 {
		backend.WriteError(
			w,
			400,
			"InvalidConfigurationId",
			"The specified configuration id is invalid.",
		)
		return
	}
	if r.Method == http.MethodGet {
		configs := bucket.Configurations[c.query]
		if c.listRoot != "" && id == "" {
			c.list(w, name, configs, q)
			return
		}
		document, ok := configs[id]
		if c.query == "notification" && bucket.NotificationDocument != "" {
			document, ok = bucket.NotificationDocument, true
		}
		if c.query == "replication" && bucket.Replication != nil {
			document, ok = bucket.Replication.Document, true
		}
		if !ok {
			if c.query == "replication" {
				backend.WriteError(
					w,
					404,
					"ReplicationConfigurationNotFoundError",
					"The replication configuration was not found",
				)
				return
			}
			if c.listRoot != "" {
				writeMissingConfiguration(w)
				return
			}
			document = fmt.Sprintf(`<%s xmlns="%s"/>`, c.root, backend.S3Xmlns)
		}
		writeConfiguration(w, document)
		return
	}
	if c.listRoot != "" && id == "" {
		if c.query == "inventory" && r.Method == http.MethodPut && !q.Has("id") {
			writeInventoryLookupError(w)
			return
		}
		backend.WriteError(
			w,
			400,
			"InvalidConfigurationId",
			"The specified configuration id is invalid.",
		)
		return
	}
	var document string
	var plan *backend.ReplicationPlan
	if r.Method == http.MethodPut {
		if c.query == "accelerate" && strings.Contains(name, ".") {
			backend.WriteError(
				w,
				400,
				"InvalidRequest",
				"S3 Transfer Acceleration is not supported for buckets with periods (.) in their names",
			)
			return
		}
		var err *configurationError
		if c.query == "replication" {
			plan, err = h.parseReplication(r, bucket)
		} else {
			document, err = c.parse(r, id, strings.HasSuffix(name, "--x-s3"))
		}
		if err != nil {
			backend.WriteDetailedError(w, 400, *err)
			return
		}
	}
	var storeErr error
	if c.query == "replication" {
		storeErr = h.backend.SetReplication(name, plan)
	} else {
		storeErr = h.backend.SetConfiguration(name, c.query, id, document)
	}
	switch storeErr {
	case backend.ErrInvalidRequest:
		backend.WriteError(
			w,
			400,
			"InvalidRequest",
			"Versioning must be 'Enabled' on the bucket to apply a replication configuration",
		)
	case backend.ErrNoSuchConfiguration:
		if c.query == "replication" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeMissingConfiguration(w)
	case backend.ErrTooManyConfigurations:
		backend.WriteError(
			w,
			400,
			"TooManyConfigurations",
			"You have attempted to create more configurations than the 1000 allowed.",
		)
	case backend.ErrBucketNotFound:
		backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist")
	case nil:
		if c.listRoot == "" && r.Method == http.MethodPut {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func writeMissingConfiguration(w http.ResponseWriter) {
	backend.WriteError(w, 404, "NoSuchConfiguration", "The specified configuration does not exist.")
}

func writeConfiguration(w http.ResponseWriter, document string) {
	w.Header().Set("Content-Type", "application/xml")
	w.Header().Set("Content-Length", strconv.Itoa(len(xml.Header)+len(document)))
	_, _ = w.Write([]byte(xml.Header + document))
}

// S3 Inventory reports an unresolved configuration identifier or a
// continuation token for a different bucket as an internal lookup error.
func writeInventoryLookupError(w http.ResponseWriter) {
	backend.WriteError(
		w,
		500,
		"InternalError",
		"We encountered an internal error. Please try again.",
	)
}

type configurationCursor struct{ Bucket, Kind, After string }

func (c configuration) list(
	w http.ResponseWriter,
	name string,
	configs map[string]string,
	q url.Values,
) {
	token := q.Get("continuation-token")
	ids := slices.Sorted(maps.Keys(configs))
	var body strings.Builder
	fmt.Fprintf(&body, `<%s xmlns="%s">`, c.listRoot, backend.S3Xmlns)
	if token != "" {
		data, err := base64.RawURLEncoding.DecodeString(token)
		var cursor configurationCursor
		if err != nil || json.Unmarshal(data, &cursor) != nil || cursor.Kind != c.query ||
			!validConfigurationID(cursor.After) ||
			cursor.Bucket == "" {
			backend.WriteError(
				w,
				400,
				"MalformedContinuationToken",
				"The continuation-token you provided invalid.",
			)
			return
		}
		if cursor.Bucket != name {
			if c.query == "inventory" {
				writeInventoryLookupError(w)
			} else {
				backend.WriteError(
					w,
					400,
					"MalformedContinuationToken",
					"The continuation-token you provided invalid.",
				)
			}
			return
		}
		start, found := slices.BinarySearch(ids, cursor.After)
		if found {
			start++
		}
		ids = ids[start:]
	}
	if q.Has("continuation-token") {
		fmt.Fprintf(&body, "<ContinuationToken>%s</ContinuationToken>", token)
	}
	const pageSize = 100
	fmt.Fprintf(&body, "<IsTruncated>%t</IsTruncated>", len(ids) > pageSize)
	if len(ids) > pageSize {
		ids = ids[:pageSize]
		data, _ := json.Marshal(configurationCursor{name, c.query, ids[pageSize-1]})
		next := base64.RawURLEncoding.EncodeToString(data)
		fmt.Fprintf(&body, "<NextContinuationToken>%s</NextContinuationToken>", next)
	}
	for _, id := range ids {
		body.WriteString(configs[id])
	}
	fmt.Fprintf(&body, "</%s>", c.listRoot)
	writeConfiguration(w, body.String())
}
