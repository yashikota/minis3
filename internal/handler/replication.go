package handler

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

type replicationStatus struct{ Status string }

func (v *replicationStatus) valid() bool {
	return v == nil || v.Status == "Enabled" || v.Status == "Disabled"
}

type replicationRule struct {
	ExistingObjectReplication *replicationStatus
	ID                        string `xml:",omitempty"`
	Priority                  *int64
	Status                    string
	Prefix                    *string
	Filters                   []configurationFilter `xml:"Filter"`
	DeleteMarkerReplication   *replicationStatus
	SourceSelectionCriteria   *struct {
		SseKmsEncryptedObjects, ReplicaModifications *replicationStatus
		Unknown                                      []struct{} `xml:",any"`
	}
	Destination replicationDestination
	Unknown     []struct{} `xml:",any"`
}

type replicationDestination struct {
	Bucket                   *string
	Account                  *string
	StorageClass             string `xml:",omitempty"`
	AccessControlTranslation *struct{ Owner string }
	EncryptionConfiguration  *struct {
		ReplicaKmsKeyID         string `xml:",omitempty"`
		UseSourceMultiRegionKey *replicationStatus
	}
	Metrics *struct {
		Status         string
		EventThreshold *struct{ Minutes *int }
	}
	ReplicationTime *struct {
		Status string
		Time   struct{ Minutes *int }
	}
	Unknown []struct{} `xml:",any"`
}

func replicationRequest(message string) *configurationError {
	return &configurationError{Code: "InvalidRequest", Message: message}
}

func replicationArgument(message string) *configurationError {
	return &configurationError{Code: "InvalidArgument", Message: message}
}

func (d replicationDestination) validate() *configurationError {
	if len(d.Unknown) > 0 {
		return malformedConfig
	}
	if d.AccessControlTranslation != nil {
		if d.AccessControlTranslation.Owner != "Destination" {
			return malformedConfig
		}
		if d.Account == nil {
			return replicationRequest("Account must be specified if the Owner in AccessControlTranslation has a value")
		}
	}
	if d.Account != nil && !replicationAccount.MatchString(*d.Account) {
		return replicationArgument("Account must contain a valid AccountId")
	}
	t, m := d.ReplicationTime, d.Metrics
	if t != nil {
		if (t.Status != "Enabled" && t.Status != "Disabled") || t.Time.Minutes == nil {
			return malformedConfig
		}
		if m == nil {
			return replicationRequest("Replication destination must contain both ReplicationTime and Metrics or neither.")
		}
		if *t.Time.Minutes != 15 {
			return replicationArgument("Invalid replication time minute value")
		}
	}
	if m != nil {
		if m.Status != "Enabled" && m.Status != "Disabled" {
			return malformedConfig
		}
		if t != nil && t.Status != m.Status && m.EventThreshold != nil {
			return replicationArgument("ReplicationTime and ReplicationMetrics should have the same status")
		}
		if m.EventThreshold != nil {
			if m.EventThreshold.Minutes == nil {
				return malformedConfig
			}
			if *m.EventThreshold.Minutes != 15 {
				return replicationArgument("Invalid event threshold minute value")
			}
			if t == nil || t.Status == "Disabled" {
				return replicationArgument("Metrics cannot contain an event threshold when ReplicationTime is not specified or Disabled")
			}
		} else if t != nil && t.Status == "Enabled" {
			return &configurationError{Code: "InvalidArgument", ArgumentName: "ReplicationMetrics", Message: "ReplicationMetrics must contain an event threshold"}
		}
	}
	return nil
}

func (r replicationRule) validate() *configurationError {
	if !r.ExistingObjectReplication.valid() || len(r.Unknown) > 0 || r.Status != "Enabled" && r.Status != "Disabled" || !r.DeleteMarkerReplication.valid() || len(r.Filters) > 1 || r.Destination.Bucket == nil {
		return malformedConfig
	}
	if err := r.Destination.validate(); err != nil {
		return err
	}
	if len(r.Filters) > 0 {
		filter := r.Filters[0]
		if r.Prefix != nil || len(filter.Unknown) > 0 || filter.count() > 1 || filter.AccessPointArn != nil {
			return malformedConfig
		}
		terms := filter.FilterTerms
		if and := filter.And; and != nil {
			if terms.count() != 0 || and.count() < 2 || and.AccessPointArn != nil || len(and.Unknown) != 0 {
				return malformedConfig
			}
			terms = *and
		}
		seen := map[string]bool{}
		for _, tag := range terms.Tag {
			if tag.Key == "" {
				return replicationRequest("Tag key cannot be empty.")
			}
			if seen[tag.Key] {
				return replicationRequest("Duplicate Tag Keys are not allowed.")
			}
			seen[tag.Key] = true
		}
		const missing = " must be specified for this version of Cross Region Replication configuration schema. Please refer to S3 Developer Guide for more information."
		if r.Priority == nil {
			return replicationRequest("Priority" + missing)
		}
		if r.DeleteMarkerReplication == nil {
			return replicationRequest("DeleteMarkerReplication" + missing)
		}
	}
	enc := r.Destination.EncryptionConfiguration
	if enc != nil && !enc.UseSourceMultiRegionKey.valid() {
		return malformedConfig
	}
	var kms *replicationStatus
	if source := r.SourceSelectionCriteria; source != nil {
		if len(source.Unknown) > 0 || !source.ReplicaModifications.valid() || !source.SseKmsEncryptedObjects.valid() {
			return malformedConfig
		}
		kms = source.SseKmsEncryptedObjects
	}
	if enc != nil && kms == nil {
		return replicationRequest("SseKmsEncryptedObjects must be specified if EncryptionConfiguration is present.")
	}
	if kms != nil && kms.Status == "Enabled" && (enc == nil || enc.ReplicaKmsKeyID == "" && enc.UseSourceMultiRegionKey == nil) {
		return replicationRequest("ReplicaKmsKeyID or UseSourceMultiRegionKey must be specified in EncryptionConfiguration when SseKmsEncryptedObjects is enabled.")
	}
	return nil
}

var (
	replicationAccount = regexp.MustCompile(`^[0-9]{12}$`)
	replicationRole    = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+$`)
	replicationID      = regexp.MustCompile(`^[ -~]+$`)
)

func (h *Handler) parseReplication(req *http.Request, source *backend.Bucket) (string, *configurationError) {
	if source.VersioningStatus != backend.VersioningEnabled {
		return "", replicationRequest("Versioning must be 'Enabled' on the bucket to apply a replication configuration")
	}
	var doc struct {
		XMLName xml.Name
		Role    string
		Rule    []replicationRule
		Unknown []struct{} `xml:",any"`
	}
	dec := xml.NewDecoder(req.Body)
	if dec.Decode(&doc) != nil || doc.XMLName.Local != "ReplicationConfiguration" || dec.Decode(&struct{}{}) != io.EOF || len(doc.Unknown) > 0 || doc.Role == "" || len(doc.Rule) == 0 || len(doc.Rule) > 1000 {
		return "", malformedConfig
	}
	// S3 rejects malformed documents before resolving buckets, then checks
	// semantic constraints against the referenced destinations.
	var ruleError *configurationError
	for _, rule := range doc.Rule {
		err := rule.validate()
		if err == malformedConfig {
			return "", err
		}
		if ruleError == nil {
			ruleError = err
		}
	}
	if !replicationRole.MatchString(doc.Role) {
		return "", replicationArgument("Invalid Role specified in replication configuration")
	}
	for _, rule := range doc.Rule {
		arn := strings.SplitN(*rule.Destination.Bucket, ":", 6)
		if len(arn) != 6 || arn[0] != "arn" || arn[2] != "s3" || arn[5] == "" {
			return "", replicationArgument("Failed to parse bucket ARN")
		}
		dst, ok := h.backend.GetBucket(arn[5])
		if !ok {
			return "", replicationRequest("Destination bucket must exist.")
		}
		if dst.VersioningStatus != backend.VersioningEnabled {
			return "", replicationRequest("Destination bucket must have versioning enabled.")
		}
	}
	if ruleError != nil {
		return "", ruleError
	}
	ids, priorities := map[string]bool{}, map[int64]bool{}
	for _, rule := range doc.Rule {
		if rule.ExistingObjectReplication != nil {
			return "", malformedConfig
		}
		switch rule.Destination.StorageClass {
		case "", "STANDARD", "REDUCED_REDUNDANCY", "STANDARD_IA", "ONEZONE_IA", "INTELLIGENT_TIERING", "GLACIER", "GLACIER_IR", "DEEP_ARCHIVE":
		default:
			return "", malformedConfig
		}
		if rule.ID != "" {
			if !replicationID.MatchString(rule.ID) || strings.TrimSpace(rule.ID) == "" {
				return "", replicationArgument("The specified replication rule Id is not valid. A rule Id must contain only ASCII characters and at least one non-whitespace character, and must not contain ASCII control characters.")
			}
			if ids[rule.ID] {
				return "", replicationArgument("Rule Id must be unique")
			}
			ids[rule.ID] = true
		}
		if p := rule.Priority; p != nil {
			if *p < 0 || *p > 2147483647 {
				return "", replicationRequest("Priority must be between 0 and 2147483647.")
			}
			if priorities[*p] {
				return "", replicationRequest(fmt.Sprintf("Found duplicate priority %d.", *p))
			}
			priorities[*p] = true
		}
	}
	doc.XMLName.Space = backend.S3Xmlns
	data, err := xml.Marshal(doc)
	if err != nil {
		return "", malformedConfig
	}
	return string(data), nil
}
