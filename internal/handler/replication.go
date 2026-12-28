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
			return replicationRequest(
				"Account must be specified if the Owner in AccessControlTranslation has a value",
			)
		}
	}
	if d.Account != nil && *d.Account == "" {
		return &configurationError{
			Code:         "InvalidArgument",
			ArgumentName: "Account",
			Message:      "Account must contain a valid AccountId",
		}
	}
	t, m := d.ReplicationTime, d.Metrics
	if t != nil {
		if (t.Status != "Enabled" && t.Status != "Disabled") || t.Time.Minutes == nil {
			return malformedConfig
		}
		if m == nil {
			return replicationRequest(
				"Replication destination must contain both ReplicationTime and Metrics or neither.",
			)
		}
		if *t.Time.Minutes != 15 {
			return replicationArgument("Invalid time minute value")
		}
	}
	if m != nil {
		if m.Status != "Enabled" && m.Status != "Disabled" {
			return malformedConfig
		}
		if t != nil && t.Status != m.Status && m.EventThreshold != nil {
			return replicationArgument(
				"ReplicationTime and ReplicationMetrics should have the same status",
			)
		}
		if m.EventThreshold != nil {
			if m.EventThreshold.Minutes == nil {
				return malformedConfig
			}
			if *m.EventThreshold.Minutes != 15 {
				return replicationArgument("Invalid event threshold minute value")
			}
			if t == nil || t.Status == "Disabled" {
				return replicationArgument(
					"Metrics cannot contain an event threshold when ReplicationTime is not specified or Disabled",
				)
			}
		} else if t != nil && t.Status == "Enabled" {
			return &configurationError{
				Code:         "InvalidArgument",
				ArgumentName: "ReplicationMetrics",
				Message:      "ReplicationMetrics must contain an event threshold",
			}
		}
	}
	return nil
}

func (r replicationRule) validate() *configurationError {
	if !r.ExistingObjectReplication.valid() || len(r.Unknown) > 0 ||
		r.Status != "Enabled" && r.Status != "Disabled" ||
		!r.DeleteMarkerReplication.valid() ||
		len(r.Filters) > 1 ||
		r.Destination.Bucket == nil {
		return malformedConfig
	}
	if err := r.Destination.validate(); err != nil {
		return err
	}
	if len(r.Filters) > 0 {
		filter := r.Filters[0]
		if r.Prefix != nil || len(filter.Unknown) > 0 || filter.count() > 1 ||
			filter.AccessPointArn != nil {
			return malformedConfig
		}
		terms := filter.FilterTerms
		if and := filter.And; and != nil {
			if len(and.Prefix) > 1 {
				return replicationRequest("An And operator may only contain one 'Prefix'.")
			}
			if terms.count() != 0 || and.count() < 2 || and.AccessPointArn != nil ||
				len(and.Unknown) != 0 {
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
		if len(terms.Tag) > 0 && r.DeleteMarkerReplication != nil &&
			r.DeleteMarkerReplication.Status == "Enabled" {
			return replicationRequest(
				"Delete marker replication is not supported if any Tag filter is specified. Please refer to S3 Developer Guide for more information.",
			)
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
		if len(source.Unknown) > 0 || !source.ReplicaModifications.valid() ||
			!source.SseKmsEncryptedObjects.valid() {
			return malformedConfig
		}
		kms = source.SseKmsEncryptedObjects
	}
	if enc != nil && kms == nil {
		return replicationRequest(
			"SseKmsEncryptedObjects must be specified if EncryptionConfiguration is present.",
		)
	}
	if kms != nil &&
		(enc == nil || enc.ReplicaKmsKeyID == "" && enc.UseSourceMultiRegionKey == nil) {
		return replicationRequest(
			"ReplicaKmsKeyID or UseSourceMultiRegionKey must be specified in EncryptionConfiguration when SseKmsEncryptedObjects is enabled.",
		)
	}
	return nil
}

var (
	replicationRole = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+$`)
	replicationID   = regexp.MustCompile(`^[ -~]+$`)
)

func (h *Handler) parseReplication(
	req *http.Request,
	source *backend.Bucket,
) (*backend.ReplicationPlan, *configurationError) {
	if source.VersioningStatus != backend.VersioningEnabled {
		return nil, replicationRequest(
			"Versioning must be 'Enabled' on the bucket to apply a replication configuration",
		)
	}
	var doc struct {
		XMLName xml.Name
		Role    string
		Rule    []replicationRule
		Unknown []struct{} `xml:",any"`
	}
	dec := xml.NewDecoder(req.Body)
	if dec.Decode(&doc) != nil || doc.XMLName.Local != "ReplicationConfiguration" ||
		dec.Decode(&struct{}{}) != io.EOF ||
		len(doc.Unknown) > 0 ||
		doc.Role == "" ||
		len(doc.Rule) == 0 ||
		len(doc.Rule) > 1000 {
		return nil, malformedConfig
	}
	// S3 rejects malformed documents before resolving buckets, then checks
	// semantic constraints against the referenced destinations.
	var ruleError *configurationError
	for _, rule := range doc.Rule {
		err := rule.validate()
		if err == malformedConfig {
			return nil, err
		}
		if ruleError == nil {
			ruleError = err
		}
	}
	if !replicationRole.MatchString(doc.Role) {
		return nil, replicationArgument("Invalid Role specified in replication configuration")
	}
	for _, rule := range doc.Rule {
		arn := strings.SplitN(*rule.Destination.Bucket, ":", 6)
		if len(arn) != 6 || arn[0] != "arn" || arn[2] != "s3" || arn[5] == "" {
			return nil, replicationArgument("Failed to parse bucket ARN")
		}
		dst, ok := h.backend.GetBucket(arn[5])
		if !ok {
			return nil, replicationRequest("Destination bucket must exist.")
		}
		if account := rule.Destination.Account; account != nil && *account != "" &&
			*account != h.backend.PrincipalForAccessKey(dst.OwnerAccessKey).AccountID {
			return nil, &configurationError{
				Code:         "InvalidArgument",
				ArgumentName: "Account",
				Message:      "The destination bucket owner is different from the one specified in Account",
			}
		}
		if dst.VersioningStatus != backend.VersioningEnabled {
			return nil, replicationRequest("Destination bucket must have versioning enabled.")
		}
	}
	if ruleError != nil {
		return nil, ruleError
	}
	ids, priorities := map[string]bool{}, map[int64]bool{}
	for _, rule := range doc.Rule {
		if rule.ExistingObjectReplication != nil {
			return nil, malformedConfig
		}
		switch rule.Destination.StorageClass {
		case "",
			"STANDARD",
			"REDUCED_REDUNDANCY",
			"STANDARD_IA",
			"ONEZONE_IA",
			"INTELLIGENT_TIERING",
			"GLACIER",
			"GLACIER_IR",
			"DEEP_ARCHIVE":
		default:
			return nil, malformedConfig
		}
		if rule.ID != "" {
			if !replicationID.MatchString(rule.ID) || strings.TrimSpace(rule.ID) == "" {
				return nil, replicationArgument(
					"The specified replication rule Id is not valid. A rule Id must contain only ASCII characters and at least one non-whitespace character, and must not contain ASCII control characters.",
				)
			}
			if ids[rule.ID] {
				return nil, replicationArgument("Rule Id must be unique")
			}
			ids[rule.ID] = true
		}
		if p := rule.Priority; p != nil {
			if *p < 0 || *p > 2147483647 {
				return nil, replicationRequest("Priority must be between 0 and 2147483647.")
			}
			if priorities[*p] {
				return nil, replicationRequest(fmt.Sprintf("Found duplicate priority %d.", *p))
			}
			priorities[*p] = true
		}
	}
	doc.XMLName.Space = backend.S3Xmlns
	data, err := xml.Marshal(doc)
	if err != nil {
		return nil, malformedConfig
	}
	plan := &backend.ReplicationPlan{Document: string(data), Role: doc.Role}
	var prefixes []string
	for _, r := range doc.Rule {
		rule := r.compile()
		if len(r.Filters) == 0 {
			for _, prefix := range prefixes {
				if strings.HasPrefix(rule.Prefix, prefix) ||
					strings.HasPrefix(prefix, rule.Prefix) {
					left, right := prefix, rule.Prefix
					if len(left) > len(right) {
						left, right = right, left
					}
					return nil, replicationRequest(
						fmt.Sprintf("Found overlapping prefixes '%s' and '%s'", left, right),
					)
				}
			}
			prefixes = append(prefixes, rule.Prefix)
		}
		if r.Status == "Enabled" {
			plan.Rules = append(plan.Rules, rule)
		}
	}
	return plan, nil
}

func (r replicationRule) compile() backend.ReplicationRule {
	rule := backend.ReplicationRule{
		Destination:  strings.SplitN(*r.Destination.Bucket, ":", 6)[5],
		StorageClass: r.Destination.StorageClass,
		ChangeOwner:  r.Destination.AccessControlTranslation != nil,
		DeleteMarkers: r.DeleteMarkerReplication == nil ||
			r.DeleteMarkerReplication.Status == "Enabled",
	}
	if r.Priority != nil {
		rule.Priority = *r.Priority
	}
	if r.Prefix != nil {
		rule.Prefix = *r.Prefix
	}
	if len(r.Filters) > 0 {
		f := r.Filters[0].FilterTerms
		if r.Filters[0].And != nil {
			f = *r.Filters[0].And
		}
		if len(f.Prefix) > 0 {
			rule.Prefix = f.Prefix[0]
		}
		rule.Tags = map[string]string{}
		for _, tag := range f.Tag {
			value := ""
			if tag.Value != nil {
				value = *tag.Value
			}
			rule.Tags[tag.Key] = value
		}
	}
	if criteria := r.SourceSelectionCriteria; criteria != nil &&
		criteria.SseKmsEncryptedObjects != nil &&
		criteria.SseKmsEncryptedObjects.Status == "Enabled" {
		rule.KMS = true
		rule.KMSKey = r.Destination.EncryptionConfiguration.ReplicaKmsKeyID
	}
	return rule
}
