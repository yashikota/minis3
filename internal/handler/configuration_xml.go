package handler

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/yashikota/minis3/internal/backend"
)

type configurationError = backend.ErrorResponse

var (
	malformedConfig = &configurationError{
		Code:    "MalformedXML",
		Message: "The XML you provided was not well-formed or did not validate against our published schema",
	}
	configIDPattern = regexp.MustCompile(`^[a-zA-Z0-9\-_.]+$`)
)

func validConfigurationID(
	id string,
) bool {
	return len(id) <= 64 && configIDPattern.MatchString(id)
}

type configurationDocument struct {
	XMLName xml.Name
	ID      string `xml:"Id,omitempty"`
	Filter  *configurationFilter
	Status  []string
	Tiering []struct {
		Days       int
		AccessTier string
	}
	StorageClassAnalysis *struct {
		DataExport *struct {
			OutputSchemaVersion string
			Destination         *configDestination
		}
	}
	IsEnabled              *string
	IncludedObjectVersions string `xml:",omitempty"`
	Schedule               *struct{ Frequency string }
	Destination            *configDestination
	OptionalFields         *struct{ Field []string }
	Unknown                []struct{} `xml:",any"`
}

type configurationFilter struct {
	FilterTerms
	And *FilterTerms
}

type FilterTerms struct {
	Prefix         []string
	AccessPointArn *string
	Tag            []struct {
		Key   string
		Value *string
	}
	Unknown []struct{} `xml:",any"`
}

type configDestination struct {
	S3BucketDestination struct {
		Bucket, Format  string
		Prefix          *string
		BucketAccountId *string
		AccountId       *string
		Encryption      *struct {
			KMS *struct{ KeyId string } `xml:"SSE-KMS"`
			S3  *struct{}               `xml:"SSE-S3"`
		}
	}
}

func (c configuration) parse(
	r *http.Request,
	id string,
	directory bool,
) (string, *configurationError) {
	var doc configurationDocument
	d := xml.NewDecoder(r.Body)
	if d.Decode(&doc) != nil || doc.XMLName.Local != c.root || d.Decode(&struct{}{}) != io.EOF {
		return "", malformedConfig
	}
	if err := doc.validate(c.query, id, directory); err != nil {
		return "", err
	}
	doc.XMLName.Space = backend.S3Xmlns
	data, err := xml.Marshal(doc)
	if err != nil {
		return "", malformedConfig
	}
	return string(data), nil
}

func (doc configurationDocument) validate(kind, id string, directory bool) *configurationError {
	if len(doc.Unknown) > 0 || len(doc.Status) > 1 {
		return malformedConfig
	}
	if doc.ID != id {
		if kind == "inventory" && doc.ID != "" {
			return &configurationError{
				Code:    "IdMismatch",
				Message: "Document ID does not match the specified configuration ID.",
			}
		}
		return malformedConfig
	}
	if kind != "accelerate" && !validConfigurationID(id) {
		if kind == "metrics" || kind == "inventory" {
			return malformedConfig
		}
		if len(id) > 64 {
			if kind == "analytics" {
				return &configurationError{
					Code:    "InvalidConfigId",
					Message: "Config Id should not be more than 1 char and less than 64 chars in length",
				}
			}
			return &configurationError{
				Code:    "InvalidConfigId",
				Message: "Config Id should be more than 1 character and less than 64 characters in length.",
			}
		}
		return &configurationError{
			Code:    "InvalidConfigId",
			Message: "Config Id does not match the pattern " + configIDPattern.String(),
		}
	}
	if kind != "analytics" && doc.StorageClassAnalysis != nil ||
		kind != "intelligent-tiering" && len(doc.Tiering) > 0 ||
		kind != "inventory" &&
			(doc.Destination != nil || doc.IsEnabled != nil || doc.IncludedObjectVersions != "" || doc.Schedule != nil || doc.OptionalFields != nil) {
		return malformedConfig
	}
	if doc.Filter != nil {
		if kind == "accelerate" {
			return malformedConfig
		}
		if err := doc.Filter.validate(kind); err != nil {
			if kind == "metrics" {
				return malformedConfig
			}
			return err
		}
	}
	if kind == "accelerate" || kind == "intelligent-tiering" {
		if len(doc.Status) == 0 || doc.Status[0] == "" {
			if kind == "accelerate" {
				return &configurationError{
					Code:    "IllegalAccelerateConfigurationException",
					Message: "The Accelerate element must be specified",
				}
			}
			return malformedConfig
		}
	} else if len(doc.Status) > 0 {
		return malformedConfig
	}
	switch kind {
	case "accelerate":
		if doc.Status[0] != "Enabled" && doc.Status[0] != "Suspended" {
			return malformedConfig
		}
	case "intelligent-tiering":
		return doc.validateTiering()
	case "analytics":
		if doc.StorageClassAnalysis == nil {
			return &configurationError{
				Code:    "MissingStorageClassAnalysis",
				Message: "Storage Class Analysis cannot be null.",
			}
		}
		if export := doc.StorageClassAnalysis.DataExport; export != nil {
			if export.OutputSchemaVersion != "V_1" {
				return malformedConfig
			}
			return export.Destination.validate(false)
		}
	case "inventory":
		return doc.validateInventory(directory)
	}
	return nil
}

func (t FilterTerms) count() int {
	n := len(t.Tag) + len(t.Prefix)
	if t.AccessPointArn != nil {
		n++
	}
	return n
}

func (f configurationFilter) validate(kind string) *configurationError {
	terms := f.FilterTerms
	if len(terms.Unknown) > 0 {
		return malformedConfig
	}
	if f.And != nil {
		if terms.count() != 0 || kind == "inventory" || len(f.And.Unknown) > 0 {
			return malformedConfig
		}
		terms = *f.And
		if terms.count() < 2 || len(terms.Tag) > 10 {
			if kind == "analytics" {
				return &configurationError{
					Code:    "InvalidAnd",
					Message: "Number of tags should not be less than 1 and more than 10 within And. And cannot contain less than 2 elements.",
				}
			}
			return &configurationError{
				Code:    "InvalidAnd",
				Message: "Number of Prefixes and Tags combined cannot be less than 2. And cannot contain less than 2 elements.",
			}
		}
	} else if terms.count() != 1 {
		return malformedConfig
	}
	if len(terms.Prefix) > 1 {
		return malformedConfig
	}
	if len(terms.Prefix) > 0 {
		if len(terms.Prefix[0]) > 1024 {
			code := "InvalidPrefix"
			if kind == "inventory" {
				code = "InvalidFilterPrefix"
			}
			return &configurationError{
				Code:    code,
				Message: "Filter Prefix cannot be longer than 1024 bytes.",
			}
		}
		if terms.Prefix[0] == "" {
			if kind == "inventory" {
				return malformedConfig
			}
			return &configurationError{
				Code:    "InvalidPrefix",
				Message: "Filter Prefix should be set to a valid non-empty value or not set at all.",
			}
		}
	} else if kind == "inventory" {
		return malformedConfig
	}
	if ap := terms.AccessPointArn; ap != nil {
		parts := strings.SplitN(*ap, ":", 6)
		if kind != "metrics" || len(parts) != 6 || parts[0] != "arn" || parts[2] != "s3" ||
			!strings.HasPrefix(parts[5], "accesspoint/") {
			return malformedConfig
		}
	}
	seen := make(map[string]bool)
	for _, tag := range terms.Tag {
		if tag.Key == "" || utf8.RuneCountInString(tag.Key) > 128 {
			if kind == "intelligent-tiering" {
				return &configurationError{
					Code:    "InvalidTag",
					Message: "Tag Key cannot be null or empty.",
				}
			}
			return &configurationError{
				Code:    "InvalidTag",
				Message: "Tag Key cannot be empty or longer than 128 chars.",
			}
		}
		if tag.Value == nil || utf8.RuneCountInString(*tag.Value) > 256 {
			return malformedConfig
		}
		if seen[tag.Key] && kind == "intelligent-tiering" {
			return &configurationError{
				Code:    "InvalidAnd",
				Message: "All Tag Keys in an And must be unique. Found duplicate entry for " + tag.Key + ".",
			}
		}
		seen[tag.Key] = true
	}
	return nil
}

func (doc configurationDocument) validateTiering() *configurationError {
	if doc.Status[0] != "Enabled" && doc.Status[0] != "Disabled" || len(doc.Tiering) == 0 {
		return malformedConfig
	}
	days := map[string]int{}
	for _, tier := range doc.Tiering {
		minDays := 90
		switch tier.AccessTier {
		case "DEEP_ARCHIVE_ACCESS":
			minDays = 180
		case "ARCHIVE_ACCESS":
		default:
			return malformedConfig
		}
		if days[tier.AccessTier] != 0 {
			return &configurationError{
				Code:    "InvalidAccessTier",
				Message: "All Access Tiers in a configuration must be unique. Found duplicate entry for " + tier.AccessTier + ".",
			}
		}
		if tier.Days < minDays {
			return &configurationError{
				Code: "InvalidAccessTier",
				Message: fmt.Sprintf(
					"Days specified in %s tier should not be less than %d.",
					tier.AccessTier,
					minDays,
				),
			}
		}
		if tier.Days > 730 {
			return &configurationError{
				Code:    "InvalidAccessTier",
				Message: "Days specified in " + tier.AccessTier + " tier should not be more than 730.",
			}
		}
		days[tier.AccessTier] = tier.Days
	}
	if deep := days["DEEP_ARCHIVE_ACCESS"]; deep != 0 && deep <= days["ARCHIVE_ACCESS"] {
		return &configurationError{
			Code:    "InvalidAccessTier",
			Message: "Days specified in DEEP_ARCHIVE_ACCESS should be greater than days specified in ARCHIVE_ACCESS",
		}
	}
	return nil
}

func (doc configurationDocument) validateInventory(directory bool) *configurationError {
	if doc.IsEnabled == nil || (*doc.IsEnabled != "true" && *doc.IsEnabled != "false") ||
		doc.Schedule == nil ||
		doc.Schedule.Frequency != "Daily" && doc.Schedule.Frequency != "Weekly" ||
		doc.IncludedObjectVersions != "Current" && doc.IncludedObjectVersions != "All" {
		return malformedConfig
	}
	if o := doc.OptionalFields; o != nil {
		for _, field := range o.Field {
			switch field {
			case "Size",
				"LastModifiedDate",
				"StorageClass",
				"ETag",
				"IsMultipartUploaded",
				"EncryptionStatus",
				"BucketKeyStatus",
				"ChecksumAlgorithm",
				"LifecycleExpirationDate":
			case "ReplicationStatus",
				"ObjectLockRetainUntilDate",
				"ObjectLockMode",
				"ObjectLockLegalHoldStatus",
				"IntelligentTieringAccessTier",
				"ObjectAccessControlList",
				"ObjectOwner",
				"ObjectLockEventHoldDuration",
				"ObjectLockEventHoldStatus",
				"IntelligentTieringReferenceDate":
				if directory {
					return malformedConfig
				}
			default:
				return malformedConfig
			}
		}
	}
	return doc.Destination.validate(true)
}

func (dest *configDestination) validate(inventory bool) *configurationError {
	if dest == nil {
		return malformedConfig
	}
	s := dest.S3BucketDestination
	if s.Format != "CSV" && !(inventory && (s.Format == "ORC" || s.Format == "Parquet")) {
		return malformedConfig
	}
	code := "InvalidDestination"
	if inventory {
		code = "InvalidS3DestinationBucket"
		if s.BucketAccountId != nil {
			return malformedConfig
		}
		if s.Prefix != nil && len(*s.Prefix) > 512 {
			return &configurationError{
				Code:    "InvalidS3DestinationBucketPrefix",
				Message: "S3BucketDestination Prefix cannot be longer than 512 bytes.",
			}
		}
		if e := s.Encryption; e != nil {
			if (e.S3 == nil) == (e.KMS == nil) {
				return malformedConfig
			}
			if e.KMS != nil && e.KMS.KeyId == "" {
				return malformedConfig
			}
			if e.KMS != nil && !strings.Contains(e.KMS.KeyId, ":kms:") {
				return &configurationError{
					Code:    "InvalidKmskeyId",
					Message: "Invalid kms key id ARN.",
				}
			}
		}
	} else if s.Encryption != nil || s.AccountId != nil || s.BucketAccountId != nil && *s.BucketAccountId == "" {
		return malformedConfig
	}
	arn := strings.SplitN(s.Bucket, ":", 6)
	switch {
	case s.Bucket == "":
		return &configurationError{
			Code:    code,
			Message: "S3BucketDestination bucket arn cannot be null or empty",
		}
	case len(arn) != 6 || arn[0] != "arn":
		return &configurationError{Code: code, Message: "Invalid bucket ARN."}
	case arn[2] != "s3":
		return &configurationError{Code: code, Message: "Bucket ARN must have the s3 vendor."}
	case arn[3] != "":
		return &configurationError{Code: code, Message: "Bucket ARN should not specify a region."}
	case arn[4] != "":
		return &configurationError{
			Code:    code,
			Message: "Bucket ARN should not specify a namespace.",
		}
	case arn[5] == "" || strings.ContainsAny(arn[5], "/:"):
		return &configurationError{Code: code, Message: "Invalid Bucket Name: " + arn[5]}
	}
	return nil
}
