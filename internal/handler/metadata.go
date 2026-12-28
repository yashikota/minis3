package handler

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

type metadataExpiration struct {
	Expiration string
	Days       int32 `xml:",omitempty"`
}

type metadataInput struct {
	XMLName                 xml.Name
	RecordExpiration        *metadataExpiration
	ConfigurationState      string
	Role                    *string
	EncryptionConfiguration *struct {
		SseAlgorithm string
		KmsKeyArn    *string
	}
	Unknown []struct{} `xml:",any"`
}

var errMetadataPassRole = errors.New("metadata role belongs to another account")

var metadataKeyARN = regexp.MustCompile(
	`^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[a-zA-Z0-9-]+$`,
)

func (in *metadataInput) table(kind string) (backend.MetadataTable, string) {
	var t backend.MetadataTable
	if in == nil {
		if kind == "journal" {
			return t, "Request invalid"
		}
		return t, ""
	}
	if len(in.Unknown) > 0 {
		return t, "Request invalid"
	}
	if kind == "journal" {
		if in.RecordExpiration == nil || in.ConfigurationState != "" {
			return t, "Request invalid"
		}
		t.Expiration, t.Days = in.RecordExpiration.Expiration, in.RecordExpiration.Days
		if t.Expiration != "ENABLED" && t.Expiration != "DISABLED" {
			return t, "Request invalid"
		}
	} else {
		if in.RecordExpiration != nil ||
			in.ConfigurationState != "ENABLED" && in.ConfigurationState != "DISABLED" {
			return t, "Request invalid"
		}
		t.Enabled = in.ConfigurationState == "ENABLED"
	}
	if in.EncryptionConfiguration != nil && in.EncryptionConfiguration.SseAlgorithm != "AES256" &&
		in.EncryptionConfiguration.SseAlgorithm != "aws:kms" {
		return t, "Request invalid"
	}
	if in.Role != nil {
		if kind != "annotation" {
			return t, "Request invalid"
		}
		if !replicationRole.MatchString(*in.Role) {
			return t, `The specified Role ARN isn't valid. Role ARNs must be in this format: "arn:<partition>:iam::<account-id>:role/<role-name>".`
		}
		t.Role = *in.Role
	}
	if e := in.EncryptionConfiguration; e != nil {
		t.Algorithm = e.SseAlgorithm
		if e.KmsKeyArn != nil {
			t.KmsKeyARN = *e.KmsKeyArn
		}
		if t.Algorithm == "AES256" && e.KmsKeyArn != nil {
			return t, `When sseAlgorithm is set to "AES256", you can't specify a value for KmsKeyArn. Either set sseAlgorithm to "aws:kms", or remove the KmsKeyArn value, and then try again.`
		}
		if e.KmsKeyArn != nil && !metadataKeyARN.MatchString(t.KmsKeyARN) {
			return t, "The specified KMS key ARN isn't valid. Double-check the format of your KMS key ARN, and then try again."
		}
		if t.Algorithm == "aws:kms" && t.KmsKeyARN == "" {
			return t, `When sseAlgorithm is set to "aws:kms", you must specify a value for KmsKeyArn. Either set sseAlgorithm to "AES256", or specify the KmsKeyArn value, and then try again.`
		}

	}
	return t, ""
}

func (h *Handler) handleMetadata(
	w http.ResponseWriter,
	r *http.Request,
	bucket *backend.Bucket,
	c configuration,
) {
	name := bucket.Name
	if c.query == "metadataTable" {
		op := c.operation(r.Method, "").Name
		backend.WriteError(
			w,
			405,
			"V1APIsNotAllowed",
			"The V1 "+op+" API operation isn't available for this account. Use the corresponding V2 "+strings.Replace(
				op,
				"Table",
				"",
				1,
			)+" API operation instead.",
		)
		return
	}
	var err error
	switch r.Method {
	case http.MethodGet:
		if bucket.Metadata == nil {
			err = backend.ErrMetadataMissing
		} else {
			writeMetadata(w, bucket)
			return
		}
	case http.MethodDelete:
		err = h.backend.DeleteMetadata(name)
	default:
		if r.ContentLength == 0 {
			backend.WriteError(w, 400, "MissingRequestBodyError", "Request Body is empty")
			return
		}
		var message string
		message, err = h.putMetadata(bucket, r, c)
		if message != "" {
			backend.WriteError(w, 400, "InvalidRequest", message)
			return
		}
	}
	switch err {
	case errMetadataPassRole:
		backend.WriteError(w, 403, "AccessDenied", "Access Denied")
	case backend.ErrMetadataMissing:
		backend.WriteDetailedError(
			w,
			404,
			backend.ErrorResponse{
				Code:       "MetadataConfigurationNotFound",
				Message:    "The metadata configuration was not found",
				BucketName: name,
			},
		)
	case backend.ErrMetadataExists:
		backend.WriteDetailedError(
			w,
			409,
			backend.ErrorResponse{
				Code:       "MetadataConfigurationAlreadyExists",
				Message:    "The metadata configuration already exists",
				BucketName: name,
			},
		)
	case backend.ErrMetadataPending:
		message := "You can't perform this operation while the journal table is being created. Wait for your journal table status to transition to ACTIVE, and then try again."
		if c.query == "metadataJournalTable" {
			message = "You can't perform this operation on a journal table that doesn't have an ACTIVE status. Wait for your journal table status to transition to ACTIVE, and then try again. If creation of the journal table fails, you must re-create the metadata configuration for your general purpose bucket."
		}
		backend.WriteError(w, 400, "InvalidRequest", message)
	case backend.ErrBucketNotFound:
		backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist")
	case nil:
		if r.Method == http.MethodDelete {
			w.WriteHeader(204)
		} else {
			w.WriteHeader(200)
		}
	}
}

func (h *Handler) putMetadata(
	bucket *backend.Bucket,
	r *http.Request,
	c configuration,
) (string, error) {
	var in struct {
		XMLName                                                                              xml.Name `xml:"MetadataConfiguration"`
		JournalTableConfiguration, InventoryTableConfiguration, AnnotationTableConfiguration *metadataInput
		Unknown                                                                              []struct{} `xml:",any"`
	}
	var update metadataInput
	dec := xml.NewDecoder(r.Body)
	if r.Method == http.MethodPost {
		if dec.Decode(&in) != nil || len(in.Unknown) > 0 {
			return "Request invalid", nil
		}
	} else if dec.Decode(&update) != nil || update.XMLName.Local != c.root {
		return "Request invalid", nil
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return "Request invalid", nil
	}
	var m backend.BucketMetadata
	for _, part := range []struct {
		kind, query string
		input       *metadataInput
		value       *backend.MetadataTable
	}{
		{"annotation", "metadataAnnotationTable", in.AnnotationTableConfiguration, &m.Annotation},
		{"inventory", "metadataInventoryTable", in.InventoryTableConfiguration, &m.Inventory},
		{"journal", "metadataJournalTable", in.JournalTableConfiguration, &m.Journal},
	} {
		if r.Method == http.MethodPut {
			if c.query != part.query {
				continue
			}
			part.input = &update
		}
		// Passing a role to S3 is restricted to roles in the caller's account.
		if part.kind == "annotation" && part.input != nil && part.input.Role != nil {
			arn := strings.SplitN(*part.input.Role, ":", 6)
			if len(arn) == 6 && arn[0] == "arn" && arn[2] == "iam" &&
				strings.HasPrefix(arn[5], "role/") &&
				arn[4] != backend.PrincipalForAccessKey(extractAccessKey(r)).AccountID {
				return "", errMetadataPassRole
			}
		}
		t, message := part.input.table(part.kind)
		if message != "" {
			return message, nil
		}
		*part.value = t
	}
	if m.Journal.Expiration == "ENABLED" && m.Journal.Days < 7 {
		return "When RecordExpiration is set to ENABLED, the Days value must be specified. This value must be a whole number from 7 to 2147483647. Specify a valid Days value, and then try again.", nil
	}
	if r.Method == http.MethodPut && bucket.Metadata == nil {
		return "", backend.ErrMetadataMissing
	}
	if m.Annotation.Enabled && m.Annotation.Role == "" {
		return "When AnnotationTableConfiguration is set to ENABLED, Role must be specified. Specify a valid Role ARN, and then try again.", nil
	}
	switch c.query {
	case "metadataJournalTable":
		return "", h.backend.UpdateMetadata(bucket.Name, "journal", m.Journal)
	case "metadataInventoryTable":
		return "", h.backend.UpdateMetadata(bucket.Name, "inventory", m.Inventory)
	case "metadataAnnotationTable":
		return "", h.backend.UpdateMetadata(bucket.Name, "annotation", m.Annotation)
	default:
		return "", h.backend.CreateMetadata(bucket.Name, m)
	}
}

type (
	metadataTableError  struct{ ErrorCode, ErrorMessage string }
	metadataTableResult struct {
		Error              *metadataTableError
		ConfigurationState string `xml:",omitempty"`
		RecordExpiration   *metadataExpiration
		Role               string `xml:",omitempty"`
		TableArn           string `xml:",omitempty"`
		TableName          string `xml:",omitempty"`
		TableStatus        string `xml:",omitempty"`
	}
)

func writeMetadata(w http.ResponseWriter, b *backend.Bucket) {
	m := b.Metadata
	var doc struct {
		XMLName                     xml.Name `xml:"GetBucketMetadataConfigurationResult"`
		Xmlns                       string   `xml:"xmlns,attr"`
		MetadataConfigurationResult struct {
			JournalTableConfigurationResult, InventoryTableConfigurationResult, AnnotationTableConfigurationResult metadataTableResult
			DestinationResult                                                                                      struct{ TableBucketType, TableBucketArn, TableNamespace string }
		}
	}
	doc.Xmlns = backend.S3Xmlns
	out := &doc.MetadataConfigurationResult
	dst := &out.DestinationResult
	dst.TableBucketType = "aws"
	dst.TableBucketArn = fmt.Sprintf(
		"arn:aws:s3tables:%s:%s:bucket/aws-s3",
		bucketRegion(b.Location),
		backend.PrincipalForAccessKey(b.OwnerAccessKey).AccountID,
	)
	dst.TableNamespace = "b_" + b.Name
	now := time.Now()
	makeTable := func(kind string, t backend.MetadataTable) metadataTableResult {
		table := metadataTableResult{TableName: kind, TableStatus: "CREATING", Role: t.Role}
		if kind == "journal" {
			table.RecordExpiration = &metadataExpiration{Expiration: t.Expiration, Days: t.Days}
		} else if t.Enabled {
			table.ConfigurationState = "ENABLED"
		} else {
			return metadataTableResult{ConfigurationState: "DISABLED"}
		}
		// minis3 cannot assume an external IAM role to read object annotations.
		if kind == "annotation" {
			table.TableStatus = "FAILED"
			table.Error = &metadataTableError{
				ErrorCode:    "InsufficientAnnotationRolePermissions",
				ErrorMessage: "The annotation role does not have sufficient permissions. Ensure the role grants s3:GetObjectAnnotation, s3:GetObjectVersionAnnotation, s3:ListBucket, and s3:ListBucketVersions on the bucket, and that the role's trust policy allows metadata.s3.amazonaws.com to assume it. If the bucket or its objects/annotations are encrypted with a KMS key, ensure the role also has kms:Decrypt permission. Additionally, ensure that the KMS key used to encrypt the bucket still exists, is active and has a resource policy granting access to the S3 service principals. To create a new S3 Metadata table, you must delete the S3 Metadata configuration for this bucket, and then create a new S3 Metadata configuration.",
			}
			return table
		}
		if m.JournalReady(now) {
			table.TableStatus = "ACTIVE"
			table.TableArn = dst.TableBucketArn + "/table/" + dst.TableNamespace + "/" + kind
		}
		return table
	}
	out.JournalTableConfigurationResult = makeTable("journal", m.Journal)
	out.InventoryTableConfigurationResult = makeTable("inventory", m.Inventory)
	out.AnnotationTableConfigurationResult = makeTable("annotation", m.Annotation)
	data, _ := xml.Marshal(doc)
	writeConfiguration(w, string(data))
}
