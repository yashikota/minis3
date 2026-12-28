package handler

import (
	"encoding/xml"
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
	Role                    string
	EncryptionConfiguration *struct {
		SseAlgorithm, KmsKeyArn string
	}
	Unknown []struct{} `xml:",any"`
}

var metadataKeyARN = regexp.MustCompile(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[a-zA-Z0-9-]+$`)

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
		if in.RecordExpiration != nil || in.ConfigurationState != "ENABLED" && in.ConfigurationState != "DISABLED" {
			return t, "Request invalid"
		}
		t.Enabled = in.ConfigurationState == "ENABLED"
	}
	if in.Role != "" {
		if kind != "annotation" {
			return t, "Request invalid"
		}
		if !replicationRole.MatchString(in.Role) {
			return t, `The specified Role ARN isn't valid. Role ARNs must be in this format: "arn:<partition>:iam::<account-id>:role/<role-name>".`
		}
		t.Role = in.Role
	}
	if e := in.EncryptionConfiguration; e != nil {
		t.Algorithm, t.KmsKeyARN = e.SseAlgorithm, e.KmsKeyArn
		if t.Algorithm != "AES256" && t.Algorithm != "aws:kms" {
			return t, "Request invalid"
		}
		if t.KmsKeyARN != "" && !metadataKeyARN.MatchString(t.KmsKeyARN) {
			return t, "The specified KMS key ARN isn't valid. Double-check the format of your KMS key ARN, and then try again."
		}
		if t.Algorithm == "aws:kms" && t.KmsKeyARN == "" {
			return t, `When sseAlgorithm is set to "aws:kms", you must specify a value for KmsKeyArn. Either set sseAlgorithm to "AES256", or specify the KmsKeyArn value, and then try again.`
		}
		if t.Algorithm == "AES256" && t.KmsKeyARN != "" {
			return t, `When sseAlgorithm is set to "AES256", you can't specify a value for KmsKeyArn. Either set sseAlgorithm to "aws:kms", or remove the KmsKeyArn value, and then try again.`
		}
	}
	return t, ""
}

func (h *Handler) handleMetadata(w http.ResponseWriter, r *http.Request, bucket *backend.Bucket, c configuration) {
	name := bucket.Name
	if c.query == "metadataTable" {
		op := c.operation(r.Method, "").Name
		backend.WriteError(w, 405, "V1APIsNotAllowed", "The V1 "+op+" API operation isn't available for this account. Use the corresponding V2 "+strings.Replace(op, "Table", "", 1)+" API operation instead.")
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
		err, message = h.putMetadata(bucket, r, c)
		if message != "" {
			backend.WriteError(w, 400, "InvalidRequest", message)
			return
		}
	}
	switch err {
	case backend.ErrMetadataMissing:
		backend.WriteDetailedError(w, 404, backend.ErrorResponse{Code: "MetadataConfigurationNotFound", Message: "The metadata configuration was not found", BucketName: name})
	case backend.ErrMetadataExists:
		backend.WriteDetailedError(w, 409, backend.ErrorResponse{Code: "MetadataConfigurationAlreadyExists", Message: "The metadata configuration already exists", BucketName: name})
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

func (h *Handler) putMetadata(bucket *backend.Bucket, r *http.Request, c configuration) (error, string) {
	var in struct {
		XMLName                                                                              xml.Name `xml:"MetadataConfiguration"`
		JournalTableConfiguration, InventoryTableConfiguration, AnnotationTableConfiguration *metadataInput
		Unknown                                                                              []struct{} `xml:",any"`
	}
	var update metadataInput
	dec := xml.NewDecoder(r.Body)
	if r.Method == http.MethodPost {
		if dec.Decode(&in) != nil || len(in.Unknown) > 0 {
			return nil, "Request invalid"
		}
	} else if dec.Decode(&update) != nil || update.XMLName.Local != c.root {
		return nil, "Request invalid"
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return nil, "Request invalid"
	}
	var m backend.BucketMetadata
	for _, part := range []struct {
		kind, query string
		input       *metadataInput
		value       *backend.MetadataTable
	}{
		{"journal", "metadataJournalTable", in.JournalTableConfiguration, &m.Journal},
		{"inventory", "metadataInventoryTable", in.InventoryTableConfiguration, &m.Inventory},
		{"annotation", "metadataAnnotationTable", in.AnnotationTableConfiguration, &m.Annotation},
	} {
		if r.Method == http.MethodPut {
			if c.query != part.query {
				continue
			}
			part.input = &update
		}
		t, message := part.input.table(part.kind)
		if message != "" {
			return nil, message
		}
		*part.value = t
	}
	if r.Method == http.MethodPut && bucket.Metadata == nil {
		return backend.ErrMetadataMissing, ""
	}
	if m.Journal.Expiration == "ENABLED" && m.Journal.Days < 7 {
		return nil, "When RecordExpiration is set to ENABLED, the Days value must be specified. This value must be a whole number from 7 to 2147483647. Specify a valid Days value, and then try again."
	}
	if m.Annotation.Enabled && m.Annotation.Role == "" {
		return nil, "When AnnotationTableConfiguration is set to ENABLED, Role must be specified. Specify a valid Role ARN, and then try again."
	}
	switch c.query {
	case "metadataJournalTable":
		return h.backend.UpdateMetadata(bucket.Name, "journal", m.Journal), ""
	case "metadataInventoryTable":
		return h.backend.UpdateMetadata(bucket.Name, "inventory", m.Inventory), ""
	case "metadataAnnotationTable":
		return h.backend.UpdateMetadata(bucket.Name, "annotation", m.Annotation), ""
	default:
		return h.backend.CreateMetadata(bucket.Name, m), ""
	}
}

type metadataTableResult struct {
	ConfigurationState string `xml:",omitempty"`
	RecordExpiration   *metadataExpiration
	Role               string `xml:",omitempty"`
	TableArn           string `xml:",omitempty"`
	TableName          string `xml:",omitempty"`
	TableStatus        string `xml:",omitempty"`
}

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
	dst.TableBucketArn = fmt.Sprintf("arn:aws:s3tables:%s:%s:bucket/aws-s3", bucketRegion(b.Location), backend.PrincipalForAccessKey(b.OwnerAccessKey).AccountID)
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
