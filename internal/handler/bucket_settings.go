package handler

import (
	"encoding/xml"
	"io"
	"net/http"

	"github.com/yashikota/minis3/internal/backend"
)

func (h *Handler) handleBucketSetting(
	w http.ResponseWriter,
	r *http.Request,
	bucket *backend.Bucket,
	c configuration,
) {
	var doc struct {
		XMLName             xml.Name
		Status              []string
		DefaultStorageClass []string
		Unknown             []struct{} `xml:",any"`
	}
	if r.Method == http.MethodGet {
		doc.XMLName = xml.Name{Space: backend.S3Xmlns, Local: c.root}
		if c.query == "abac" {
			status := "Disabled"
			if bucket.ABACEnabled {
				status = "Enabled"
			}
			doc.Status = []string{status}
		} else {
			class := bucket.DefaultStorageClass
			if class == "" {
				class = "STANDARD"
			}
			doc.DefaultStorageClass = []string{class}
		}
		data, _ := xml.Marshal(doc)
		writeConfiguration(w, string(data))
		return
	}
	malformed := func() { backend.WriteDetailedError(w, 400, *malformedConfig) }
	decoder := xml.NewDecoder(r.Body)
	if decoder.Decode(&doc) != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		len(doc.Unknown) != 0 {
		malformed()
		return
	}
	if doc.XMLName.Local != c.root &&
		(c.query != "default-storage-class" || doc.XMLName.Local != "StorageClassConfiguration") {
		malformed()
		return
	}
	var err error
	if c.query == "abac" {
		if len(doc.Status) != 1 || len(doc.DefaultStorageClass) != 0 ||
			doc.Status[0] != "Enabled" && doc.Status[0] != "Disabled" {
			malformed()
			return
		}
		err = h.backend.SetBucketABAC(bucket.Name, doc.Status[0] == "Enabled")
	} else {
		if len(doc.DefaultStorageClass) != 1 || len(doc.Status) != 0 ||
			!validStorageClasses[doc.DefaultStorageClass[0]] {
			malformed()
			return
		}
		class := doc.DefaultStorageClass[0]
		if class != "STANDARD" && class != "INTELLIGENT_TIERING" {
			backend.WriteInvalidArgument(
				w,
				"StorageClass",
				&class,
				"The storage class specified is not valid for default storage class configuration.",
			)
			return
		}
		err = h.backend.SetDefaultStorageClass(bucket.Name, class)
	}
	if err != nil {
		backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist")
		return
	}
	w.WriteHeader(http.StatusOK)
}
