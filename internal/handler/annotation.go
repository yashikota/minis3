package handler

import (
	"crypto/md5"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/yashikota/minis3/internal/backend"
)

const maxAnnotationBytes = 1 << 20

func annotationChars(s string) bool {
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("_.-", r) {
			return false
		}
	}
	return true
}

func validateAnnotationName(w http.ResponseWriter, name string) bool {
	lower := strings.ToLower(name)
	switch {
	case name == "":
		backend.WriteError(
			w,
			400,
			"UserAnnotationNameMustBeSpecified",
			"You must specify a user annotation name.",
		)
	case len(name) > 512:
		backend.WriteDetailedError(
			w,
			400,
			backend.ErrorResponse{
				Code:           "AnnotationNameTooLong",
				Message:        "Your annotation name is too long.",
				Size:           len(name),
				MaxSizeAllowed: 512,
			},
		)
	case strings.HasPrefix(lower, "aws") || strings.HasPrefix(lower, "s3"):
		backend.WriteError(
			w,
			400,
			"InvalidAnnotation",
			"Your annotation name cannot start with 'aws' or 's3'.",
		)
	case !annotationChars(name):
		backend.WriteError(
			w,
			400,
			"InvalidAnnotation",
			"Your annotation name contains invalid characters.",
		)
	default:
		return true
	}
	return false
}

func annotationError(w http.ResponseWriter, version string, err error) {
	switch {
	case errors.Is(err, backend.ErrBucketNotFound):
		backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist")
	case errors.Is(err, backend.ErrVersionNotFound),
		version != "" && errors.Is(err, backend.ErrObjectNotFound):
		backend.WriteError(w, 404, "NoSuchVersion", "The specified version does not exist.")
	case errors.Is(err, backend.ErrAnnotationMarker) && version != "":
		writeMethodNotAllowed(w)
	case errors.Is(err, backend.ErrObjectNotFound), errors.Is(err, backend.ErrAnnotationMarker):
		backend.WriteError(w, 404, "NoSuchKey", "The specified key does not exist.")
	case errors.Is(err, backend.ErrAnnotationPrecondition):
		backend.WriteDetailedError(
			w,
			412,
			backend.ErrorResponse{
				Code:      "PreconditionFailed",
				Message:   "At least one of the pre-conditions you specified did not hold",
				Condition: "Object-If-Match",
			},
		)
	case errors.Is(err, backend.ErrObjectLocked):
		backend.WriteError(
			w,
			403,
			"AccessDenied",
			"Access Denied because object protected by object lock retention.",
		)
	case errors.Is(err, backend.ErrAnnotationSSEC):
		backend.WriteError(
			w,
			400,
			"InvalidRequest",
			"Adding metadata to object with CUSTOMER_MANAGED encryption is not supported",
		)
	case errors.Is(err, backend.ErrAnnotationLimit):
		backend.WriteError(
			w,
			400,
			"AnnotationLimitExceeded",
			fmt.Sprintf(
				"The object annotation count (%d) exceeds the limit (%d).",
				backend.MaxAnnotations+1,
				backend.MaxAnnotations,
			),
		)
	default:
		backend.WriteError(w, 500, "InternalError", err.Error())
	}
}

func annotationHeaders(
	w http.ResponseWriter,
	version, encryption string,
	a backend.Annotation,
	checksum bool,
) {
	if version != backend.NullVersionId {
		w.Header().Set("x-amz-object-version-id", version)
	}
	if a.ETag == "" {
		return
	}
	w.Header().Set("ETag", a.ETag)
	w.Header().Set("x-amz-server-side-encryption", encryption)
	if checksum {
		w.Header().Set("x-amz-checksum-type", "FULL_OBJECT")
		w.Header().Set("x-amz-checksum-"+strings.ToLower(a.Algorithm), a.Checksum)
	}
}

func readAnnotation(w http.ResponseWriter, r *http.Request) *backend.Annotation {
	var data []byte
	var trailer http.Header
	var err error
	body := io.LimitReader(r.Body, maxAnnotationBytes+1)
	if isAWSChunkedEncoding(r.Header.Get("Content-Encoding")) {
		data, trailer, err = decodeAWSChunkedBodyWithTrailer(
			io.LimitReader(r.Body, 2*maxAnnotationBytes),
		)
	} else {
		data, err = io.ReadAll(body)
	}
	switch {
	case err != nil:
		backend.WriteError(w, 400, "InvalidRequest", "Unable to read the annotation payload.")
	case len(data) == 0:
		backend.WriteDetailedError(
			w,
			400,
			backend.ErrorResponse{
				Code:           "EntityTooSmall",
				Message:        "Your proposed upload is smaller than the minimum allowed size",
				ProposedSize:   new(int64(0)),
				MinSizeAllowed: 1,
			},
		)
	case len(data) > maxAnnotationBytes:
		backend.WriteDetailedError(
			w,
			400,
			backend.ErrorResponse{
				Code:           "EntityTooLarge",
				Message:        "Your proposed upload exceeds the maximum allowed size",
				MaxSizeAllowed: maxAnnotationBytes,
				ProposedSize:   new(max(r.ContentLength, int64(len(data)))),
			},
		)
	case !utf8.Valid(data):
		backend.WriteError(
			w,
			415,
			"UnsupportedMediaType",
			"The request payload contains an unsupported media type.",
		)
	default:
		algorithm, code, message := objectChecksumAlgorithm(r.Header, trailer)
		if code != "" {
			backend.WriteError(w, 400, code, message)
			return nil
		}
		if code, message = verifyChecksums(r.Header, trailer, data); code != "" {
			backend.WriteError(w, 400, code, message)
			return nil
		}
		if algorithm == "" {
			algorithm = "CRC64NVME"
		}
		checksum, _ := backend.ComputeChecksumBase64(algorithm, data)
		return &backend.Annotation{
			Payload:      string(data),
			Algorithm:    algorithm,
			Checksum:     checksum,
			ETag:         fmt.Sprintf("\"%x\"", md5.Sum(data)),
			LastModified: time.Now().UTC().Truncate(time.Second),
		}
	}
	return nil
}

func (h *Handler) handleAnnotation(w http.ResponseWriter, r *http.Request, bucket, key string) {
	q := r.URL.Query()
	version, name := q.Get("versionId"), q.Get("annotationName")
	list := r.Method == http.MethodGet && !q.Has("annotationName")
	if !list && !validateAnnotationName(w, name) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		obj, err := h.backend.GetObjectVersion(bucket, key, version)
		if err == nil && obj.IsDeleteMarker {
			err = backend.ErrAnnotationMarker
		}
		if err != nil {
			annotationError(w, version, err)
			return
		}
		if list {
			listAnnotations(w, r, bucket, obj)
			return
		}
		mode := r.Header.Get("x-amz-checksum-mode")
		if mode != "" && !strings.EqualFold(mode, "ENABLED") {
			backend.WriteError(
				w,
				400,
				"InvalidRequest",
				"Value for x-amz-checksum-mode header is invalid.",
			)
			return
		}
		a, ok := obj.Annotations[name]
		if !ok {
			backend.WriteDetailedError(
				w,
				404,
				backend.ErrorResponse{
					Code:           "NoSuchAnnotation",
					Message:        "The specified annotation does not exist.",
					AnnotationName: name,
				},
			)
			return
		}
		annotationHeaders(w, obj.VersionId, obj.ServerSideEncryption, a, mode != "")
		w.Header().Set("Last-Modified", a.LastModified.Format(http.TimeFormat))
		w.Header().Set("Content-Length", strconv.Itoa(len(a.Payload)))
		w.Header().Del("Content-Type")
		_, _ = io.WriteString(w, a.Payload)
	case http.MethodPut, http.MethodDelete:
		match := r.Header.Get("x-amz-object-if-match")
		if match == "*" {
			backend.WriteInvalidArgument(
				w,
				"x-amz-object-if-match",
				nil,
				"We don't accept the provided value of Object-If-Match header for this API",
			)
			return
		}
		var a *backend.Annotation
		if r.Method == http.MethodPut {
			a = readAnnotation(w, r)
			if a == nil {
				return
			}
		}
		id, encryption, err := h.backend.SetAnnotation(bucket, key, version, name, match, a)
		if err != nil {
			annotationError(w, version, err)
			return
		}
		if a == nil {
			annotationHeaders(w, id, "", backend.Annotation{}, false)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		annotationHeaders(w, id, encryption, *a, true)
		writeAnnotationXML(w, struct {
			XMLName             xml.Name `xml:"PutObjectAnnotationOutput"`
			Key, AnnotationName string
		}{Key: key, AnnotationName: name})
	default:
		writeMethodNotAllowed(w)
	}
}

type annotationEntry struct {
	AnnotationName, LastModified, ETag, ChecksumAlgorithm string
	Size                                                  int
}
type annotationList struct {
	XMLName               xml.Name          `xml:"ListObjectAnnotationsOutput"`
	Annotations           []annotationEntry `xml:"Annotations>AnnotationEntry"`
	Bucket, Key           string
	AnnotationPrefix      string `xml:",omitempty"`
	MaxAnnotationResults  int    `xml:",omitempty"`
	AnnotationCount       int
	ContinuationToken     string `xml:",omitempty"`
	NextContinuationToken string `xml:",omitempty"`
}

func listAnnotations(w http.ResponseWriter, r *http.Request, bucket string, obj *backend.Object) {
	q := r.URL.Query()
	out := annotationList{
		Bucket:            bucket,
		Key:               obj.Key,
		AnnotationPrefix:  q.Get("annotation-prefix"),
		ContinuationToken: q.Get("continuation-token"),
	}
	if !annotationChars(out.AnnotationPrefix) || len(out.AnnotationPrefix) > 512 {
		backend.WriteError(
			w,
			400,
			"InvalidPrefix",
			"The annotation prefix you have provided is invalid.",
		)
		return
	}
	limit := backend.MaxAnnotations
	const param = "max-annotation-results"
	if q.Has(param) {
		value := q.Get(param)
		n, err := strconv.ParseInt(value, 10, 32)
		if err != nil {
			backend.WriteInvalidArgument(
				w,
				param,
				&value,
				"Provided max-annotation-results not an integer or within integer range",
			)
			return
		}
		if n < 1 || n > backend.MaxAnnotations {
			backend.WriteInvalidArgument(
				w,
				param,
				&value,
				"Argument max-annotation-results must be an integer between 1 and 1000",
			)
			return
		}
		limit = int(n)
		out.MaxAnnotationResults = limit
	}
	scope := strings.Join(
		[]string{"annotations", bucket, obj.Key, obj.VersionId, out.AnnotationPrefix},
		"\x00",
	)
	marker, ok := pageMarker(w, scope, out.ContinuationToken)
	if !ok {
		return
	}
	for _, name := range slices.Sorted(maps.Keys(obj.Annotations)) {
		if name <= marker || !strings.HasPrefix(name, out.AnnotationPrefix) {
			continue
		}
		if len(out.Annotations) == limit {
			out.NextContinuationToken = pageToken(scope, out.Annotations[limit-1].AnnotationName)
			break
		}
		a := obj.Annotations[name]
		out.Annotations = append(
			out.Annotations,
			annotationEntry{
				name,
				a.LastModified.Format(s3Timestamp),
				a.ETag,
				a.Algorithm,
				len(a.Payload),
			},
		)
	}
	out.AnnotationCount = len(out.Annotations)
	annotationHeaders(w, obj.VersionId, "", backend.Annotation{}, false)
	writeAnnotationXML(w, out)
}

func writeAnnotationXML(w http.ResponseWriter, out any) {
	body, err := xml.Marshal(out)
	if err != nil {
		backend.WriteError(w, 500, "InternalError", err.Error())
		return
	}
	writeConfiguration(w, string(body))
}
