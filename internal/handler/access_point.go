package handler

import (
	"encoding/xml"
	"errors"
	"net/http"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

const accessPointPath = "/v20180820/accesspoint/"

func (h *Handler) handleAccessPoint(w http.ResponseWriter, r *http.Request, name string) {
	owner := extractAccessKey(r)
	caller := h.backend.PrincipalForAccessKey(owner)
	region, _ := signingScope(r)
	account := r.Header.Get("x-amz-account-id")
	if caller.Anonymous || account != caller.AccountID ||
		caller.ARN != "arn:aws:iam::"+account+":root" {
		backend.WriteError(w, 403, "AccessDenied", "Access Denied")
		return
	}
	service := "s3"
	if strings.HasSuffix(name, "--xa-s3") {
		service = "s3express"
	}
	arn := "arn:aws:" + service + ":" + region + ":" + account + ":accesspoint/" + name
	switch r.Method {
	case "PUT":
		var input struct {
			Bucket  string
			Tags    []bucketTag `xml:"Tags>Tag"`
			Unknown []struct{}  `xml:",any"`
		}
		if xml.NewDecoder(r.Body).Decode(&input) != nil || input.Bucket == "" {
			backend.WriteDetailedError(w, 400, *malformedConfig)
			return
		}
		if len(input.Unknown) != 0 {
			writeNotImplemented(w)
			return
		}
		tags, valid := bucketTags(w, input.Tags, true)
		if !valid {
			return
		}
		p, err := h.backend.CreateAccessPoint(
			name,
			input.Bucket,
			owner,
			region,
			account,
			sortedTags(tags),
		)
		switch {
		case errors.Is(err, backend.ErrBucketNotFound):
			backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist.")
		case errors.Is(err, backend.ErrAccessDenied):
			backend.WriteError(w, 403, "AccessDenied", "Access Denied")
		case errors.Is(err, backend.ErrBucketAlreadyOwnedByYou):
			backend.WriteError(
				w,
				409,
				"AccessPointAlreadyOwnedByYou",
				"Access Point already exists",
			)
		case err != nil:
			backend.WriteError(w, 400, "InvalidRequest", "Invalid access point")
		default:
			h.writeIAMResponse(w, struct {
				XMLName               xml.Name `xml:"CreateAccessPointResult"`
				AccessPointArn, Alias string
			}{AccessPointArn: p.AccessPointArn, Alias: p.Alias})
		}
	case "GET":
		p, ok := h.backend.AccessPoint(arn)
		if !ok {
			backend.WriteError(
				w,
				404,
				"NoSuchAccessPoint",
				"The specified access point does not exist",
			)
			return
		}
		h.writeIAMResponse(w, struct {
			XMLName xml.Name `xml:"GetAccessPointResult"`
			backend.AccessPoint
		}{AccessPoint: p})
	case "DELETE":
		h.backend.DeleteAccessPoint(arn)
		w.WriteHeader(204)
	default:
		writeMethodNotAllowed(w)
	}
}

// Resolve the signed host only after signature verification. All data plane
// operations then follow the bucket's normal authorization and version lookup.
func (h *Handler) accessPointPath(w http.ResponseWriter, r *http.Request) (string, bool) {
	host, _, _ := strings.Cut(r.Host, ":")
	name, virtual := strings.CutSuffix(host, ".localhost")
	path := r.URL.Path
	if virtual && !strings.Contains(name, ".") {
		path = "/" + name + path
	}
	bucket, key := extractBucketAndKey(path)
	if !virtual && !strings.HasSuffix(bucket, "-s3alias") && !strings.HasSuffix(bucket, "--xa-s3") {
		return path, true
	}
	if strings.HasSuffix(bucket, "-s3alias") && key == "" && r.Method == http.MethodGet &&
		r.URL.Query().Has("encryption") {
		backend.WriteDetailedError(
			w,
			http.StatusMethodNotAllowed,
			backend.ErrorResponse{
				Code:         "MethodNotAllowed",
				Method:       r.Method,
				ResourceType: "ENCRYPTION",
				Message:      "The specified method is not allowed against this resource.",
			},
		)
		return "", false
	}
	lookup := bucket
	if virtual && len(bucket) > 13 && bucket[len(bucket)-13] == '-' {
		region, _ := signingScope(r)
		id := bucket[len(bucket)-12:]
		if validExpectedOwner(id) && region != "" {
			lookup = "arn:aws:s3:" + region + ":" + id + ":accesspoint/" + bucket[:len(bucket)-13]
		}
	}
	if p, found := h.backend.AccessPoint(lookup); found {
		// Public bucket policies do not allow anonymous access via an
		// access point. Both signed and presigned requests require SigV4.
		region, service := signingScope(r)
		if region == "" || (service != "s3" && service != "s3express") ||
			extractAccessKey(r) == "" {
			backend.WriteError(w, 403, "AccessDenied", "Access Denied")
			return "", false
		}
		if key == "" && (r.Method == "DELETE" || r.Method == "PUT") {
			writeMethodNotAllowed(w)
			return "", false
		}
		return "/" + p.Bucket + "/" + key, true
	}
	return path, true
}
