package handler

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

const s3Timestamp = "2006-01-02T15:04:05.000Z"

func bucketRegion(location string) string {
	switch location {
	case "":
		return "us-east-1"
	case "EU":
		return "eu-west-1"
	}
	return location
}

func bucketARN(name string) string { return "arn:aws:s3:::" + name }

func pageToken(scope, marker string) string {
	if marker == "" {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(scope + "\x00" + marker))
}

func pageMarker(w http.ResponseWriter, scope, token string) (string, bool) {
	if token == "" {
		return "", true
	}
	data, err := base64.RawURLEncoding.DecodeString(token)
	marker, ok := strings.CutPrefix(string(data), scope+"\x00")
	if err != nil || !ok || marker == "" {
		backend.WriteInvalidArgument(
			w,
			"continuation-token",
			nil,
			"The continuation token provided is incorrect",
		)
		return "", false
	}
	return marker, true
}

func listLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	q := r.URL.Query()
	if v := q.Get("encoding-type"); q.Has("encoding-type") && !strings.EqualFold(v, "url") {
		backend.WriteInvalidArgument(
			w,
			"encoding-type",
			&v,
			"Invalid Encoding Method specified in Request",
		)
		return 0, false
	}
	for attr := range parseOptionalObjectAttributes(r) {
		if attr != "RestoreStatus" && attr != "ChecksumAlgorithm" {
			backend.WriteInvalidArgument(
				w,
				"x-amz-optional-object-attributes",
				&attr,
				"Invalid attribute name specified.",
			)
			return 0, false
		}
	}
	raw := q.Get("max-keys")
	if raw == "" {
		return maxListKeys, true
	}
	n, err := strconv.ParseInt(raw, 10, 32)
	switch {
	case err != nil:
		backend.WriteInvalidArgument(
			w,
			"max-keys",
			&raw,
			"Provided max-keys not an integer or within integer range",
		)
	case n < 0 && q.Has("versions"):
		backend.WriteInvalidArgument(w, "max-keys", nil, "max-keys cannot be negative")
	case n < 0:
		backend.WriteInvalidArgument(
			w,
			"maxKeys",
			&raw,
			"Argument maxKeys must be an integer between 0 and 2147483647",
		)
	default:
		// Echo the requested limit in XML, even when the service page cap applies.
		return int(n), true
	}
	return 0, false
}

func setCreatedBucketHeaders(w http.ResponseWriter, r *http.Request, name, location string) {
	value := "/" + name
	if bucketRegion(location) != "us-east-1" &&
		r.Header.Get("x-amz-bucket-namespace") != "account-regional" {
		value = bucketEndpoint(r, name)
	}
	w.Header().Set("Location", value)
	w.Header().Set("x-amz-bucket-arn", bucketARN(name))
}

func writeBucketNameError(w http.ResponseWriter, name string) {
	switch {
	case strings.HasPrefix(name, "sthree-"), strings.HasPrefix(name, "amzn-s3-demo-"):
		backend.WriteError(
			w,
			403,
			"AccessDenied",
			"The requested bucket name starts with a reserved prefix",
		)
	case strings.HasSuffix(name, "-s3alias"),
		strings.HasSuffix(name, "--ol-s3"),
		strings.HasSuffix(name, ".mrap"),
		strings.HasSuffix(name, "--table-s3"):
		backend.WriteError(
			w,
			403,
			"AccessDenied",
			"The requested bucket name ends with a reserved suffix",
		)
	case strings.HasSuffix(name, "--x-s3"):
		backend.WriteError(
			w,
			400,
			"MalformedXML",
			"The XML you provided was not well-formed or did not validate against our published schema",
		)
	default:
		backend.WriteError(w, 400, "InvalidBucketName", "The specified bucket is not valid.")
	}
}

func validRegion(region string) bool {
	switch region {
	case "af-south-1",
		"ap-east-1",
		"ap-east-2",
		"ap-northeast-1",
		"ap-northeast-2",
		"ap-northeast-3",
		"ap-south-1",
		"ap-south-2",
		"ap-southeast-1",
		"ap-southeast-2",
		"ap-southeast-3",
		"ap-southeast-4",
		"ap-southeast-5",
		"ap-southeast-6",
		"ap-southeast-7",
		"ca-central-1",
		"ca-west-1",
		"cn-north-1",
		"cn-northwest-1",
		"eu-central-1",
		"eu-central-2",
		"eu-isoe-west-1",
		"eu-north-1",
		"eu-south-1",
		"eu-south-2",
		"eu-west-1",
		"eu-west-2",
		"eu-west-3",
		"eusc-de-east-1",
		"il-central-1",
		"me-central-1",
		"me-south-1",
		"mx-central-1",
		"sa-east-1",
		"us-east-1",
		"us-east-2",
		"us-gov-east-1",
		"us-gov-west-1",
		"us-iso-east-1",
		"us-iso-west-1",
		"us-isob-east-1",
		"us-isob-west-1",
		"us-isof-east-1",
		"us-isof-south-1",
		"us-west-1",
		"us-west-2":
		return true
	}
	return false
}
