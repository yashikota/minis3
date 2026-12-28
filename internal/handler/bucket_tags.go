package handler

import (
	"encoding/xml"
	"maps"
	"net/http"
	"strings"
	"unicode/utf16"

	"github.com/yashikota/minis3/internal/backend"
)

// Distinguish missing XML elements from explicitly empty keys and values.
type bucketTag struct {
	Key     *string
	Value   *string
	Unknown []struct{} `xml:",any"`
}

func bucketTags(
	w http.ResponseWriter,
	entries []bucketTag,
	creating bool,
) (map[string]string, bool) {
	return validateXMLTags(w, entries, creating, false)
}

func validateXMLTags(
	w http.ResponseWriter,
	entries []bucketTag,
	creating, object bool,
) (map[string]string, bool) {
	if object && len(entries) > 10 {
		backend.WriteError(w, 400, "BadRequest", "Object tags cannot be greater than 10")
		return nil, false
	}
	if len(entries) > 50 {
		backend.WriteError(w, 400, "BadRequest", "Bucket tag count cannot be greater than 50")
		return nil, false
	}
	tags := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.Key == nil || entry.Value == nil || len(entry.Unknown) > 0 {
			backend.WriteError(w, 400, "MalformedXML", malformedConfig.Message)
			return nil, false
		}
		k, v := *entry.Key, *entry.Value
		_, duplicate := tags[k]
		e := backend.ErrorResponse{Code: "InvalidTag", TagKey: entry.Key}
		switch {
		case k == "" || tagLength(k) > maxTagKeyLength || !isTagText(k):
			e.Message = "The TagKey you have provided is invalid"
		case strings.HasPrefix(strings.ToLower(k), "aws:"):
			e.Message = "System tags cannot be added/updated by requester"
			if !object && !creating && !strings.HasPrefix(k, "aws:") {
				e.Message = `Invalid Tag. Tags cannot start with "aws:"(case insensitive) unless they are System Tags that start with "aws:"(case sensitive)`
			} else if object {
				e.Message = "Your TagKey cannot be prefixed with aws:"
			} else if creating {
				e.TagKey = nil
				e.Message = `User-defined tag keys can't start with "aws:". This prefix is reserved for system tags. Remove "aws:" from your tag keys and try again.`
			}
		case duplicate:
			e.Message = "Cannot provide multiple Tags with the same key"
		case tagLength(v) > maxTagValLength || !isTagText(v):
			e.Message = "The TagValue you have provided is invalid"
			e.TagValue = entry.Value
		default:
			tags[k] = v
			continue
		}
		backend.WriteDetailedError(w, 400, e)
		return nil, false
	}
	return tags, true
}

// Tag lengths are measured in UTF-16 code units. A supplementary character
// occupies two units even though Go represents it as one rune.
func tagLength(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// S3 Control changes individual keys, unlike PutBucketTagging, which
// replaces the entire tag set. Merge with the live map under the bucket lock.
func (h *Handler) handleResourceTags(w http.ResponseWriter, r *http.Request, name string) {
	owner := extractAccessKey(r)
	caller := h.backend.PrincipalForAccessKey(owner)
	if caller.Anonymous || caller.AccountID != r.Header.Get("x-amz-account-id") {
		backend.WriteError(w, 403, "AccessDenied", "Access Denied")
		return
	}
	var add map[string]string
	var remove []string
	switch r.Method {
	case "GET":
	case "POST":
		var input struct {
			XMLName xml.Name    `xml:"TagResourceRequest"`
			Tags    []bucketTag `xml:"Tags>Tag"`
		}
		if xml.NewDecoder(r.Body).Decode(&input) != nil || len(input.Tags) == 0 {
			backend.WriteDetailedError(w, 400, *malformedConfig)
			return
		}
		var ok bool
		add, ok = bucketTags(w, input.Tags, false)
		if !ok {
			return
		}
	case "DELETE":
		remove = r.URL.Query()["tagKeys"]
		if len(remove) == 0 {
			backend.WriteError(w, 400, "InvalidRequest", "Tag keys are required")
			return
		}
		for _, key := range remove {
			if strings.HasPrefix(strings.ToLower(key), "aws:") {
				backend.WriteError(w, 400, "InvalidTag", "System tags cannot be deleted")
				return
			}
		}
	default:
		writeMethodNotAllowed(w)
		return
	}
	var result struct {
		XMLName xml.Name      `xml:"ListTagsForResourceResult"`
		Tags    []backend.Tag `xml:"Tags>Tag"`
	}
	var denied, tooMany bool
	err := h.backend.UpdateBucket(name, func(b *backend.Bucket) {
		if b.OwnerAccessKey != owner {
			denied = true
			return
		}
		if r.Method == "GET" {
			result.Tags = sortedTags(b.Tags)
			return
		}
		tags := map[string]string{}
		maps.Copy(tags, b.Tags)
		maps.Copy(tags, add)
		for _, key := range remove {
			delete(tags, key)
		}
		count := 0
		for k := range tags {
			if !strings.HasPrefix(k, "aws:") {
				count++
			}
		}
		if count > 50 {
			tooMany = true
			return
		}
		b.Tags = tags
	})
	switch {
	case err != nil:
		backend.WriteError(w, 404, "NoSuchBucket", "The specified bucket does not exist.")
	case denied:
		backend.WriteError(w, 403, "AccessDenied", "Access Denied")
	case tooMany:
		backend.WriteError(w, 400, "BadRequest", "Bucket tag count cannot be greater than 50")
	case r.Method == "GET":
		h.writeIAMResponse(w, result)
	default:
		w.WriteHeader(204)
	}
}
