package handler

import (
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/yashikota/minis3/internal/backend"
)

// Distinguish missing XML elements from explicitly empty keys and values.
type bucketTag struct {
	Key   *string
	Value *string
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
		if entry.Key == nil || entry.Value == nil {
			backend.WriteError(w, 400, "MalformedXML", malformedConfig.Message)
			return nil, false
		}
		k, v := *entry.Key, *entry.Value
		_, duplicate := tags[k]
		e := backend.ErrorResponse{Code: "InvalidTag", TagKey: entry.Key}
		switch {
		case k == "" || utf8.RuneCountInString(k) > 128 || !isTagText(k):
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
		case utf8.RuneCountInString(v) > 256 || !isTagText(v):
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
