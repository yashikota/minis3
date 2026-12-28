package handler

import (
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/yashikota/minis3/internal/backend"
)

const transitionSizeHeader = "x-amz-transition-default-minimum-object-size"

func validateLifecycleRequest(w http.ResponseWriter, r *http.Request, c *backend.LifecycleConfiguration) bool {
	invalid := func(msg string) bool { backend.WriteError(w, 400, "InvalidRequest", msg); return false }
	arg := func(k, v, msg string) bool { backend.WriteInvalidArgument(w, k, &v, msg); return false }
	raw := r.Header.Get(transitionSizeHeader)
	switch {
	case r.Header.Values(transitionSizeHeader) == nil, strings.EqualFold(raw, "all_storage_classes_128K"):
		c.TransitionDefaultMinimumObjectSize = "all_storage_classes_128K"
	case strings.EqualFold(raw, "varies_by_storage_class"):
		c.TransitionDefaultMinimumObjectSize = "varies_by_storage_class"
	default:
		return invalid(strings.TrimSpace("Invalid TransitionDefaultMinimumObjectSize found: " + raw))
	}
	if len(c.Rules) == 0 {
		backend.WriteError(w, 400, "MalformedXML", malformedConfig.message)
		return false
	}
	ids := map[string]bool{}
	for _, rule := range c.Rules {
		if len(rule.ID) > 255 {
			return arg("ID", rule.ID, "ID length should not exceed allowed limit of 255")
		}
		if rule.ID != "" && ids[rule.ID] {
			return arg("ID", rule.ID, "Rule ID must be unique. Found same ID for more than one rule")
		}
		ids[rule.ID] = true
		if rule.Expiration == nil && len(rule.Transition) == 0 && rule.NoncurrentVersionExpiration == nil && len(rule.NoncurrentVersionTransition) == 0 && rule.AbortIncompleteMultipartUpload == nil {
			return invalid("At least one action needs to be specified in a rule")
		}
		if f := rule.Filter; f != nil {
			tags := []backend.Tag{}
			if f.Tag != nil {
				tags = append(tags, *f.Tag)
			}
			gt, lt := f.ObjectSizeGreaterThan, f.ObjectSizeLessThan
			if a := f.And; a != nil {
				tags = append(tags, a.Tags...)
				gt, lt = a.ObjectSizeGreaterThan, a.ObjectSizeLessThan
			}
			seen := map[string]bool{}
			for _, tag := range tags {
				if tag.Key == "" || utf8.RuneCountInString(tag.Key) > 128 {
					return invalid("A Tag's Key must be a length between 1 and 128.")
				}
				if seen[tag.Key] {
					return invalid("Duplicate Tag Keys are not allowed.")
				}
				seen[tag.Key] = true
			}
			if gt < 0 || gt > 1099511627776000 {
				return invalid("'ObjectSizeGreaterThan' should be between 0 and 1099511627776000.")
			}
			if lt < 0 || lt > 1099511627776000 {
				return invalid("'ObjectSizeLessThan' should be between 1 and 1099511627776000.")
			}
			if lt != 0 && lt <= gt {
				return invalid("'ObjectSizeLessThan' has to be a value greater than 'ObjectSizeGreaterThan'.")
			}
			if rule.Expiration != nil && rule.Expiration.ExpiredObjectDeleteMarker {
				if len(tags) > 0 {
					return invalid("ExpiredObjectDeleteMarker cannot be specified with Tags.")
				}
				if gt != 0 || lt != 0 {
					return invalid("ExpiredObjectDeleteMarker cannot be specified with Object Size.")
				}
			}
		}
		if e := rule.Expiration; e != nil {
			if e.Date == "" && !e.ExpiredObjectDeleteMarker && e.Days <= 0 {
				return arg("Days", strconv.Itoa(e.Days), "'Days' for Expiration action must be a positive integer")
			}
			if d, err := time.Parse(time.RFC3339, e.Date); err == nil && !d.Equal(d.Truncate(24*time.Hour)) {
				return arg("Date", d.UTC().Format(s3Timestamp), "'Date' must be at midnight GMT")
			}
		}
		if e := rule.NoncurrentVersionExpiration; e != nil {
			if e.NoncurrentDays <= 0 {
				return arg("NoncurrentDays", strconv.Itoa(e.NoncurrentDays), "'NoncurrentDays' for NoncurrentVersionExpiration action must be a positive integer")
			}
			if n := e.NewerNoncurrentVersions; n < 0 || n > 100 {
				return arg("NewerNoncurrentVersions", strconv.Itoa(n), "'NewerNoncurrentVersions' for NoncurrentVersionExpiration action must be a positive integer and not exceed 100")
			}
		}
	}
	return true
}
