package handler

import (
	"net/http"
	"slices"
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
		backend.WriteError(w, 400, "MalformedXML", malformedConfig.Message)
		return false
	}
	ids := map[string]bool{}
	for _, rule := range c.Rules {
		if !validateTransitionSchedule(w, rule) {
			return false
		}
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

// The transition schedule is ordered by storage class, independently of XML order.
type lifecycleTier struct {
	rank        int
	minimumDays int
}

var lifecycleTiers = map[string]lifecycleTier{
	"STANDARD_IA": {1, 30}, "ONEZONE_IA": {2, 30}, "INTELLIGENT_TIERING": {3, 0},
	"GLACIER_IR": {4, 90}, "GLACIER": {5, 90}, "DEEP_ARCHIVE": {6, 180},
}

func lifecycleScope(rule backend.LifecycleRule) string {
	f := rule.Filter
	if f == nil {
		return "prefix '" + rule.Prefix + "'"
	}
	prefix := f.Prefix
	var tags []backend.Tag
	if f.Tag != nil {
		tags = append(tags, *f.Tag)
	}
	if f.And != nil {
		prefix = f.And.Prefix
		tags = f.And.Tags
	}
	var terms []string
	if prefix != "" {
		terms = append(terms, "prefix="+prefix)
	}
	for _, tag := range tags {
		terms = append(terms, "tag: key="+tag.Key+", value="+tag.Value)
	}
	return "filter '(" + strings.Join(terms, " and ") + ")'"
}

func validateTransitionSchedule(w http.ResponseWriter, rule backend.LifecycleRule) bool {
	malformed := func() bool { backend.WriteError(w, 400, "MalformedXML", malformedConfig.Message); return false }
	invalid := func(msg string) bool { backend.WriteError(w, 400, "InvalidRequest", msg); return false }
	if rule.Status != "Enabled" && rule.Status != "Disabled" || rule.Prefix != "" && rule.Filter != nil {
		return malformed()
	}
	if f := rule.Filter; f != nil {
		count := 0
		for _, present := range []bool{f.Prefix != "", f.Tag != nil, f.And != nil, f.ObjectSizeGreaterThan != 0, f.ObjectSizeLessThan != 0} {
			if present {
				count++
			}
		}
		if count > 1 {
			return malformed()
		}
		if a := f.And; a != nil && a.Prefix == "" && len(a.Tags) == 0 && a.ObjectSizeGreaterThan == 0 && a.ObjectSizeLessThan == 0 {
			return malformed()
		}
		if rule.AbortIncompleteMultipartUpload != nil && (f.Tag != nil || f.And != nil && len(f.And.Tags) > 0) {
			return invalid("AbortIncompleteMultipartUpload cannot be specified with Tags.")
		}
	}
	e := rule.Expiration
	if e != nil && (e.Date != "" && e.Days != 0 || e.ExpiredObjectDeleteMarker && (e.Date != "" || e.Days != 0)) {
		return malformed()
	}
	if a := rule.AbortIncompleteMultipartUpload; a != nil && a.DaysAfterInitiation <= 0 {
		backend.WriteInvalidArgument(w, "DaysAfterInitiation", new(strconv.Itoa(a.DaysAfterInitiation)), "'DaysAfterInitiation' for AbortIncompleteMultipartUpload action must be a positive integer")
		return false
	}
	if len(rule.Transition) == 0 {
		return true
	}
	scope := lifecycleScope(rule)
	ordered := slices.Clone(rule.Transition)
	slices.SortFunc(ordered, func(a, b backend.LifecycleTransition) int {
		return lifecycleTiers[a.StorageClass].rank - lifecycleTiers[b.StorageClass].rank
	})
	for _, t := range ordered {
		if _, ok := lifecycleTiers[t.StorageClass]; !ok || t.Date != "" && t.Days != 0 {
			return malformed()
		}
		if (t.Date == "") != (ordered[0].Date == "") {
			return invalid("Found mixed 'Date' and 'Days' based Transition actions in lifecycle rule for " + scope)
		}
	}
	if e != nil && !e.ExpiredObjectDeleteMarker && (e.Date == "") != (ordered[0].Date == "") {
		return invalid("Found mixed 'Date' and 'Days' based Expiration and Transition actions in lifecycle rule for " + scope)
	}
	for i, t := range ordered {
		if i == 0 {
			continue
		}
		prev := ordered[i-1]
		if t.StorageClass == prev.StorageClass {
			return invalid("'StorageClass' must be different for 'Transition' actions in same 'Rule' with " + scope)
		}
		if t.Date != "" {
			continue
		}
		gap := t.Days - prev.Days
		minimum := lifecycleTiers[prev.StorageClass].minimumDays
		if gap > 0 && gap >= minimum {
			continue
		}
		msg := "'Days' in the 'Transition' action for StorageClass '" + t.StorageClass + "' for " + scope
		if gap <= 0 {
			msg += " must be greater than 'Days' in the 'Transition' action for StorageClass '" + prev.StorageClass + "' for " + scope
		} else {
			msg += " must be " + strconv.Itoa(minimum) + " days more than '" + scope + "' in the 'Transition' action for StorageClass '" + prev.StorageClass + "'"
		}
		backend.WriteInvalidArgument(w, "Days", new(strconv.Itoa(t.Days)), msg)
		return false
	}
	if e != nil && e.Days > 0 && e.Days <= ordered[len(ordered)-1].Days {
		backend.WriteInvalidArgument(w, "Days", new(strconv.Itoa(e.Days)), "'Days' in the Expiration action for "+scope+" must be greater than 'Days' in the Transition action")
		return false
	}
	return true
}
