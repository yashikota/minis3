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

func (h *Handler) validateLifecycleRequest(
	w http.ResponseWriter,
	r *http.Request,
	c *backend.LifecycleConfiguration,
) bool {
	invalid := func(msg string) bool { backend.WriteError(w, 400, "InvalidRequest", msg); return false }
	raw := r.Header.Get(transitionSizeHeader)
	switch {
	case r.Header.Values(transitionSizeHeader) == nil,
		strings.EqualFold(raw, "all_storage_classes_128K"):
		c.TransitionDefaultMinimumObjectSize = "all_storage_classes_128K"
	case strings.EqualFold(raw, "varies_by_storage_class"):
		c.TransitionDefaultMinimumObjectSize = "varies_by_storage_class"
	default:
		return invalid(
			strings.TrimSpace("Invalid TransitionDefaultMinimumObjectSize found: " + raw),
		)
	}
	// RGW uses its zone placement tiers, without AWS minimum object sizes
	// or minimum residence times between transitions.
	if h.options.Ceph {
		c.TransitionDefaultMinimumObjectSize = ""
	}
	if err := h.lifecycleValidationError(c); err != nil {
		backend.WriteDetailedError(w, 400, *err)
		return false
	}
	return true
}

func invalidLifecycle(msg string) *configurationError {
	return &configurationError{Code: "InvalidRequest", Message: msg}
}

func lifecycleArgument(k, v, msg string) *configurationError {
	return &configurationError{
		Code:          "InvalidArgument",
		Message:       msg,
		ArgumentName:  k,
		ArgumentValue: &v,
	}
}

func (h *Handler) lifecycleValidationError(c *backend.LifecycleConfiguration) *configurationError {
	if c == nil || len(c.Rules) == 0 || len(c.Rules) > 1000 {
		return malformedConfig
	}
	ids := map[string]bool{}
	for _, rule := range c.Rules {
		if rule.Status != "Enabled" && rule.Status != "Disabled" ||
			rule.Prefix != "" && rule.Filter != nil {
			return malformedConfig
		}
		if (rule.Filter == nil) != (c.Rules[0].Filter == nil) {
			return invalidLifecycle("Filter element can only be used in Lifecycle V2.")
		}
		if len(rule.ID) > 255 {
			return lifecycleArgument(
				"ID",
				rule.ID,
				"ID length should not exceed allowed limit of 255",
			)
		}
		if rule.ID != "" && ids[rule.ID] {
			return lifecycleArgument(
				"ID",
				rule.ID,
				"Rule ID must be unique. Found same ID for more than one rule",
			)
		}
		ids[rule.ID] = true
		if err := h.validateTransitionSchedule(rule); err != nil {
			return err
		}
		if len(rule.Prefix) > 1024 {
			return invalidLifecycle("The maximum size of a prefix is 1024")
		}
		if a := rule.AbortIncompleteMultipartUpload; a != nil && a.DaysAfterInitiation <= 0 {
			return lifecycleArgument(
				"DaysAfterInitiation",
				strconv.Itoa(a.DaysAfterInitiation),
				"'DaysAfterInitiation' for AbortIncompleteMultipartUpload action must be a positive integer",
			)
		}
		if rule.Expiration == nil && len(rule.Transition) == 0 &&
			rule.NoncurrentVersionExpiration == nil &&
			len(rule.NoncurrentVersionTransition) == 0 &&
			rule.AbortIncompleteMultipartUpload == nil {
			return invalidLifecycle("At least one action needs to be specified in a rule")
		}
		if f := rule.Filter; f != nil {
			tags := []backend.Tag{}
			if f.Tag != nil {
				tags = append(tags, *f.Tag)
			}
			prefix, gt, lt, hasGt, hasLt := f.Prefix, f.ObjectSizeGreaterThan, f.ObjectSizeLessThan, f.GreaterThanSet, f.LessThanSet
			if a := f.And; a != nil {
				tags = append(tags, a.Tags...)
				prefix, gt, lt, hasGt, hasLt = a.Prefix, a.ObjectSizeGreaterThan, a.ObjectSizeLessThan, a.GreaterThanSet, a.LessThanSet
			}
			if len(prefix) > 1024 {
				return invalidLifecycle("The maximum size of a prefix is 1024")
			}
			seen := map[string]bool{}
			for _, tag := range tags {
				if tag.Key == "" || utf8.RuneCountInString(tag.Key) > 128 {
					return invalidLifecycle("A Tag's Key must be a length between 1 and 128.")
				}
				if utf8.RuneCountInString(tag.Value) > 256 {
					return invalidLifecycle("A Tag's Value must be a length between 0 and 256.")
				}
				if seen[tag.Key] {
					return invalidLifecycle("Duplicate Tag Keys are not allowed.")
				}
				seen[tag.Key] = true
			}
			if gt < 0 || gt > 1099511627776000 {
				return invalidLifecycle(
					"'ObjectSizeGreaterThan' should be between 0 and 1099511627776000.",
				)
			}
			if lt < 0 || hasLt && lt == 0 || lt > 1099511627776001 {
				return invalidLifecycle(
					"'ObjectSizeLessThan' should be between 1 and 1099511627776000.",
				)
			}
			if lt != 0 && lt <= gt {
				return invalidLifecycle(
					"'ObjectSizeLessThan' has to be a value greater than 'ObjectSizeGreaterThan'.",
				)
			}
			if rule.AbortIncompleteMultipartUpload != nil {
				if len(tags) > 0 {
					return invalidLifecycle(
						"AbortIncompleteMultipartUpload cannot be specified with Tags.",
					)
				}
				if hasGt || hasLt {
					return invalidLifecycle(
						"AbortIncompleteMultipartUpload cannot be specified with Object Size.",
					)
				}
			}
			if rule.Expiration != nil &&
				(rule.Expiration.MarkerSet || rule.Expiration.ExpiredObjectDeleteMarker) {
				if len(tags) > 0 {
					return invalidLifecycle(
						"ExpiredObjectDeleteMarker cannot be specified with Tags.",
					)
				}
				if hasGt || hasLt {
					return invalidLifecycle(
						"ExpiredObjectDeleteMarker cannot be specified with Object Size.",
					)
				}
			}
		}
		if e := rule.Expiration; e != nil {
			if e.Date == "" && !e.MarkerSet && !e.ExpiredObjectDeleteMarker && e.Days <= 0 {
				return lifecycleArgument(
					"Days",
					strconv.Itoa(e.Days),
					"'Days' for Expiration action must be a positive integer",
				)
			}
		}
		if e := rule.NoncurrentVersionExpiration; e != nil {
			if e.NoncurrentDays <= 0 {
				return lifecycleArgument(
					"NoncurrentDays",
					strconv.Itoa(e.NoncurrentDays),
					"'NoncurrentDays' for NoncurrentVersionExpiration action must be a positive integer",
				)
			}
			if err := validateNewer(
				rule,
				"NoncurrentVersionExpiration",
				e.NewerNoncurrentVersions,
				e.NewerSet,
			); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateNewer(rule backend.LifecycleRule, action string, n int, set bool) *configurationError {
	if !set && n == 0 {
		return nil
	}
	if n < 1 || n > 100 {
		return lifecycleArgument(
			"NewerNoncurrentVersions",
			strconv.Itoa(n),
			"'NewerNoncurrentVersions' for "+action+" action must be a positive integer and not exceed 100",
		)
	}
	if rule.Filter == nil {
		return invalidLifecycle("NewerNoncurrentVersions element can only be used in Lifecycle V2.")
	}
	return nil
}

// The transition schedule is ordered by storage class, independently of XML order.
type lifecycleTier struct {
	rank        int
	minimumDays int
}

var lifecycleTiers = map[string]lifecycleTier{
	"STANDARD_IA": {1, 30}, "INTELLIGENT_TIERING": {2, 0}, "ONEZONE_IA": {3, 30},
	"GLACIER_IR": {4, 90}, "GLACIER": {5, 90}, "DEEP_ARCHIVE": {6, 180},
}

func lifecycleScope(rule backend.LifecycleRule) string {
	f := rule.Filter
	if f == nil {
		return "prefix '" + rule.Prefix + "'"
	}
	prefix, gt, lt, hasGt := f.Prefix, f.ObjectSizeGreaterThan, f.ObjectSizeLessThan, f.GreaterThanSet
	var tags []backend.Tag
	if f.Tag != nil {
		tags = append(tags, *f.Tag)
	}
	if f.And != nil {
		prefix, gt, lt, hasGt = f.And.Prefix, f.And.ObjectSizeGreaterThan, f.And.ObjectSizeLessThan, f.And.GreaterThanSet
		tags = f.And.Tags
	}
	var terms []string
	if prefix != "" {
		terms = append(terms, "prefix="+prefix)
	}
	for _, tag := range tags {
		terms = append(terms, "tag: key="+tag.Key+", value="+tag.Value)
	}
	if hasGt || gt != 0 {
		terms = append(terms, "objectsizegreaterthan="+strconv.FormatInt(gt, 10))
	}
	if lt != 0 {
		terms = append(terms, "objectsizelessthan="+strconv.FormatInt(lt, 10))
	}
	return "filter '(" + strings.Join(terms, " and ") + ")'"
}

// S3 describes date argument errors using Pacific local time.
var lifecyclePacific = func() *time.Location {
	loc, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		return time.FixedZone("PST", -8*3600)
	}
	return loc
}()

func lifecycleDate(value *string) (time.Time, *configurationError) {
	if *value == "" {
		return time.Time{}, nil
	}
	d, err := parseLifecycleExpirationDate(*value)
	if err != nil {
		return time.Time{}, malformedConfig
	}
	if !d.Equal(d.Truncate(24 * time.Hour)) {
		return time.Time{}, lifecycleArgument(
			"Date",
			d.In(lifecyclePacific).Format("Mon Jan 02 15:04:05 MST 2006"),
			"'Date' must be at midnight GMT",
		)
	}
	*value = d.Format(s3Timestamp)
	return d, nil
}

type scheduledTransition struct {
	class string
	days  int
	date  time.Time
}

func (h *Handler) validateTransitionSchedule(rule backend.LifecycleRule) *configurationError {
	var expiry time.Time
	e := rule.Expiration
	if e != nil {
		var err *configurationError
		expiry, err = lifecycleDate(&e.Date)
		if err != nil {
			return err
		}
		if e.Date != "" && e.Days != 0 ||
			e.ExpiredObjectDeleteMarker && (e.Date != "" || e.Days != 0) {
			return malformedConfig
		}
	}
	if len(rule.Transition)+len(rule.NoncurrentVersionTransition) == 0 {
		return nil
	}
	scope := lifecycleScope(rule)
	current := make([]scheduledTransition, 0, len(rule.Transition))
	for i := range rule.Transition {
		t := &rule.Transition[i]
		d, err := lifecycleDate(&t.Date)
		if err != nil {
			return err
		}
		if t.Date != "" && t.Days != 0 {
			return malformedConfig
		}
		if t.Date == "" && !t.DaysSet && t.Days == 0 {
			return malformedConfig
		}
		current = append(current, scheduledTransition{t.StorageClass, t.Days, d})
	}
	if err := h.validateTierOrder(current, scope, false); err != nil {
		return err
	}
	if len(current) > 0 && e != nil && (!e.MarkerSet && !e.ExpiredObjectDeleteMarker) {
		last := current[len(current)-1]
		if expiry.IsZero() != last.date.IsZero() {
			return invalidLifecycle(
				"Found mixed 'Date' and 'Days' based Expiration and Transition actions in lifecycle rule for " + scope,
			)
		}
		if !expiry.IsZero() && !expiry.After(last.date) {
			return lifecycleArgument(
				"Date",
				strconv.FormatInt(expiry.UnixMilli(), 10),
				"'Date' in the Expiration action for "+scope+" must be later than 'Date' in the Transition action",
			)
		}
		if e.Days > 0 && e.Days <= last.days {
			return lifecycleArgument(
				"Days",
				strconv.Itoa(e.Days),
				"'Days' in the Expiration action for "+scope+" must be greater than 'Days' in the Transition action",
			)
		}
	}
	noncurrent := make([]scheduledTransition, 0, len(rule.NoncurrentVersionTransition))
	for _, t := range rule.NoncurrentVersionTransition {
		if err := validateNewer(
			rule,
			"NoncurrentVersionTransition",
			t.NewerNoncurrentVersions,
			t.NewerSet,
		); err != nil {
			return err
		}
		if t.NoncurrentDays == 0 && !t.DaysSet {
			return lifecycleArgument("NoncurrentDays", "", "Missing NoncurrentDays")
		}
		noncurrent = append(
			noncurrent,
			scheduledTransition{class: t.StorageClass, days: t.NoncurrentDays},
		)
	}
	return h.validateTierOrder(noncurrent, scope, true)
}

func (h *Handler) validateTierOrder(
	ordered []scheduledTransition,
	scope string,
	noncurrent bool,
) *configurationError {
	action, unit := "Transition", "Days"
	if noncurrent {
		action, unit = "NoncurrentVersionTransition", "NoncurrentDays"
	}
	slices.SortFunc(
		ordered,
		func(a, b scheduledTransition) int { return lifecycleTiers[a.class].rank - lifecycleTiers[b.class].rank },
	)
	for i, t := range ordered {
		if _, ok := lifecycleTiers[t.class]; !ok {
			if t.class != "STANDARD" && t.class != "" {
				return malformedConfig
			}
			return lifecycleArgument(
				"StorageClass",
				t.class,
				"Invalid target Storage class for "+action+" action",
			)
		}
		if t.days < 0 {
			return lifecycleArgument(
				unit,
				strconv.Itoa(t.days),
				"'"+unit+"' in "+action+" action must be nonnegative",
			)
		}
		if i == 0 {
			continue
		}
		prev := ordered[i-1]
		if t.date.IsZero() != prev.date.IsZero() {
			return invalidLifecycle(
				"Found mixed 'Date' and 'Days' based Transition actions in lifecycle rule for " + scope,
			)
		}
		if t.class == prev.class {
			return invalidLifecycle(
				"'StorageClass' must be different for '" + action + "' actions in same 'Rule' with " + scope,
			)
		}
		gap := t.days - prev.days
		value := strconv.Itoa(t.days)
		if !t.date.IsZero() {
			unit = "Date"
			gap = int((t.date.Unix() - prev.date.Unix()) / 86400)
			value = t.date.In(lifecyclePacific).Format("2006-01-02T15:04:05.000Z")
		} else if gap < 0 && !noncurrent {
			value = strconv.Itoa(prev.days)
		}
		minimum := lifecycleTiers[prev.class].minimumDays
		if gap > 0 && (h.options.Ceph || !t.date.IsZero() || gap >= minimum) {
			continue
		}
		msg := "'" + unit + "' in the '" + action + "' action for StorageClass '" + t.class + "' for " + scope
		if gap <= 0 {
			msg += " must be greater than '" + unit + "' in the '" + action + "' action for StorageClass '" + prev.class + "' for " + scope
		} else {
			msg += " must be " + strconv.Itoa(
				minimum,
			) + " days more than '" + scope + "' in the '" + action + "' action for StorageClass '" + prev.class + "'"
		}
		return lifecycleArgument(unit, value, msg)
	}
	return nil
}
