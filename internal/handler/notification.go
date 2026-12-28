package handler

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

type notificationRule struct {
	XMLName                     xml.Name
	ID                          string `xml:"Id,omitempty"`
	Queue, Topic, CloudFunction []string
	Event                       []string
	Filter                      *struct {
		Rules []struct {
			Name  string
			Value *string
		} `xml:"S3Key>FilterRule"`
	}
	Unknown []struct{} `xml:",any"`
}

type eventMatch struct{ prefix, suffix, event string }

func (a eventMatch) overlaps(b eventMatch) bool {
	if !strings.HasPrefix(a.prefix, b.prefix) && !strings.HasPrefix(b.prefix, a.prefix) {
		return false
	}
	if !strings.HasSuffix(a.suffix, b.suffix) && !strings.HasSuffix(b.suffix, a.suffix) {
		return false
	}
	return a.event == b.event ||
		strings.HasSuffix(a.event, "*") &&
			strings.HasPrefix(b.event, strings.TrimSuffix(a.event, "*")) ||
		strings.HasSuffix(b.event, "*") &&
			strings.HasPrefix(a.event, strings.TrimSuffix(b.event, "*"))
}

func supportedNotificationEvent(event string) bool {
	switch event {
	case "s3:ReducedRedundancyLostObject",
		"s3:LifecycleTransition",
		"s3:IntelligentTiering",
		"s3:ObjectAcl:Put",
		"s3:ObjectCreated:*",
		"s3:ObjectCreated:Put",
		"s3:ObjectCreated:Post",
		"s3:ObjectCreated:Copy",
		"s3:ObjectCreated:CompleteMultipartUpload",
		"s3:ObjectRemoved:*",
		"s3:ObjectRemoved:Delete",
		"s3:ObjectRemoved:DeleteMarkerCreated",
		"s3:ObjectRestore:*",
		"s3:ObjectRestore:Post",
		"s3:ObjectRestore:Completed",
		"s3:ObjectRestore:Delete",
		"s3:Replication:*",
		"s3:Replication:OperationFailedReplication",
		"s3:Replication:OperationMissedThreshold",
		"s3:Replication:OperationReplicatedAfterThreshold",
		"s3:Replication:OperationNotTracked",
		"s3:LifecycleExpiration:*",
		"s3:LifecycleExpiration:Delete",
		"s3:LifecycleExpiration:DeleteMarkerCreated",
		"s3:ObjectTagging:*",
		"s3:ObjectTagging:Put",
		"s3:ObjectTagging:Delete":
		return true
	}
	return false
}

func invalidNotification(name string, value *string, message string) *configurationError {
	return &configurationError{
		Code:          "InvalidArgument",
		Message:       message,
		ArgumentName:  name,
		ArgumentValue: value,
	}
}

func (rule notificationRule) validateDestination() *configurationError {
	if len(rule.Queue)+len(rule.Topic)+len(rule.CloudFunction) != 1 {
		return malformedConfig
	}
	var arn, service, pattern string
	switch {
	case rule.XMLName.Local == "QueueConfiguration" && len(rule.Queue) == 1:
		arn, service, pattern = rule.Queue[0], "sqs", `[\p{Alnum}\-_]{1,80}`
	case rule.XMLName.Local == "TopicConfiguration" && len(rule.Topic) == 1:
		arn, service, pattern = rule.Topic[0], "sns", `[\p{Alnum}\-_]{1,256}`
	case rule.XMLName.Local == "CloudFunctionConfiguration" && len(rule.CloudFunction) == 1:
		arn, service, pattern = rule.CloudFunction[0], "lambda", `function:[\p{Alnum}\-_]{1,64}(:[\p{Alnum}\-_]+)?`
	default:
		return malformedConfig
	}
	if service == "sqs" && strings.HasSuffix(arn, ".fifo") {
		return invalidNotification("Queue", &arn, "FIFO SQS queues are not supported.")
	}
	if !strings.HasPrefix(arn, "arn:") || strings.Count(arn, ":") < 5 {
		return invalidNotification(
			strings.TrimSuffix(rule.XMLName.Local, "Configuration"),
			&arn,
			"The ARN could not be parsed",
		)
	}
	pattern = `^arn:aws[\p{Alpha}\-]*:` + service + `:[\p{Alnum}\-]+:[\p{Digit}]{12}:` + pattern + "$"
	goPattern := strings.NewReplacer(`\p{Alpha}`, "A-Za-z", `\p{Digit}`, "0-9", `\p{Alnum}`, "A-Za-z0-9").
		Replace(pattern)
	if !regexp.MustCompile(goPattern).MatchString(arn) {
		return invalidNotification(
			strings.TrimSuffix(rule.XMLName.Local, "Configuration"),
			&arn,
			"The ARN failed to satisfy constraint: Member must satisfy regular expression pattern: "+pattern,
		)
	}
	return nil
}

func (rule notificationRule) match() (eventMatch, *configurationError) {
	var m eventMatch
	if rule.Filter == nil {
		return m, nil
	}
	if len(rule.Filter.Rules) == 0 {
		return m, malformedConfig
	}
	seen := map[string]bool{}
	for _, f := range rule.Filter.Rules {
		if f.Value == nil || f.Name == "" {
			return m, malformedConfig
		}
		name := strings.ToLower(f.Name)
		if seen[name] {
			return m, invalidNotification(
				"FilterRule.Name",
				nil,
				"Cannot specify more than one "+name+" rule in a filter.",
			)
		}
		seen[name] = true
		value, err := url.QueryUnescape(*f.Value)
		if err != nil {
			return m, malformedConfig
		}
		switch name {
		case "prefix":
			m.prefix = value
		case "suffix":
			m.suffix = value
		default:
			return m, invalidNotification(
				"FilterRule.Name",
				&f.Name,
				"filter rule name must be either prefix or suffix",
			)
		}
	}
	return m, nil
}

func (h *Handler) putNotifications(r *http.Request, name string) *configurationError {
	var doc struct {
		XMLName                  xml.Name `xml:"NotificationConfiguration"`
		EventBridgeConfiguration *struct{}
		Rules                    []notificationRule `xml:",any"`
	}
	d := xml.NewDecoder(r.Body)
	if d.Decode(&doc) != nil || d.Decode(&struct{}{}) != io.EOF {
		return malformedConfig
	}
	ids := map[string]bool{}
	var matches []eventMatch
	var rules []backend.Notification
	for _, rule := range doc.Rules {
		if len(rule.Event) == 0 || len(rule.Unknown) != 0 {
			return malformedConfig
		}
	}
	for i := range doc.Rules {
		rule := &doc.Rules[i]
		if rule.ID == "" {
			var id [36]byte
			_, _ = rand.Read(id[:])
			rule.ID = base64.StdEncoding.EncodeToString(id[:])
		}
		if len(rule.ID) > 255 {
			return invalidNotification("Id", &rule.ID, "ID length exceeded allowed limit of 255")
		}
		if err := rule.validateDestination(); err != nil {
			return err
		}
		for _, event := range rule.Event {
			if !supportedNotificationEvent(event) {
				return invalidNotification(
					"Event",
					&event,
					"The event is not supported for notifications",
				)
			}
		}
		// Check rule-local syntax before comparing IDs. Unknown filter names
		// are handled when the full set of selectors is compiled.
		if _, err := rule.match(); err != nil &&
			(err == malformedConfig || err.ArgumentValue == nil) {
			return err
		}
		if ids[rule.ID] {
			return invalidNotification(
				"Id",
				&rule.ID,
				"Same ID used for multiple configurations. IDs must be unique.",
			)
		}
		ids[rule.ID] = true

	}
	for i := range doc.Rules {
		rule := &doc.Rules[i]
		m, err := rule.match()
		if err != nil {
			return err
		}
		// Overlapping selectors within a single rule are an event error,
		// regardless of that rule's key filter.
		ruleStart := len(matches)
		for _, event := range rule.Event {
			m.event = event
			for j, previous := range matches {
				if previous.overlaps(m) {
					if j >= ruleStart ||
						previous.prefix == "" && previous.suffix == "" && m.prefix == "" &&
							m.suffix == "" {
						return invalidNotification(
							"Event",
							new(previous.event+", "+event),
							"Configurations overlap. Configurations on the same bucket cannot share a common event type.",
						)
					}
					return invalidNotification(
						"FilterRule",
						nil,
						"Configuration is ambiguously defined. Cannot have overlapping suffixes in two rules if the prefixes are overlapping for the same event type.",
					)
				}
			}
			matches = append(matches, m)
		}
		if rule.Filter != nil {
			for i, f := range rule.Filter.Rules {
				rule.Filter.Rules[i].Name = strings.ToUpper(
					f.Name[:1],
				) + strings.ToLower(
					f.Name[1:],
				)
			}
		}
		var arn string
		switch {
		case len(rule.Queue) > 0:
			arn = rule.Queue[0]
		case len(rule.Topic) > 0:
			arn = rule.Topic[0]
		default:
			arn = rule.CloudFunction[0]
		}
		rules = append(
			rules,
			backend.Notification{
				ID:          rule.ID,
				Destination: arn,
				Events:      rule.Event,
				Prefix:      m.prefix,
				Suffix:      m.suffix,
			},
		)
	}
	doc.XMLName.Space = backend.S3Xmlns
	data, err := xml.Marshal(doc)
	if err != nil {
		return malformedConfig
	}
	skip := strings.EqualFold(r.Header.Get("x-amz-skip-destination-validation"), "true")
	arn, err := h.backend.SetNotifications(name, string(data), rules, skip)
	if err == nil {
		return nil
	}
	if err == backend.ErrBucketNotFound {
		return &configurationError{
			Code:    "NoSuchBucket",
			Message: "The specified bucket does not exist",
		}
	}
	failure := invalidNotification(
		"",
		nil,
		"Unable to validate the following destination configurations",
	)
	failure.ArgumentName1 = arn
	switch strings.SplitN(arn, ":", 4)[2] {
	case "sqs":
		failure.ArgumentValue1 = "The destination queue does not exist"
		if h.backend.DestinationAttributes(arn, nil, nil) != nil {
			failure.ArgumentValue1 = "Permissions on the destination queue do not allow S3 to publish notifications from this bucket"
		}
	case "sns":
		failure.ArgumentValue1 = "Permissions on the destination topic do not allow S3 to publish notifications from this bucket"
	default:
		failure.ArgumentName1 = arn + ", null"
		failure.ArgumentValue1 = "Not authorized to invoke function [" + arn + "]"
	}
	return failure
}
