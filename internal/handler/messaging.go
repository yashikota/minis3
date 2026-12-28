package handler

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

var queueName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,80}(\.fifo)?$`)

func (h *Handler) handleQueue(w http.ResponseWriter, r *http.Request, op string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.0")
	fail := func(code, message string) {
		w.Header().Set("x-amzn-errortype", code)
		w.WriteHeader(400)
		_ = json.NewEncoder(w).Encode(map[string]string{"__type": code, "message": message})
	}
	var in struct {
		QueueName, QueueUrl, ReceiptHandle                      string
		Attributes, Tags                                        map[string]string
		AttributeNames                                          []string
		MaxNumberOfMessages, WaitTimeSeconds, VisibilityTimeout int
	}
	in.MaxNumberOfMessages = 1
	in.VisibilityTimeout = 30
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		fail("SerializationException", "Invalid JSON request")
		return
	}
	scope := h.serviceScope(r, "sqs")
	account := strings.Split(scope, ":")[4]
	name := in.QueueName
	if op != "CreateQueue" {
		u, err := url.Parse(in.QueueUrl)
		if err != nil || !strings.HasPrefix(u.Path, "/"+account+"/") {
			fail("InvalidAddress", "Invalid queue URL")
			return
		}
		name = strings.TrimPrefix(u.Path, "/"+account+"/")
	}
	if !queueName.MatchString(name) || len(name) > 80 {
		fail("InvalidParameterValue", "Invalid queue name")
		return
	}
	arn := scope + name
	out := map[string]any{}
	attrs := h.backend.DestinationAttributes(arn, nil, nil)
	if op != "CreateQueue" && attrs == nil {
		fail("AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist.")
		return
	}
	switch op {
	case "CreateQueue":
		h.backend.CreateDestination(arn, in.Attributes, in.Tags)
		base := url.URL{Scheme: "http", Host: r.Host, Path: "/" + account + "/" + name}
		if r.TLS != nil {
			base.Scheme = "https"
		}
		out["QueueUrl"] = base.String()
	case "DeleteQueue":
		h.backend.DeleteDestination(arn)
	case "TagQueue":
		h.backend.DestinationAttributes(arn, nil, in.Tags)
	case "SetQueueAttributes":
		h.backend.DestinationAttributes(arn, in.Attributes, nil)
	case "GetQueueAttributes":
		attrs["QueueArn"] = arn
		if !slices.Contains(in.AttributeNames, "All") {
			for k := range attrs {
				if !slices.Contains(in.AttributeNames, k) {
					delete(attrs, k)
				}
			}
		}
		if len(attrs) > 0 {
			out["Attributes"] = attrs
		}
	case "DeleteMessage":
		h.backend.DeleteMessage(arn, in.ReceiptHandle)
	case "ReceiveMessage":
		if in.MaxNumberOfMessages < 1 || in.MaxNumberOfMessages > 10 || in.WaitTimeSeconds < 0 ||
			in.WaitTimeSeconds > 20 ||
			in.VisibilityTimeout < 0 ||
			in.VisibilityTimeout > 43200 {
			fail("InvalidParameterValue", "Invalid receive parameters")
			return
		}
		wait := time.NewTimer(time.Duration(in.WaitTimeSeconds) * time.Second)
		defer wait.Stop()
	poll:
		for {
			msgs, ready := h.backend.ReceiveMessages(arn, in.MaxNumberOfMessages, time.Duration(in.VisibilityTimeout)*time.Second)
			if len(msgs) > 0 {
				out["Messages"] = msgs
				break
			}
			if ready == nil || in.WaitTimeSeconds == 0 {
				break
			}
			select {
			case <-r.Context().Done():
				return
			case <-wait.C:
				break poll
			case <-ready:
			}
		}
	default:
		fail("UnknownOperationException", "Unknown action")
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (h *Handler) handleTopic(w http.ResponseWriter, r *http.Request, action string) {
	scope := h.serviceScope(r, "sns")
	arn := iamFormValue(r, "TopicArn")
	if action == "CreateTopic" {
		arn = scope + iamFormValue(r, "Name")
	}
	if !strings.HasPrefix(arn, scope) || len(arn) == len(scope) {
		writeIAMError(w, 400, "InvalidParameter", "Invalid topic ARN")
		return
	}
	result := ""
	switch action {
	case "CreateTopic":
		h.backend.CreateDestination(arn, nil, nil)
		var body struct {
			XMLName xml.Name `xml:"CreateTopicResult"`
			ARN     string   `xml:"TopicArn"`
		}
		body.ARN = arn
		data, _ := xml.Marshal(body)
		result = string(data)
	case "SetTopicAttributes":
		h.backend.DestinationAttributes(
			arn,
			map[string]string{iamFormValue(r, "AttributeName"): iamFormValue(r, "AttributeValue")},
			nil,
		)
	case "DeleteTopic":
		h.backend.DeleteDestination(arn)
	}
	w.Header().Set("Content-Type", "text/xml")
	_, _ = fmt.Fprintf(
		w,
		`<%[1]sResponse xmlns="http://sns.amazonaws.com/doc/2010-03-31/">%[2]s<ResponseMetadata><RequestId>%[3]s</RequestId></ResponseMetadata></%[1]sResponse>`,
		action,
		result,
		backend.NewUUID(),
	)
}
