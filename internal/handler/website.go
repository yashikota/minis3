package handler

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

// xml.Unmarshal silently ignores unknown fields and cannot distinguish missing
// required string elements from explicitly empty ones. Check the document tree
// before validating the values, including the repeated RoutingRule element.
var websiteElements = map[string][]string{
	"WebsiteConfiguration": {
		"IndexDocument",
		"ErrorDocument",
		"RedirectAllRequestsTo",
		"RoutingRules",
	},
	"IndexDocument":         {"Suffix"},
	"ErrorDocument":         {"Key"},
	"RedirectAllRequestsTo": {"HostName", "Protocol"},
	"RoutingRules":          {"RoutingRule"},
	"RoutingRule":           {"Condition", "Redirect"},
	"Condition":             {"KeyPrefixEquals", "HttpErrorCodeReturnedEquals"},
	"Redirect": {
		"HostName",
		"Protocol",
		"HttpRedirectCode",
		"ReplaceKeyPrefixWith",
		"ReplaceKeyWith",
	},
}

func websiteShape(body []byte) bool {
	type node struct {
		name string
		seen map[string]bool
	}
	stack := []node{{"root", map[string]bool{}}}
	dec := xml.NewDecoder(bytes.NewReader(body))
	for {
		token, err := dec.Token()
		if err != nil {
			return err == io.EOF && len(stack) == 1 && stack[0].seen["WebsiteConfiguration"]
		}
		parent := stack[len(stack)-1]
		switch el := token.(type) {
		case xml.StartElement:
			name := el.Name.Local
			allowed := parent.name == "root" && name == "WebsiteConfiguration"
			for _, field := range websiteElements[parent.name] {
				if field == name {
					allowed = true
					break
				}
			}
			if !allowed || parent.seen[name] && name != "RoutingRule" {
				return false
			}
			parent.seen[name] = true
			stack = append(stack, node{name, map[string]bool{}})
		case xml.EndElement:
			required := map[string]string{"IndexDocument": "Suffix", "ErrorDocument": "Key", "RoutingRules": "RoutingRule", "RoutingRule": "Redirect", "RedirectAllRequestsTo": "HostName"}[parent.name]
			if required != "" && !parent.seen[required] {
				return false
			}
			stack = stack[:len(stack)-1]
		}
	}
}

func validateWebsite(c *backend.WebsiteConfiguration) *backend.ErrorResponse {
	arg := func(name, value, message string) *backend.ErrorResponse {
		return &backend.ErrorResponse{
			Code:          "InvalidArgument",
			ArgumentName:  name,
			ArgumentValue: &value,
			Message:       message,
		}
	}
	invalid := func(message string) *backend.ErrorResponse {
		return &backend.ErrorResponse{Code: "InvalidRequest", Message: message}
	}
	const protocolMessage = "Invalid protocol, protocol can be http or https. If not defined the protocol will be selected automatically."
	validProtocol := func(s string) bool { return s == "" || s == "http" || s == "https" }
	if all := c.RedirectAllRequestsTo; all != nil {
		if c.IndexDocument != nil || c.ErrorDocument != nil || len(c.RoutingRules) > 0 {
			return arg(
				"RedirectAllRequestsTo",
				"not null",
				"RedirectAllRequestsTo cannot be provided in conjunction with other Routing Rules.",
			)
		}
		if all.HostName == "" {
			return invalid(
				`A host name must be provided to redirect all requests (e.g. "example.com").`,
			)
		}
		if !validProtocol(all.Protocol) {
			return invalid(protocolMessage)
		}
		return nil
	}
	if c.IndexDocument == nil {
		return arg(
			"IndexDocument",
			"null",
			"A value for IndexDocument Suffix must be provided if RedirectAllRequestsTo is empty",
		)
	}
	if suffix := c.IndexDocument.Suffix; suffix == "" || strings.Contains(suffix, "/") {
		return arg("IndexDocument", suffix, "The IndexDocument Suffix is not well formed")
	}
	if c.ErrorDocument != nil && c.ErrorDocument.Key == "" {
		return arg("ErrorDocument", "", "The ErrorDocument Key is not well formed")
	}
	if len(c.RoutingRules) > 50 {
		return invalid(
			fmt.Sprintf(
				"%d routing rules provided, the number of routing rules in a website configuration is limited to 50.",
				len(c.RoutingRules),
			),
		)
	}
	for _, rule := range c.RoutingRules {
		if cond := rule.Condition; cond != nil {
			if cond.HttpErrorCodeReturnedEquals == nil && cond.KeyPrefixEquals == "" {
				return invalid(
					"Condition cannot be empty. To redirect all requests without a condition, the condition element shouldn't be present.",
				)
			}
			if raw := cond.HttpErrorCodeReturnedEquals; raw != nil {
				n := *raw
				if n < 400 || (n > 417 && n < 500) || n > 505 {
					return invalid(
						fmt.Sprintf(
							"The provided HTTP error code (%d) is not valid. Valid codes are 4XX or 5XX.",
							n,
						),
					)
				}
			}
		}
		to := rule.Redirect
		if to.HostName != nil {
			if *to.HostName == "" {
				return invalid(
					"The HostName cannot be blank. To redirect within the same domain, the element should not be present.",
				)
			}
			if strings.ContainsAny(*to.HostName, " \t\n\r") {
				return invalid("The HostName cannot contain spaces.")
			}
		}
		if !validProtocol(to.Protocol) {
			return invalid(protocolMessage)
		}
		if to.ReplaceKeyWith != "" && to.ReplaceKeyPrefixWith != "" {
			return invalid("You can only define ReplaceKeyPrefix or ReplaceKey but not both.")
		}
		if to.HttpRedirectCode != nil {
			n := *to.HttpRedirectCode
			if n < 301 || n > 308 || n == 306 {
				return invalid(
					fmt.Sprintf(
						"The provided HTTP redirect code (%d) is not valid. Valid codes are 3XX except 300.",
						n,
					),
				)
			}
		}
	}
	return nil
}
