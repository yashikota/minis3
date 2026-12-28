package handler

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/yashikota/minis3/internal/backend"
)

func validateCORS(rules []backend.CORSRule) *configurationError {
	invalid := func(format string, args ...any) *configurationError {
		return &configurationError{Code: "InvalidRequest", Message: fmt.Sprintf(format, args...)}
	}
	if len(rules) == 0 {
		return malformedConfig
	}
	if len(rules) > 100 {
		return invalid("The number of CORS rules should not exceed allowed limit of 100 rules.")
	}
	ids := map[string]bool{}
	for _, rule := range rules {
		if len(rule.AllowedOrigins) == 0 || len(rule.AllowedMethods) == 0 {
			return malformedConfig
		}
		if utf8.RuneCountInString(rule.ID) > 255 {
			return invalid("CORS rule ID exceeds the maximum length of 255 characters.")
		}
		if rule.ID != "" && ids[rule.ID] {
			return invalid("CORS rule ID %q is not unique. Each CORS rule ID must be unique.", rule.ID)
		}
		ids[rule.ID] = true
		for _, method := range rule.AllowedMethods {
			switch method {
			case "GET", "PUT", "POST", "DELETE", "HEAD":
			default:
				return invalid("Found unsupported HTTP method in CORS config. Unsupported method is %s", method)
			}
		}
		for _, origin := range rule.AllowedOrigins {
			if strings.Count(origin, "*") > 1 {
				return invalid("AllowedOrigin %q can not have more than one wildcard.", origin)
			}
		}
		for _, header := range rule.AllowedHeaders {
			if strings.Count(header, "*") > 1 {
				return invalid("AllowedHeader %q can not have more than one wildcard.", header)
			}
		}
		for _, header := range rule.ExposeHeaders {
			if strings.Contains(header, "*") {
				return invalid("ExposeHeader %q contains wildcard. We currently do not support wildcard for ExposeHeader.", header)
			}
		}
	}
	return nil
}
