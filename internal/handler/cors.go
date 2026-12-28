package handler

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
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
		if len(rule.Unknown) > 0 || len(rule.AllowedOrigins) == 0 || len(rule.AllowedMethods) == 0 {
			return malformedConfig
		}
		if utf8.RuneCountInString(rule.ID) > 255 {
			return invalid("CORS rule ID exceeds the maximum length of 255 characters.")
		}
		if rule.ID != "" && ids[rule.ID] {
			return invalid(
				"CORS rule ID %q is not unique. Each CORS rule ID must be unique.",
				rule.ID,
			)
		}
		ids[rule.ID] = true
		for _, method := range rule.AllowedMethods {
			switch method {
			case "GET", "PUT", "POST", "DELETE", "HEAD":
			default:
				return invalid(
					"Found unsupported HTTP method in CORS config. Unsupported method is %s",
					method,
				)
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
				return invalid(
					"ExposeHeader %q contains wildcard. We currently do not support wildcard for ExposeHeader.",
					header,
				)
			}
		}
	}
	return nil
}

func (h *Handler) setCORSHeadersForRequest(
	w http.ResponseWriter,
	bucketName, origin, method, requestHeaders string,
) bool {
	if bucketName == "" || origin == "" || method == "" {
		return false
	}
	config, _ := h.backend.GetBucketCORS(bucketName)
	return applyCORSRule(w.Header(), config, origin, method, requestHeaders)
}

// S3 uses the first rule satisfying all three predicates. A denied preflight
// must never leak the headers of a partial match.
func applyCORSRule(
	headers http.Header,
	config *backend.CORSConfiguration,
	origin, method, requested string,
) bool {
	if config == nil {
		return false
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	for _, rule := range config.CORSRules {
		if !slices.Contains(rule.AllowedMethods, method) ||
			!corsRequestHeadersAllowed(requested, rule.AllowedHeaders) {
			continue
		}
		for _, allowed := range rule.AllowedOrigins {
			if !corsOriginMatch(allowed, origin) {
				continue
			}
			if allowed == "*" {
				headers.Set("Access-Control-Allow-Origin", "*")
			} else {
				headers.Set("Access-Control-Allow-Origin", origin)
				headers.Set("Access-Control-Allow-Credentials", "true")
			}
			headers.Set(
				"Vary",
				"Origin, Access-Control-Request-Headers, Access-Control-Request-Method",
			)
			headers.Set("Access-Control-Allow-Methods", strings.Join(rule.AllowedMethods, ", "))
			if fields := parseCORSRequestHeaders(requested); len(fields) > 0 {
				headers.Set("Access-Control-Allow-Headers", strings.Join(fields, ", "))
			}
			if len(rule.ExposeHeaders) > 0 {
				headers.Set("Access-Control-Expose-Headers", strings.Join(rule.ExposeHeaders, ", "))
			}
			if rule.MaxAgeSeconds != 0 {
				headers.Set("Access-Control-Max-Age", strconv.Itoa(rule.MaxAgeSeconds))
			}
			return true
		}
	}
	return false
}

// A CORS pattern contains at most one wildcard. All other characters, including
// path separators and square brackets, have their literal meaning.
func corsOriginMatch(pattern, origin string) bool {
	before, after, wildcard := strings.Cut(pattern, "*")
	if !wildcard {
		return pattern == origin
	}
	return len(origin) >= len(before)+len(after) && strings.HasPrefix(origin, before) &&
		strings.HasSuffix(origin, after)
}

func corsRequestHeadersAllowed(requestHeaders string, allowedHeaders []string) bool {
	requested := parseCORSRequestHeaders(requestHeaders)
	if len(requested) == 0 {
		return true
	}
	if len(allowedHeaders) == 0 {
		return false
	}
	for _, header := range requested {
		allowed := false
		for _, pattern := range allowedHeaders {
			if corsHeaderMatch(pattern, header) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}

func parseCORSRequestHeaders(value string) []string {
	var headers []string
	for _, part := range strings.Split(value, ",") {
		header := strings.ToLower(strings.TrimSpace(part))
		if header != "" {
			headers = append(headers, header)
		}
	}
	return headers
}

func corsHeaderMatch(pattern, header string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	header = strings.ToLower(strings.TrimSpace(header))
	if pattern == "" || header == "" {
		return false
	}
	return corsOriginMatch(pattern, header)
}
