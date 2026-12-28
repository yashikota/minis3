package handler

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

// A reserved path keeps the website endpoint usable without wildcard DNS.
const websiteRoot = "/.website/"

func (h *Handler) serveWebsite(w http.ResponseWriter, r *http.Request, path string) {
	name, key, _ := strings.Cut(path, "/")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		websiteError(
			w,
			r,
			405,
			"MethodNotAllowed",
			"The specified method is not allowed against this resource.",
		)
		return
	}
	b, ok := h.backend.GetBucket(name)
	if !ok {
		websiteError(w, r, 404, "NoSuchBucket", "The specified bucket does not exist.")
		return
	}
	cfg := b.WebsiteConfiguration
	if cfg == nil {
		websiteError(
			w,
			r,
			404,
			"NoSuchWebsiteConfiguration",
			"The specified bucket does not have a website configuration",
		)
		return
	}
	if all := cfg.RedirectAllRequestsTo; all != nil {
		websiteRedirect(
			w,
			r,
			name,
			key,
			&backend.RoutingRuleRedirect{HostName: &all.HostName, Protocol: all.Protocol},
		)
		return
	}
	// Website reads are always anonymous, even for a signed request.
	r = withCallerAccessKey(r.Clone(r.Context()), "")
	r.Header.Del("Authorization")
	r.URL.RawQuery = ""
	lookup := key
	if cfg.IndexDocument != nil && (key == "" || strings.HasSuffix(key, "/")) {
		lookup += cfg.IndexDocument.Suffix
	}
	obj, status := h.websiteObject(r, b, lookup)
	for _, rule := range cfg.RoutingRules {
		if rule.Redirect == nil {
			continue
		}
		prefix := ""
		if c := rule.Condition; c != nil {
			prefix = c.KeyPrefixEquals
			if !strings.HasPrefix(key, prefix) ||
				c.HttpErrorCodeReturnedEquals != nil && *c.HttpErrorCodeReturnedEquals != status {
				continue
			}
		}
		target := key
		if rule.Redirect.ReplaceKeyWith != "" {
			target = rule.Redirect.ReplaceKeyWith
		} else if rule.Redirect.ReplaceKeyPrefixWith != "" {
			target = rule.Redirect.ReplaceKeyPrefixWith + strings.TrimPrefix(key, prefix)
		}
		websiteRedirect(w, r, name, target, rule.Redirect)
		return
	}
	if status == 404 && lookup == key && cfg.IndexDocument != nil {
		if _, index := h.websiteObject(r, b, key+"/"+cfg.IndexDocument.Suffix); index == 200 {
			w.Header().
				Set("Location", (&url.URL{Path: "/" + strings.TrimLeft(key, "/") + "/"}).EscapedPath())
			w.WriteHeader(302)
			return
		}
	}
	if status == 200 && obj.WebsiteRedirectLocation != "" {
		w.Header().Set("Location", obj.WebsiteRedirectLocation)
		w.WriteHeader(301)
		return
	}
	if status != 200 && cfg.ErrorDocument != nil {
		obj, _ = h.websiteObject(r, b, cfg.ErrorDocument.Key)
	}
	if obj == nil {
		switch status {
		case 400:
			websiteError(w, r, status, "InvalidRequest", missingCustomerKeyMessage)
		case 403:
			websiteError(w, r, status, "AccessDenied", "Access Denied")
		default:
			websiteError(w, r, status, "NoSuchKey", "The specified key does not exist.")
		}
		return
	}
	w.Header().Set("Content-Type", obj.ContentType)
	if obj.ContentEncoding != "" {
		w.Header().Set("Content-Encoding", obj.ContentEncoding)
	}
	if obj.CacheControl != "" {
		w.Header().Set("Cache-Control", obj.CacheControl)
	}
	w.Header().Set("Content-Length", strconv.FormatInt(obj.Body().Size(), 10))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = obj.Body().WriteTo(w)
	}
}

func (h *Handler) websiteObject(
	r *http.Request,
	b *backend.Bucket,
	key string,
) (*backend.Object, int) {
	obj, err := h.backend.GetObject(b.Name, key)
	if err != nil || obj.IsDeleteMarker {
		return nil, 404
	}
	ctx := h.fillPolicyContext(r, b.Name, "s3:GetObject", key, backend.PolicyEvalContext{})
	effect := backend.EvaluateBucketPolicyAccess(b.Policy, ctx)
	block := h.getBucketPublicAccessBlock(b.Name)
	allowedACL := b.ObjectOwnership != backend.ObjectOwnershipBucketOwnerEnforced &&
		(block == nil || !block.IgnorePublicAcls) &&
		obj.ACL != nil &&
		aclAllowsRead(obj.ACL, "", true)
	if effect == backend.PolicyEffectDeny ||
		block != nil && block.RestrictPublicBuckets && backend.IsPolicyPublic(b.Policy) ||
		effect != backend.PolicyEffectAllow && !allowedACL {
		return nil, 403
	}
	if obj.SSECustomerAlgorithm != "" {
		return nil, 400
	}
	if strings.HasPrefix(obj.ServerSideEncryption, "aws:kms") ||
		isArchivedStorageClass(obj.StorageClass) && !isObjectRestored(obj) {
		return nil, 403
	}
	return obj, 200
}

func websiteRedirect(
	w http.ResponseWriter,
	r *http.Request,
	name, key string,
	redirect *backend.RoutingRuleRedirect,
) {
	scheme := redirect.Protocol
	if scheme == "" {
		scheme = "http"
		if r.TLS != nil {
			scheme = "https"
		}
	}
	code := 301
	if redirect.HttpRedirectCode != nil {
		code = *redirect.HttpRedirectCode
	}
	target := url.URL{
		Scheme:   scheme,
		Host:     r.Host,
		Path:     websiteRoot + name + "/" + key,
		RawQuery: r.URL.RawQuery,
	}
	if redirect.HostName != nil {
		// A local path-style website host can include the target bucket path.
		host, path, _ := strings.Cut(*redirect.HostName, "/")
		target.Host = host
		target.Path = "/" + key
		if path != "" {
			target.Path = "/" + strings.TrimSuffix(path, "/") + target.Path
		}
	}
	w.Header().Set("Location", target.String())
	w.WriteHeader(code)
}

func websiteError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = fmt.Fprintf(
			w,
			"<!doctype html><html><body><h1>%d %s</h1><ul><li>Code: %s</li><li>Message: %s</li></ul></body></html>",
			status,
			http.StatusText(status),
			html.EscapeString(code),
			html.EscapeString(message),
		)
	}
}
