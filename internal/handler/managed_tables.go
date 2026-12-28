package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

func tableFailure(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("X-Amzn-Errortype", code)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": message})
}

type tableRequest struct {
	operation, bucket, namespace, name, arn string
}

func parseTableRequest(r *http.Request) (tableRequest, bool) {
	q := r.URL.Query()
	var t tableRequest
	if r.Method == "GET" && r.URL.Path == "/get-table" {
		t.operation = "GetTable"
		t.bucket, t.namespace, t.name, t.arn = q.Get(
			"tableBucketARN",
		), q.Get(
			"namespace",
		), q.Get(
			"name",
		), q.Get(
			"tableArn",
		)
		if t.arn != "" {
			if t.bucket != "" || t.name != "" || t.namespace != "" {
				return t, false
			}
			var ok bool
			t.bucket, _, ok = strings.Cut(t.arn, "/table/")
			return t, ok
		}
		return t, t.bucket != "" && t.namespace != "" && t.name != ""
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	if len(parts) < 2 || len(parts) > 5 {
		return t, false
	}
	for i := 1; i < len(parts); i++ {
		v, err := url.PathUnescape(parts[i])
		if err != nil || v == "" || i > 1 && strings.Contains(v, "/") {
			return t, false
		}
		parts[i] = v
	}
	t.bucket = parts[1]
	if len(parts) > 2 {
		t.namespace = parts[2]
	}
	if len(parts) > 3 {
		t.name = parts[3]
	}
	switch {
	case r.Method == "GET" && parts[0] == "buckets" && len(parts) == 2:
		t.operation = "GetTableBucket"
	case r.Method == "GET" && parts[0] == "tables" && len(parts) == 2:
		t.operation = "ListTables"
		t.namespace = q.Get("namespace")
	case r.Method == "GET" && parts[0] == "tables" && len(parts) == 5 && parts[4] == "encryption":
		t.operation = "GetTableEncryption"
	case r.Method == "GET" && parts[0] == "namespaces" && len(parts) == 3:
		t.operation = "GetNamespace"
	case r.Method == "DELETE" && parts[0] == "tables" && len(parts) == 4:
		t.operation = "DeleteTable"
	case r.Method == "DELETE" && parts[0] == "namespaces" && len(parts) == 3:
		t.operation = "DeleteNamespace"
	default:
		return t, false
	}
	return t, true
}

func (h *Handler) handleManagedTables(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	invalid := func() { tableFailure(w, 400, "BadRequestException", "Invalid table request") }
	missing := func() { tableFailure(w, 404, "NotFoundException", "The requested resource was not found") }
	denied := func() { tableFailure(w, 403, "AccessDeniedException", "Access Denied") }
	t, ok := parseTableRequest(r)
	if !ok {
		invalid()
		return
	}
	if isAnonymousRequest(r) || t.bucket != h.serviceScope(r, "s3tables")+"bucket/aws-s3" {
		denied()
		return
	}
	catalog := h.backend.ManagedTables(t.bucket)
	if catalog == nil {
		missing()
		return
	}
	if t.arn != "" {
		for n, ns := range catalog.Namespaces {
			for name, table := range ns.Tables {
				if table.ARN == t.arn {
					t.namespace, t.name = n, name
				}
			}
		}
	}
	ns := catalog.Namespaces[t.namespace]
	var table backend.ManagedTable
	if ns != nil {
		table = ns.Tables[t.name]
	}
	resource := t.bucket
	if table.ARN != "" {
		resource = table.ARN
	}
	ctx := h.fillPolicyContext(
		r,
		"",
		"s3tables:"+t.operation,
		"",
		backend.PolicyEvalContext{Resource: resource},
	)
	if effect, managed := h.identityPolicyEffect(
		&backend.Bucket{},
		ctx,
	); managed &&
		effect != backend.PolicyEffectAllow {
		denied()
		return
	}
	out := map[string]any{}
	switch t.operation {
	case "GetTableBucket":
		out = map[string]any{
			"arn":            catalog.ARN,
			"name":           "aws-s3",
			"type":           "aws",
			"ownerAccountId": catalog.Account,
			"createdAt":      catalog.CreatedAt,
		}
	case "ListTables":
		if !listManagedTables(out, r.URL.Query(), catalog, t.namespace) {
			invalid()
			return
		}
	case "GetNamespace":
		if ns == nil {
			missing()
			return
		}
		out = map[string]any{
			"namespace":      []string{t.namespace},
			"ownerAccountId": catalog.Account,
			"createdBy":      catalog.Account,
			"createdAt":      ns.CreatedAt,
		}
	case "GetTable", "GetTableEncryption":
		if table.ARN == "" {
			missing()
			return
		}
		if t.operation == "GetTableEncryption" {
			encryption := map[string]string{"sseAlgorithm": table.Algorithm}
			if table.KmsKeyARN != "" {
				encryption["kmsKeyArn"] = table.KmsKeyARN
			}
			out["encryptionConfiguration"] = encryption
		} else {
			out = tableSummary(table, catalog.Account)
			out["format"] = "ICEBERG"
			out["versionToken"] = table.VersionToken
			out["warehouseLocation"] = "s3://" + strings.TrimPrefix(
				table.ARN,
				t.bucket+"/table/",
			) + "/"
			out["createdBy"] = catalog.Account
			out["modifiedBy"] = catalog.Account
		}
	case "DeleteTable", "DeleteNamespace":
		if ns == nil || t.name != "" && table.ARN == "" {
			missing()
			return
		}
		version := r.URL.Query().Get("versionToken")
		if t.name != "" && version == "" {
			version = table.VersionToken
		}
		err := h.backend.DeleteManagedTable(t.bucket, t.namespace, t.name, version)
		switch {
		case errors.Is(err, backend.ErrManagedTableMissing):
			missing()
		case err != nil:
			tableFailure(
				w,
				409,
				"ConflictException",
				"The namespace is not empty or the table version has changed",
			)
		default:
			w.WriteHeader(204)
		}
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

func tableSummary(t backend.ManagedTable, account string) map[string]any {
	return map[string]any{
		"name":           t.Name,
		"namespace":      []string{t.Namespace},
		"tableARN":       t.ARN,
		"type":           "aws",
		"ownerAccountId": account,
		"createdAt":      t.CreatedAt,
		"modifiedAt":     t.CreatedAt,
	}
}

func listManagedTables(
	out map[string]any,
	q url.Values,
	c *backend.ManagedTableBucket,
	namespace string,
) bool {
	limit := 1000
	if raw := q.Get("maxTables"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000 {
			return false
		}
		limit = n
	}
	prefix := q.Get("prefix")
	scope := c.ARN + "\x00" + namespace + "\x00" + prefix
	marker := ""
	if token := q.Get("continuationToken"); token != "" {
		raw, err := base64.RawURLEncoding.DecodeString(token)
		var ok bool
		marker, ok = strings.CutPrefix(string(raw), scope+"\x00")
		if !ok || err != nil || marker == "" {
			return false
		}
	}
	var tables []backend.ManagedTable
	for name, ns := range c.Namespaces {
		if namespace != "" && name != namespace {
			continue
		}
		for _, t := range ns.Tables {
			if strings.HasPrefix(t.Name, prefix) && name+"/"+t.Name > marker {
				tables = append(tables, t)
			}
		}
	}
	sort.Slice(tables, func(i, j int) bool {
		return tables[i].Namespace+"/"+tables[i].Name < tables[j].Namespace+"/"+tables[j].Name
	})
	if len(tables) > limit {
		last := tables[limit-1]
		out["continuationToken"] = pageToken(scope, last.Namespace+"/"+last.Name)
		tables = tables[:limit]
	}
	results := make([]map[string]any, 0, len(tables))
	for _, table := range tables {
		results = append(results, tableSummary(table, c.Account))
	}
	out["tables"] = results
	return true
}
