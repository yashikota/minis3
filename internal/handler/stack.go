package handler

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/yashikota/minis3/internal/backend"
)

// Support the CloudFormation query operations used to provision local S3
// buckets. Only bucket resources owned by this stack may be changed.
type (
	stackEvent  struct{ LogicalResourceId, ResourceStatus, ResourceStatusReason string }
	bucketStack struct {
		template                        string
		roles                           map[string]backend.IAMRole
		events                          []stackEvent
		StackName, StackId, StackStatus string
		CreationTime                    time.Time
		Outputs                         []stackOutput `xml:"Outputs>member"`
		resources                       map[string]stackBucket
	}
)

type stackBucket struct {
	LogicalResourceId, PhysicalResourceId, ResourceType string
	created                                             time.Time
	retain                                              bool
}
type (
	stackOutput   struct{ OutputKey, OutputValue string }
	stackResponse struct {
		XMLName xml.Name
		Result  struct {
			XMLName   xml.Name
			StackId   string        `xml:",omitempty"`
			Stacks    []bucketStack `xml:"Stacks>member"`
			Resources []stackBucket `xml:"StackResources>member"`
			Events    []stackEvent  `xml:"StackEvents>member"`
			Summaries []bucketStack `xml:"StackSummaries>member"`
			Detail    *stackBucket  `xml:"StackResourceDetail,omitempty"`
		}
	}
)

func (h *Handler) handleBucketStack(w http.ResponseWriter, r *http.Request, action string) {
	region, service := signingScope(r)
	owner := extractAccessKey(r)
	caller := h.backend.PrincipalForAccessKey(owner)
	if service != "cloudformation" || caller.Anonymous ||
		caller.ARN != "arn:aws:iam::"+caller.AccountID+":root" {
		writeIAMError(w, 403, "AccessDenied", "Access denied")
		return
	}
	name := r.Form.Get("StackName")
	scope := "arn:aws:cloudformation:" + region + ":" + caller.AccountID + ":stack/"
	key := scope + name
	h.stackMu.Lock()
	defer h.stackMu.Unlock()
	if h.stacks == nil {
		h.stacks = make(map[string]*bucketStack)
	}
	stack := h.stacks[key]
	if strings.HasPrefix(name, scope) {
		for id, s := range h.stacks {
			if s.StackId == name {
				key, stack = id, s
				break
			}
		}
	}
	var response stackResponse
	response.XMLName.Local = action + "Response"
	response.Result.XMLName.Local = action + "Result"
	switch {
	case action == "CreateStack":
		if stack != nil {
			writeIAMError(w, 400, "AlreadyExistsException", "Stack already exists")
			return
		}
		stack = &bucketStack{
			StackName:    name,
			StackId:      key + "/" + generateRequestId(),
			CreationTime: time.Now().UTC(),
			resources:    map[string]stackBucket{},
		}
		stack.template = r.Form.Get("TemplateBody")
		if err := h.deployStack(r, stack, owner, region, nil); err != nil {
			h.removeStackRoles(stack, caller.AccountID)
			writeIAMError(
				w,
				400,
				"ValidationError",
				"Cannot provision S3 template: "+xmlText(err.Error()),
			)
			return
		}
		stack.StackStatus = "CREATE_COMPLETE"
		h.stacks[key] = stack
		response.Result.StackId = stack.StackId
	case action == "DeleteStack":
		if stack != nil {
			if err := h.removeStack(stack, owner); err != nil {
				stack.StackStatus = "DELETE_FAILED"
			} else {
				h.removeStackRoles(stack, caller.AccountID)
				delete(h.stacks, key)
			}
		}
	case action == "ListStacks":
		for id, st := range h.stacks {
			if strings.HasPrefix(id, scope) {
				response.Result.Summaries = append(response.Result.Summaries, *st)
			}
		}
	case stack == nil:
		writeIAMError(w, 400, "ValidationError", "Stack with id "+xmlText(name)+" does not exist")
		return
	case action == "DescribeStackEvents":
		response.Result.Events = stack.events
	case action == "UpdateStack":
		if r.Form.Get("UsePreviousTemplate") != "true" {
			writeIAMError(w, 400, "ValidationError", "Only parameter updates are supported")
			return
		}
		next := *stack
		next.Outputs = nil
		next.resources = map[string]stackBucket{}
		if err := h.deployStack(r, &next, owner, region, stack); err != nil {
			stack.StackStatus = "UPDATE_ROLLBACK_COMPLETE"
			for id, res := range next.resources {
				if strings.Contains(err.Error(), res.PhysicalResourceId) {
					stack.events = append(
						[]stackEvent{{id, "UPDATE_FAILED", err.Error()}},
						stack.events...)
				}
			}
		} else {
			next.StackStatus = "UPDATE_COMPLETE"
			h.stacks[key] = &next
		}
		response.Result.StackId = stack.StackId
	case action == "DescribeStacks":
		response.Result.Stacks = []bucketStack{*stack}
	case action == "DescribeStackResources":
		for _, res := range stack.resources {
			response.Result.Resources = append(response.Result.Resources, res)
		}
	case action == "DescribeStackResource":
		res, ok := stack.resources[r.Form.Get("LogicalResourceId")]
		if !ok {
			writeIAMError(w, 400, "ValidationError", "Unknown resource")
			return
		}
		response.Result.Detail = &res
	default:
		writeIAMError(w, 400, "InvalidAction", "Unsupported stack operation")
		return
	}
	h.writeIAMResponse(w, response)
}

func xmlText(value string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(value))
	return b.String()
}

func (h *Handler) removeStackRoles(s *bucketStack, account string) {
	for _, role := range s.roles {
		if current, ok := h.backend.GetRole(
			account,
			role.RoleName,
		); ok &&
			current.RoleId == role.RoleId {
			_ = h.backend.DeleteRole(account, role.RoleName)
		}
	}
}

func (h *Handler) removeStack(s *bucketStack, owner string) error {
	for _, res := range s.resources {
		if res.retain {
			continue
		}
		if err := h.backend.DeleteStackBucket(
			res.PhysicalResourceId,
			owner,
			res.created,
		); err != nil {
			return err
		}
	}
	return nil
}

type stackResource struct {
	Type, DeletionPolicy, UpdateReplacePolicy string
	Properties                                map[string]any
}
type stackTemplate struct {
	Parameters map[string]struct{ Default string }
	Resources  map[string]stackResource
	Outputs    map[string]struct{ Value any }
}

type stackRefs map[string]string

func (refs stackRefs) resolve(v any) (any, error) {
	switch x := v.(type) {
	case []any:
		for i, item := range x {
			resolved, err := refs.resolve(item)
			if err != nil {
				return nil, err
			}
			x[i] = resolved
		}
	case map[string]any:
		if key, ok := x["Ref"].(string); ok {
			value, found := refs[key]
			if !found {
				return nil, fmt.Errorf("unknown reference %s", key)
			}
			return value, nil
		}
		if sub, ok := x["Fn::Sub"].(string); ok {
			for k, val := range refs {
				sub = strings.ReplaceAll(sub, "${"+k+"}", val)
			}
			return sub, nil
		}
		if attr, ok := x["Fn::GetAtt"].([]any); ok && len(attr) == 2 && attr[1] == "Arn" {
			id, _ := attr[0].(string)
			if refs[id] == "" {
				return nil, errors.New("unknown bucket")
			}
			if arn := refs[id+".Arn"]; arn != "" {
				return arn, nil
			}
			return "arn:aws:s3:::" + refs[id], nil
		}
		if join, ok := x["Fn::Join"].([]any); ok && len(join) == 2 {
			vals, err := refs.resolve(join[1])
			if err != nil {
				return nil, err
			}
			list, ok := vals.([]any)
			if !ok {
				return nil, errors.New("invalid join")
			}
			var parts []string
			for _, item := range list {
				parts = append(parts, fmt.Sprint(item))
			}
			return strings.Join(parts, fmt.Sprint(join[0])), nil
		}
		for k, item := range x {
			if strings.HasPrefix(k, "Fn::") {
				return nil, fmt.Errorf("unsupported function %s", k)
			}
			resolved, err := refs.resolve(item)
			if err != nil {
				return nil, err
			}
			x[k] = resolved
		}
	}
	return v, nil
}

func (h *Handler) deployStack(
	r *http.Request,
	s *bucketStack,
	owner, region string,
	previous *bucketStack,
) error {
	draft := &Handler{backend: backend.New()}
	existing := map[string]time.Time{}
	var doc stackTemplate
	if parseStackTemplate(s.template, &doc) != nil || len(doc.Resources) == 0 {
		return errors.New("expected a template containing S3 resources")
	}
	refs := stackRefs{
		"AWS::Region":    region,
		"AWS::StackName": s.StackName,
		"AWS::AccountId": h.backend.PrincipalForAccessKey(owner).AccountID,
		"AWS::Partition": "aws",
	}
	for k, p := range doc.Parameters {
		refs[k] = p.Default
	}
	for i := 1; ; i++ {
		prefix := fmt.Sprintf("Parameters.member.%d.Parameter", i)
		k := r.Form.Get(prefix + "Key")
		if k == "" {
			break
		}
		refs[k] = r.Form.Get(prefix + "Value")
	}
	for id, res := range doc.Resources {
		switch res.Type {
		case "AWS::S3::Bucket":
			v, err := refs.resolve(res.Properties["BucketName"])
			if err != nil {
				return err
			}
			refs[id], _ = v.(string)
			if v == nil {
				refs[id] = "stack-" + strings.ToLower(generateRequestId())
				if previous != nil {
					refs[id] = previous.resources[id].PhysicalResourceId
				}
			}
		case "AWS::IAM::Role":
			if r.Form.Get("Capabilities.member.1") != "CAPABILITY_IAM" {
				return errors.New("IAM capability required")
			}
			if s.roles == nil {
				s.roles = map[string]backend.IAMRole{}
			}
			role, ok := s.roles[id]
			if !ok {
				trust, err := refs.resolve(res.Properties["AssumeRolePolicyDocument"])
				if err != nil {
					return err
				}
				raw, err := json.Marshal(trust)
				if err != nil {
					return err
				}
				role, err = h.backend.CreateRole(
					refs["AWS::AccountId"],
					"stack-"+generateRequestId(),
					"/",
					string(raw),
					3600,
				)
				if err != nil {
					return err
				}
				s.roles[id] = role
			}
			refs[id] = role.RoleName
			refs[id+".Arn"] = role.Arn
		case "AWS::S3::BucketPolicy":
		default:
			return fmt.Errorf("unsupported resource %s", res.Type)
		}
	}
	for id, res := range doc.Resources {
		if res.Type != "AWS::S3::Bucket" {
			continue
		}
		if _, err := refs.resolve(res.Properties); err != nil {
			return err
		}
		name := refs[id]
		tags := map[string]string{
			"aws:cloudformation:stack-id":   s.StackId,
			"aws:cloudformation:stack-name": s.StackName,
			"aws:cloudformation:logical-id": id,
		}
		for i := 1; ; i++ {
			prefix := fmt.Sprintf("Tags.member.%d.", i)
			k := r.Form.Get(prefix + "Key")
			if k == "" {
				break
			}
			if !strings.HasPrefix(k, "aws:") {
				tags[k] = r.Form.Get(prefix + "Value")
			}
		}
		if err := draft.backend.CreateGeneralBucket(
			name,
			backend.CreateBucketOptions{Owner: owner, Location: region, Tags: tags},
		); err != nil {
			return err
		}
		bucket, ok := draft.backend.GetBucket(name)
		if !ok {
			return backend.ErrBucketNotFound
		}
		s.resources[id] = stackBucket{
			id,
			name,
			res.Type,
			bucket.CreationDate,
			res.DeletionPolicy == "Retain",
		}
		if previous != nil {
			old := previous.resources[id]
			if old.PhysicalResourceId == name {
				existing[name] = old.created
				s.resources[id] = old
			} else if res.UpdateReplacePolicy != "Retain" {
				return errors.New("replacement requires Retain")
			}
		}
		if err := draft.configureStackBucket(name, res.Properties); err != nil {
			return err
		}
	}
	for _, res := range doc.Resources {
		if res.Type != "AWS::S3::BucketPolicy" {
			continue
		}
		if _, err := refs.resolve(res.Properties); err != nil {
			return err
		}
		name, _ := res.Properties["Bucket"].(string)
		owned := false
		for _, resource := range s.resources {
			if resource.PhysicalResourceId == name {
				owned = true
			}
		}
		if !owned {
			return errors.New("policy target outside stack")
		}
		policy, err := json.Marshal(res.Properties["PolicyDocument"])
		if err != nil {
			return err
		}
		if err := draft.backend.UpdateBucket(
			name,
			func(b *backend.Bucket) { b.Policy = string(policy) },
		); err != nil {
			return err
		}
	}
	for k, out := range doc.Outputs {
		value, err := refs.resolve(out.Value)
		if err != nil {
			return err
		}
		s.Outputs = append(s.Outputs, stackOutput{k, fmt.Sprint(value)})
	}
	drafts := map[string]*backend.Bucket{}
	for _, res := range s.resources {
		drafts[res.PhysicalResourceId], _ = draft.backend.GetBucket(res.PhysicalResourceId)
	}
	return h.backend.PublishStack(owner, drafts, existing)
}

type stackBucketProperties struct {
	Tags                           []backend.Tag
	VersioningConfiguration        struct{ Status string }
	PublicAccessBlockConfiguration *backend.PublicAccessBlockConfiguration
	BucketEncryption               struct {
		ServerSideEncryptionConfiguration []struct {
			ServerSideEncryptionByDefault *backend.ServerSideEncryptionByDefault
			BucketKeyEnabled              bool
		}
	}
	OwnershipControls struct {
		Rules []struct{ ObjectOwnership string }
	}
	WebsiteConfiguration   struct{ IndexDocument, ErrorDocument string }
	LifecycleConfiguration struct {
		Rules []struct {
			ID, Status, Prefix string
			ExpirationInDays   int
			TagFilters         []backend.Tag
			Transitions        []struct {
				StorageClass     string
				TransitionInDays int
			}
			AbortIncompleteMultipartUpload *backend.AbortIncompleteMultipartUpload
			NoncurrentVersionExpiration    *backend.NoncurrentVersionExpiration
		}
	}
}

func (h *Handler) configureStackBucket(name string, props map[string]any) error {
	raw, err := json.Marshal(props)
	if err != nil {
		return err
	}
	var p stackBucketProperties
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	if err := h.backend.UpdateBucket(name, func(b *backend.Bucket) {
		if len(p.OwnershipControls.Rules) > 0 {
			b.ObjectOwnership = p.OwnershipControls.Rules[0].ObjectOwnership
		}
		if p.PublicAccessBlockConfiguration != nil {
			b.PublicAccessBlock = p.PublicAccessBlockConfiguration
		}
		b.VersioningStatus = backend.ParseVersioningStatus(p.VersioningConfiguration.Status)
		for _, rule := range p.BucketEncryption.ServerSideEncryptionConfiguration {
			b.EncryptionConfiguration = &backend.ServerSideEncryptionConfiguration{
				Rules: []backend.ServerSideEncryptionRule{
					{
						ApplyServerSideEncryptionByDefault: rule.ServerSideEncryptionByDefault,
						BucketKeyEnabled:                   rule.BucketKeyEnabled,
					},
				},
			}
		}
		if len(p.Tags) > 0 {
			for _, tag := range p.Tags {
				if !strings.HasPrefix(tag.Key, "aws:") {
					b.Tags[tag.Key] = tag.Value
				}
			}
		}
		if site := p.WebsiteConfiguration; site.IndexDocument != "" {
			b.WebsiteConfiguration = &backend.WebsiteConfiguration{
				IndexDocument: &backend.IndexDocument{Suffix: site.IndexDocument},
			}
			if site.ErrorDocument != "" {
				b.WebsiteConfiguration.ErrorDocument = &backend.ErrorDocument{
					Key: site.ErrorDocument,
				}
			}
		}
		for _, rule := range p.LifecycleConfiguration.Rules {
			if b.LifecycleConfiguration == nil {
				b.LifecycleConfiguration = &backend.LifecycleConfiguration{}
			}
			r := backend.LifecycleRule{
				ID:                             rule.ID,
				Status:                         rule.Status,
				Prefix:                         rule.Prefix,
				AbortIncompleteMultipartUpload: rule.AbortIncompleteMultipartUpload,
				NoncurrentVersionExpiration:    rule.NoncurrentVersionExpiration,
			}
			if r.ID == "" {
				r.ID = generateRequestId()
			}
			if rule.ExpirationInDays > 0 {
				r.Expiration = &backend.LifecycleExpiration{Days: rule.ExpirationInDays}
			}
			if len(rule.TagFilters) > 0 {
				r.Filter = &backend.LifecycleFilter{
					And: &backend.LifecycleFilterAnd{
						PrefixSet: true,
						Prefix:    r.Prefix,
						Tags:      rule.TagFilters,
					},
				}
				r.Prefix = ""
			}
			for _, tr := range rule.Transitions {
				r.Transition = append(
					r.Transition,
					backend.LifecycleTransition{
						StorageClass: tr.StorageClass,
						Days:         tr.TransitionInDays,
						DaysSet:      true,
					},
				)
			}
			b.LifecycleConfiguration.Rules = append(b.LifecycleConfiguration.Rules, r)
		}
	}); err != nil {
		return err
	}
	for property, kind := range map[string]string{"MetricsConfigurations": "metrics", "IntelligentTieringConfigurations": "intelligent-tiering", "AnalyticsConfigurations": "analytics", "InventoryConfigurations": "inventory"} {
		items, _ := props[property].([]any)
		for _, item := range items {
			if err := h.stackConfiguration(name, kind, item); err != nil {
				return err
			}
		}
	}
	return nil
}

func (h *Handler) stackConfiguration(name, kind string, item any) error {
	cfg, ok := item.(map[string]any)
	if !ok {
		return errors.New("invalid configuration")
	}
	filter := map[string]any{}
	if prefix, ok := cfg["Prefix"].(string); ok {
		filter["Prefix"] = []string{prefix}
	}
	tags, _ := cfg["TagFilters"].([]any)
	if len(tags) > 0 {
		filter["Tag"] = tags
	}
	if len(filter) > 1 || len(tags) > 1 {
		filter = map[string]any{"And": filter}
	}
	if len(filter) > 0 {
		cfg["Filter"] = filter
	}
	if status, ok := cfg["Status"].(string); ok {
		cfg["Status"] = []string{status}
	}
	cfg["Tiering"] = cfg["Tierings"]
	if kind == "inventory" {
		cfg["IsEnabled"] = fmt.Sprint(cfg["Enabled"])
		cfg["Schedule"] = map[string]any{"Frequency": cfg["ScheduleFrequency"]}
	}
	dest := cfg
	if sc, ok := cfg["StorageClassAnalysis"].(map[string]any); ok {
		dest, _ = sc["DataExport"].(map[string]any)
	}
	if d, ok := dest["Destination"].(map[string]any); ok {
		d["Bucket"] = d["BucketArn"]
		dest["Destination"] = map[string]any{"S3BucketDestination": d}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	var doc configurationDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if err := doc.validate(kind, doc.ID, false); err != nil {
		return errors.New(err.Message)
	}
	doc.XMLName = xml.Name{
		Space: backend.S3Xmlns,
		Local: map[string]string{"analytics": "AnalyticsConfiguration", "inventory": "InventoryConfiguration", "metrics": "MetricsConfiguration", "intelligent-tiering": "IntelligentTieringConfiguration"}[kind],
	}
	data, err := xml.Marshal(doc)
	if err != nil {
		return err
	}
	return h.backend.SetConfiguration(name, kind, doc.ID, string(data))
}
