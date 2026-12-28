package backend

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
)

type IAMRole struct {
	Attached                                              map[string]string `xml:"-"`
	Path, RoleName, RoleId, Arn, AssumeRolePolicyDocument string
	CreateDate                                            time.Time
	MaxSessionDuration                                    int
	Policies                                              map[string]string `xml:"-"`
}

type RoleSession struct {
	AccessKeyId, SecretAccessKey, SessionToken string
	Expiration                                 time.Time
	RoleARN, RoleID, Account, SessionName      string
	Tags                                       map[string]string
}

var (
	ErrRoleMissing      = errors.New("role does not exist")
	ErrRoleExists       = errors.New("role already exists")
	ErrRoleConflict     = errors.New("role has inline policies")
	ErrAssumeRoleDenied = errors.New("not authorized to assume role")
)

func roleKey(account, name string) string { return account + ":" + strings.ToLower(name) }

func (b *Backend) CreateRole(account, name, path, trust string, maxDuration int) (IAMRole, error) {
	policy, ok := parseBucketPolicy(trust)
	if !ok || len(policy.Statement) == 0 {
		return IAMRole{}, ErrMalformedPolicyDocument
	}
	for _, s := range policy.Statement {
		if s.Principal == nil || s.NotPrincipal != nil || len(s.Action) == 0 ||
			s.NotAction != nil ||
			s.Resource != nil ||
			s.NotResource != nil ||
			s.Effect != "Allow" && s.Effect != "Deny" ||
			!forEachPrincipalValue(s.Principal, func(_, _ string) bool { return false }) {
			return IAMRole{}, ErrMalformedPolicyDocument
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	key := roleKey(account, name)
	if _, ok := b.iamRoles[key]; ok {
		return IAMRole{}, ErrRoleExists
	}
	role := &IAMRole{
		Path:                     path,
		RoleName:                 name,
		RoleId:                   "AROA" + rand.Text()[:17],
		Arn:                      "arn:aws:iam::" + account + ":role" + path + name,
		CreateDate:               time.Now().UTC(),
		AssumeRolePolicyDocument: trust,
		MaxSessionDuration:       maxDuration,
		Policies:                 make(map[string]string),
	}
	b.iamRoles[key] = role
	return snapshot(*role), nil
}

func (b *Backend) GetRole(account, name string) (IAMRole, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	role, ok := b.iamRoles[roleKey(account, name)]
	if !ok {
		return IAMRole{}, false
	}
	return snapshot(*role), true
}

func (b *Backend) ListRoles(account, prefix string) []IAMRole {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var roles []IAMRole
	for key, role := range b.iamRoles {
		if strings.HasPrefix(key, account+":") && strings.HasPrefix(role.Path, prefix) {
			roles = append(roles, snapshot(*role))
		}
	}
	slices.SortFunc(
		roles,
		func(a, b IAMRole) int { return strings.Compare(a.RoleName, b.RoleName) },
	)
	return roles
}

func (b *Backend) DeleteRole(account, name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := roleKey(account, name)
	role, ok := b.iamRoles[key]
	if !ok {
		return ErrRoleMissing
	}
	if len(role.Policies)+len(role.Attached) != 0 {
		return ErrRoleConflict
	}
	delete(b.iamRoles, key)
	return nil
}

func (b *Backend) SetRolePolicy(account, name, policy string, document *string) error {
	if document != nil {
		p, ok := parseBucketPolicy(*document)
		if !ok || ValidateIAMUserPolicyDocument(*document) != nil {
			return ErrMalformedPolicyDocument
		}

		for _, s := range p.Statement {
			if (len(s.Action) > 0) == (len(s.NotAction) > 0) ||
				(len(s.Resource) > 0) == (len(s.NotResource) > 0) {
				return ErrMalformedPolicyDocument
			}
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	role, ok := b.iamRoles[roleKey(account, name)]
	if !ok {
		return ErrRoleMissing
	}
	if document == nil {
		if _, ok := role.Policies[policy]; !ok {
			return ErrIAMPolicyNotFound
		}
		delete(role.Policies, policy)
	} else {
		role.Policies[policy] = *document
	}
	return nil
}

func (b *Backend) AssumeRole(
	caller *PolicyPrincipal,
	arn, name string,
	seconds int, tags map[string]string,
) (RoleSession, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	role, ok := b.iamRoles[roleKey(caller.AccountID, arn[strings.LastIndexByte(arn, '/')+1:])]
	if !ok || role.Arn != arn || seconds < 900 || seconds > role.MaxSessionDuration ||
		caller.ARN != "arn:aws:iam::"+caller.AccountID+":root" {
		return RoleSession{}, ErrAssumeRoleDenied
	}
	ctx := PolicyEvalContext{
		Principal: caller,
		Action:    "sts:AssumeRole",
		Resource:  arn,
		AccessKey: caller.AccessKey,
	}
	if EvaluateBucketPolicyAccess(role.AssumeRolePolicyDocument, ctx) != PolicyEffectAllow {
		return RoleSession{}, ErrAssumeRoleDenied
	}
	if len(tags) > 0 {
		ctx.Action = "sts:TagSession"
		ctx.ConditionKeys = make(map[string][]string)
		for k, v := range tags {
			ctx.ConditionKeys["aws:requesttag/"+strings.ToLower(k)] = []string{v}
		}
		if EvaluateBucketPolicyAccess(role.AssumeRolePolicyDocument, ctx) != PolicyEffectAllow {
			return RoleSession{}, ErrAssumeRoleDenied
		}
	}
	random := make([]byte, 72)
	_, _ = rand.Read(random)
	now := time.Now().UTC()
	s := RoleSession{
		AccessKeyId:     "ASIA" + base32.StdEncoding.EncodeToString(random[:10]),
		SecretAccessKey: base64.StdEncoding.EncodeToString(random[10:40]),
		SessionToken:    base64.RawURLEncoding.EncodeToString(random[40:]),
		Expiration:      now.Add(time.Duration(seconds) * time.Second),
		RoleARN:         arn,
		RoleID:          role.RoleId,
		Account:         caller.AccountID,
		SessionName:     name,
		Tags:            maps.Clone(tags),
	}
	for id, old := range b.roleSessions {
		if !now.Before(old.Expiration) {
			delete(b.roleSessions, id)
		}
	}
	b.roleSessions[s.AccessKeyId] = s
	s.Tags = maps.Clone(s.Tags)
	return s, nil
}

func (b *Backend) RoleSession(id string) (RoleSession, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	s, ok := b.roleSessions[id]
	s.Tags = maps.Clone(s.Tags)
	return s, ok && time.Now().Before(s.Expiration)
}

func (s RoleSession) AssumedARN() string {
	return "arn:aws:sts::" + s.Account + ":assumed-role/" + s.RoleARN[strings.LastIndexByte(s.RoleARN, '/')+1:] + "/" + s.SessionName
}

func (b *Backend) RoleEffect(s RoleSession, ctx PolicyEvalContext) PolicyEffect {
	b.mu.RLock()
	role := b.iamRoles[roleKey(s.Account, s.RoleARN[strings.LastIndexByte(s.RoleARN, '/')+1:])]
	if role == nil || s.RoleID != role.RoleId || !time.Now().Before(s.Expiration) {
		b.mu.RUnlock()
		return PolicyEffectDeny
	}
	policies := maps.Clone(role.Policies)
	maps.Copy(policies, role.Attached)
	b.mu.RUnlock()
	return rolePolicyEffect(policies, ctx)
}

func rolePolicyEffect(policies map[string]string, ctx PolicyEvalContext) PolicyEffect {
	result := PolicyEffectDefault
	for _, doc := range policies {
		switch EvaluateBucketPolicyAccess(doc, ctx) {
		case PolicyEffectDeny:
			return PolicyEffectDeny
		case PolicyEffectAllow:
			result = PolicyEffectAllow
		}
	}
	return result
}

// UserPolicyEffect distinguishes IAM users with inline policies from local
// static credentials. Permissions are evaluated on the current policy set.
func (b *Backend) UserPolicyEffect(ctx PolicyEvalContext) (PolicyEffect, bool) {
	b.mu.RLock()
	key, ok := b.iamAccessKeys[ctx.AccessKey]
	if !ok {
		b.mu.RUnlock()
		return PolicyEffectDefault, false
	}
	policies := maps.Clone(b.iamUserPolicies[key.UserName])
	b.mu.RUnlock()
	return rolePolicyEffect(policies, ctx), true
}

// SetRoleAttachment keeps managed policies separate from inline policies.
func (b *Backend) SetRoleAttachment(account, name, arn string, attach bool) error {
	const lambdaLogs = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
	if arn != lambdaLogs {
		return ErrIAMPolicyNotFound
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	role := b.iamRoles[roleKey(account, name)]
	if role == nil {
		return ErrRoleMissing
	}
	if !attach {
		if _, found := role.Attached[arn]; !found {
			return ErrIAMPolicyNotFound
		}
		delete(role.Attached, arn)
		return nil
	}
	if role.Attached == nil {
		role.Attached = map[string]string{}
	}
	role.Attached[arn] = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],"Resource":"*"}]}`
	return nil
}
