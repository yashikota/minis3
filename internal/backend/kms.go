package backend

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// KMSRegistry models metadata and lifecycle only. It never generates or stores key material.
type KMSRegistry struct {
	mu      sync.Mutex
	keys    map[string]KMSKey
	aliases map[string]string
}

type KMSKey struct {
	Policy                                                                                 string `json:"-"`
	AWSAccountId, KeyId, Arn, Description, KeyUsage, KeyState, KeySpec, KeyManager, Origin string
	Enabled                                                                                bool
	CreationDate                                                                           int64
	DeletionDate                                                                           int64 `json:",omitempty"`
}

type KMSSettings struct {
	BucketKeyEnabled        bool
	SSEKMSEncryptionContext string
}

func (k *KMSRegistry) create(scope, description, spec, usage, manager, id string) KMSKey {
	if k.keys == nil {
		k.keys = make(map[string]KMSKey)
		k.aliases = make(map[string]string)
	}
	if spec == "" {
		spec = "SYMMETRIC_DEFAULT"
	}
	if usage == "" {
		usage = "ENCRYPT_DECRYPT"
	}
	if id == "" {
		id = NewUUID()
	}
	arn := scope + "key/" + id
	parts := strings.Split(strings.TrimSuffix(scope, ":"), ":")
	key := KMSKey{
		AWSAccountId: parts[len(parts)-1],
		KeyId:        id,
		Arn:          arn,
		Description:  description,
		KeyState:     "Enabled",
		Enabled:      true,
		KeySpec:      spec,
		KeyUsage:     usage,
		KeyManager:   manager,
		Origin:       "AWS_KMS",
		CreationDate: time.Now().Unix(),
	}
	k.keys[arn] = key
	return key
}

func (k *KMSRegistry) Create(scope, description, spec, usage string) KMSKey {
	return k.CreateWithPolicy(scope, description, spec, usage, "")
}

func (k *KMSRegistry) CreateWithPolicy(scope, description, spec, usage, policy string) KMSKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	key := k.create(scope, description, spec, usage, "CUSTOMER", "")
	key.Policy = policy
	k.keys[key.Arn] = key
	return key
}

func (k *KMSRegistry) SetPolicy(scope, id, policy string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	key, ok := k.lookup(scope, id)
	if !ok {
		return false
	}
	key.Policy = policy
	k.keys[key.Arn] = key
	return true
}

func (key KMSKey) ExplicitDeny(principal *PolicyPrincipal, action string) string {
	if EvaluateBucketPolicy(
		key.Policy,
		PolicyEvalContext{Principal: principal, Action: action, Resource: key.Arn},
	) {
		return fmt.Sprintf(
			"User: %s is not authorized to perform: %s on resource: %s with an explicit deny in a resource-based policy",
			principal.ARN,
			action,
			key.Arn,
		)
	}
	return ""
}

func kmsARN(scope, id string) string {
	if strings.HasPrefix(id, "arn:") {
		return id
	}
	if strings.HasPrefix(id, "alias/") {
		return scope + id
	}
	return scope + "key/" + id
}

func (k *KMSRegistry) lookup(scope, id string) (KMSKey, bool) {
	arn := kmsARN(scope, id)
	if !strings.HasPrefix(arn, scope) {
		return KMSKey{}, false
	}
	if target, ok := k.aliases[arn]; ok {
		arn = target
	} else if arn == scope+"alias/aws/s3" {
		key := k.create(scope, "Default key for Amazon S3", "", "", "AWS", "")
		k.aliases[arn] = key.Arn
		return key, true
	}
	key, ok := k.keys[arn]
	if ok && key.DeletionDate != 0 && key.DeletionDate <= time.Now().Unix() {
		delete(k.keys, arn)
		return KMSKey{}, false
	}
	return key, ok
}

func (k *KMSRegistry) Resolve(scope, id string) (KMSKey, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.lookup(scope, id)
}

func (k *KMSRegistry) Alias(scope, name, target string, remove bool) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !strings.HasPrefix(name, "alias/") || strings.HasPrefix(name, "alias/aws/") {
		return "ValidationException"
	}
	arn := scope + name
	_, exists := k.aliases[arn]
	if remove {
		if !exists {
			return "NotFoundException"
		}
		delete(k.aliases, arn)
		return ""
	}
	if exists {
		return "AlreadyExistsException"
	}
	key, ok := k.lookup(scope, target)
	if !ok {
		return "NotFoundException"
	}
	k.aliases[arn] = key.Arn
	return ""
}

func (k *KMSRegistry) Transition(scope, id, op string, days int) (KMSKey, string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	key, ok := k.lookup(scope, id)
	if !ok {
		return key, "NotFoundException"
	}
	if key.KeyManager == "AWS" ||
		(key.KeyState == "PendingDeletion") != (op == "CancelKeyDeletion") {
		return key, "KMSInvalidStateException"
	}
	switch op {
	case "EnableKey":
		key.KeyState = "Enabled"
	case "DisableKey", "CancelKeyDeletion":
		key.KeyState = "Disabled"
		key.DeletionDate = 0
	case "ScheduleKeyDeletion":
		if days < 7 || days > 30 {
			return key, "ValidationException"
		}
		key.KeyState = "PendingDeletion"
		key.DeletionDate = time.Now().AddDate(0, 0, days).Unix()
	default:
		return key, "UnknownOperationException"
	}
	key.Enabled = key.KeyState == "Enabled"
	k.keys[key.Arn] = key
	return key, ""
}

// RegisterKey provisions a stable customer key identity for local clients.
// Re-registering a key preserves its policy and state.
func (k *KMSRegistry) RegisterKey(scope, id string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.keys[scope+"key/"+id]; !ok {
		k.create(scope, "", "", "", "CUSTOMER", id)
	}
}
