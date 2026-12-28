package backend

import (
	"encoding/json"
	"errors"
	"slices"
)

var (
	ErrFunctionMissing = errors.New("function not found")
	ErrGrantMissing    = errors.New("statement not found")
	ErrGrantExists     = errors.New("statement already exists")
)

type FunctionGrant struct {
	Sid       string
	Effect    string
	Principal map[string]string
	Action    string
	Resource  string
	Condition map[string]map[string]string `json:",omitempty"`
}

// SetFunctionGrant updates the policy and its revision together under the
// destination lock. Removing a grant does not change any bucket configuration.
func (b *Backend) SetFunctionGrant(arn, sid string, grant *FunctionGrant) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	d := b.destinations[arn]
	if d == nil {
		return ErrFunctionMissing
	}
	var policy struct {
		Version   string
		Id        string
		Statement []FunctionGrant
	}
	policy.Version = "2012-10-17"
	policy.Id = "default"
	if raw := d.attrs["Policy"]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &policy); err != nil {
			return err
		}
	}
	idx := slices.IndexFunc(policy.Statement, func(v FunctionGrant) bool { return v.Sid == sid })
	if grant == nil {
		if idx < 0 {
			return ErrGrantMissing
		}
		policy.Statement = slices.Delete(policy.Statement, idx, idx+1)
	} else {
		if idx >= 0 {
			return ErrGrantExists
		}
		policy.Statement = append(policy.Statement, *grant)
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	if len(policy.Statement) == 0 {
		delete(d.attrs, "Policy")
	} else {
		d.attrs["Policy"] = string(raw)
	}
	d.attrs["PolicyRevision"] = NewUUID()
	return nil
}
