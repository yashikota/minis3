package backend

import (
	"errors"
	"strings"
	"testing"
)

func TestIAMUserCRUD(t *testing.T) {
	t.Parallel()
	b := New()

	t.Run("create user", func(t *testing.T) {
		user, err := b.CreateIAMUser("alice", "/test/")
		if err != nil {
			t.Fatalf("CreateIAMUser failed: %v", err)
		}
		if user.UserName != "alice" {
			t.Fatalf("UserName = %q, want alice", user.UserName)
		}
		if user.Path != "/test/" {
			t.Fatalf("Path = %q, want /test/", user.Path)
		}
		if !strings.HasPrefix(user.UserID, "AID") {
			t.Fatalf("UserID should start with AID, got %q", user.UserID)
		}
		if !strings.Contains(user.Arn, "alice") {
			t.Fatalf("Arn should contain alice, got %q", user.Arn)
		}
	})

	t.Run("create duplicate user", func(t *testing.T) {
		_, err := b.CreateIAMUser("alice", "/test/")
		if !errors.Is(err, ErrIAMUserAlreadyExists) {
			t.Fatalf("expected ErrIAMUserAlreadyExists, got %v", err)
		}
	})

	t.Run("list users", func(t *testing.T) {
		_, _ = b.CreateIAMUser("bob", "/other/")
		users := b.ListIAMUsers("")
		if len(users) != 2 {
			t.Fatalf("expected 2 users, got %d", len(users))
		}

		users = b.ListIAMUsers("/test/")
		if len(users) != 1 || users[0].UserName != "alice" {
			t.Fatalf("expected 1 user alice with /test/ prefix, got %v", users)
		}
	})

	t.Run("delete user", func(t *testing.T) {
		err := b.DeleteIAMUser("alice")
		if err != nil {
			t.Fatalf("DeleteIAMUser failed: %v", err)
		}

		users := b.ListIAMUsers("")
		if len(users) != 1 {
			t.Fatalf("expected 1 user after delete, got %d", len(users))
		}
	})

	t.Run("delete nonexistent user", func(t *testing.T) {
		err := b.DeleteIAMUser("nonexistent")
		if !errors.Is(err, ErrIAMUserNotFound) {
			t.Fatalf("expected ErrIAMUserNotFound, got %v", err)
		}
	})
}

func TestIAMAccessKeyCRUD(t *testing.T) {
	t.Parallel()
	b := New()
	_, _ = b.CreateIAMUser("testuser", "/")

	t.Run("create access key", func(t *testing.T) {
		key, err := b.CreateIAMAccessKey("testuser")
		if err != nil {
			t.Fatalf("CreateIAMAccessKey failed: %v", err)
		}
		if key.UserName != "testuser" {
			t.Fatalf("UserName = %q, want testuser", key.UserName)
		}
		if !strings.HasPrefix(key.AccessKeyId, "AKIA") {
			t.Fatalf("AccessKeyId should start with AKIA, got %q", key.AccessKeyId)
		}
		if key.SecretAccessKey == "" {
			t.Fatal("SecretAccessKey should not be empty")
		}
		if key.Status != "Active" {
			t.Fatalf("Status = %q, want Active", key.Status)
		}
	})

	t.Run("create access key for nonexistent user", func(t *testing.T) {
		_, err := b.CreateIAMAccessKey("nonexistent")
		if !errors.Is(err, ErrIAMUserNotFound) {
			t.Fatalf("expected ErrIAMUserNotFound, got %v", err)
		}
	})

	t.Run("list access keys", func(t *testing.T) {
		keys := b.ListIAMAccessKeys("testuser")
		if len(keys) != 1 {
			t.Fatalf("expected 1 key, got %d", len(keys))
		}
	})

	t.Run("lookup credential", func(t *testing.T) {
		keys := b.ListIAMAccessKeys("testuser")
		secret, ok := b.LookupCredential(keys[0].AccessKeyId)
		if !ok {
			t.Fatal("LookupCredential should find dynamic key")
		}
		if secret != keys[0].SecretAccessKey {
			t.Fatalf("secret mismatch")
		}

		_, ok = b.LookupCredential("nonexistent-key")
		if ok {
			t.Fatal("LookupCredential should not find nonexistent key")
		}
	})

	t.Run("delete access key", func(t *testing.T) {
		keys := b.ListIAMAccessKeys("testuser")
		err := b.DeleteIAMAccessKey("testuser", keys[0].AccessKeyId)
		if err != nil {
			t.Fatalf("DeleteIAMAccessKey failed: %v", err)
		}

		keys = b.ListIAMAccessKeys("testuser")
		if len(keys) != 0 {
			t.Fatalf("expected 0 keys after delete, got %d", len(keys))
		}
	})

	t.Run("delete nonexistent access key", func(t *testing.T) {
		err := b.DeleteIAMAccessKey("testuser", "AKIANOTEXIST")
		if !errors.Is(err, ErrIAMAccessKeyNotFound) {
			t.Fatalf("expected ErrIAMAccessKeyNotFound, got %v", err)
		}
	})

	t.Run("delete user cleans up keys", func(t *testing.T) {
		_, _ = b.CreateIAMAccessKey("testuser")
		_, _ = b.CreateIAMAccessKey("testuser")
		keys := b.ListIAMAccessKeys("testuser")
		if len(keys) != 2 {
			t.Fatalf("expected 2 keys, got %d", len(keys))
		}

		_ = b.DeleteIAMUser("testuser")

		// Keys should no longer be lookup-able
		for _, k := range keys {
			if _, ok := b.LookupCredential(k.AccessKeyId); ok {
				t.Fatalf("key %q should have been cleaned up", k.AccessKeyId)
			}
		}
	})
}

func TestPutBucketPolicyDenySelfAccess(t *testing.T) {
	t.Parallel()
	b := New()
	_ = b.CreateBucket("test-bucket")

	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::000000000000:root"},"Action":"s3:GetObject","Resource":"*"}]}`

	t.Run("default denySelfAccess is false", func(t *testing.T) {
		_ = b.PutBucketPolicy("test-bucket", policy, false)
		bucket := liveBucket(t, b, "test-bucket")
		if bucket.PolicyDenySelfAccess {
			t.Fatal("PolicyDenySelfAccess should be false")
		}
	})

	t.Run("denySelfAccess set to true", func(t *testing.T) {
		_ = b.PutBucketPolicy("test-bucket", policy, true)
		bucket := liveBucket(t, b, "test-bucket")
		if !bucket.PolicyDenySelfAccess {
			t.Fatal("PolicyDenySelfAccess should be true")
		}
	})

	t.Run("delete policy resets denySelfAccess", func(t *testing.T) {
		_ = b.PutBucketPolicy("test-bucket", policy, true)
		_ = b.DeleteBucketPolicy("test-bucket")
		bucket := liveBucket(t, b, "test-bucket")
		if bucket.PolicyDenySelfAccess {
			t.Fatal("PolicyDenySelfAccess should be false after delete")
		}
	})
}

func TestIAMUserPolicyCRUD(t *testing.T) {
	t.Parallel()
	b := New()
	if _, err := b.CreateIAMUser("poluser", "/"); err != nil {
		t.Fatalf("CreateIAMUser failed: %v", err)
	}
	doc := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`

	t.Run("put and get round trip", func(t *testing.T) {
		if err := b.PutIAMUserPolicy("poluser", "p1", doc); err != nil {
			t.Fatalf("PutIAMUserPolicy failed: %v", err)
		}
		got, err := b.GetIAMUserPolicy("poluser", "p1")
		if err != nil {
			t.Fatalf("GetIAMUserPolicy failed: %v", err)
		}
		if got != doc {
			t.Fatalf("GetIAMUserPolicy = %q, want %q", got, doc)
		}
	})

	t.Run("overwrite existing", func(t *testing.T) {
		doc2 := `{"Version":"2012-10-17","Statement":[]}`
		if err := b.PutIAMUserPolicy("poluser", "p1", doc2); err != nil {
			t.Fatalf("PutIAMUserPolicy overwrite failed: %v", err)
		}
		got, err := b.GetIAMUserPolicy("poluser", "p1")
		if err != nil {
			t.Fatalf("GetIAMUserPolicy failed: %v", err)
		}
		if got != doc2 {
			t.Fatalf("GetIAMUserPolicy = %q, want overwritten %q", got, doc2)
		}
	})

	t.Run("list names sorted", func(t *testing.T) {
		if err := b.PutIAMUserPolicy("poluser", "b-policy", doc); err != nil {
			t.Fatalf("PutIAMUserPolicy failed: %v", err)
		}
		if err := b.PutIAMUserPolicy("poluser", "a-policy", doc); err != nil {
			t.Fatalf("PutIAMUserPolicy failed: %v", err)
		}
		names, err := b.ListIAMUserPolicies("poluser")
		if err != nil {
			t.Fatalf("ListIAMUserPolicies failed: %v", err)
		}
		if len(names) != 3 || names[0] != "a-policy" || names[1] != "b-policy" || names[2] != "p1" {
			t.Fatalf("ListIAMUserPolicies = %q, want sorted [a-policy b-policy p1]", names)
		}
	})

	t.Run("delete removes policy", func(t *testing.T) {
		if err := b.DeleteIAMUserPolicy("poluser", "p1"); err != nil {
			t.Fatalf("DeleteIAMUserPolicy failed: %v", err)
		}
		if _, err := b.GetIAMUserPolicy("poluser", "p1"); !errors.Is(err, ErrIAMPolicyNotFound) {
			t.Fatalf("expected ErrIAMPolicyNotFound, got %v", err)
		}
		if err := b.DeleteIAMUserPolicy("poluser", "p1"); !errors.Is(err, ErrIAMPolicyNotFound) {
			t.Fatalf("expected ErrIAMPolicyNotFound on second delete, got %v", err)
		}
	})

	t.Run("missing user and policy errors", func(t *testing.T) {
		if err := b.PutIAMUserPolicy("ghost", "p", doc); !errors.Is(err, ErrIAMUserNotFound) {
			t.Fatalf("expected ErrIAMUserNotFound, got %v", err)
		}
		if _, err := b.GetIAMUserPolicy("ghost", "p"); !errors.Is(err, ErrIAMUserNotFound) {
			t.Fatalf("expected ErrIAMUserNotFound, got %v", err)
		}
		if _, err := b.GetIAMUserPolicy(
			"poluser",
			"missing",
		); !errors.Is(
			err,
			ErrIAMPolicyNotFound,
		) {
			t.Fatalf("expected ErrIAMPolicyNotFound, got %v", err)
		}
		if err := b.DeleteIAMUserPolicy("ghost", "p"); !errors.Is(err, ErrIAMUserNotFound) {
			t.Fatalf("expected ErrIAMUserNotFound, got %v", err)
		}
		if _, err := b.ListIAMUserPolicies("ghost"); err == nil {
			t.Fatal("expected error for missing user")
		}
	})

	t.Run("delete user cleans policies", func(t *testing.T) {
		if err := b.DeleteIAMUser("poluser"); err != nil {
			t.Fatalf("DeleteIAMUser failed: %v", err)
		}
		if _, err := b.ListIAMUserPolicies("poluser"); !errors.Is(err, ErrIAMUserNotFound) {
			t.Fatalf("expected ErrIAMUserNotFound after user delete, got %v", err)
		}
	})
}

func TestValidateIAMUserPolicyDocument(t *testing.T) {
	t.Parallel()
	valid := []string{
		`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`,
		`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"s3:GetObject","Resource":"*"}]}`,
		`{"Version":"2008-10-17","Statement":[{"Sid":"s1","Effect":"Allow","Action":"*","Resource":"*"}]}`,
	}
	for _, doc := range valid {
		if err := ValidateIAMUserPolicyDocument(doc); err != nil {
			t.Fatalf("ValidateIAMUserPolicyDocument(%s) = %v, want nil", doc, err)
		}
	}
	invalid := []string{
		``,
		`not-json`,
		`{"Version":"2010-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
		`{"Version":"2012-10-17"}`,
		`{"Version":"2012-10-17","Statement":[]}`,
		`{"Version":"2012-10-17","Statement":[{"Sid":"dup","Effect":"Allow","Action":"*","Resource":"*"},{"Sid":"dup","Effect":"Deny","Action":"*","Resource":"*"}]}`,
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Principal":"*"}]}`,
		`{"Version":"2012-10-17","Statement":[{"Effect":"Maybe","Action":"*","Resource":"*"}]}`,
	}
	for _, doc := range invalid {
		if err := ValidateIAMUserPolicyDocument(doc); err == nil {
			t.Fatalf("ValidateIAMUserPolicyDocument(%s) = nil, want error", doc)
		}
	}
}

func TestIsValidIAMPolicyName(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"AllAccessPolicy", "a", "a+b=c,d.e@f-g_h", strings.Repeat("x", 128)} {
		if !IsValidIAMPolicyName(name) {
			t.Fatalf("IsValidIAMPolicyName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", strings.Repeat("x", 129), "has space", "bad/slash", "bad:colon"} {
		if IsValidIAMPolicyName(name) {
			t.Fatalf("IsValidIAMPolicyName(%q) = true, want false", name)
		}
	}
}

func TestIAMKeyStatus(t *testing.T) {
	t.Parallel()
	b := New()
	if _, err := b.CreateIAMUserInAccount(DefaultAccountID, "reader", "/"); err != nil {
		t.Fatal(err)
	}
	k, err := b.CreateIAMAccessKey("reader")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		account, user, status string
		want                  error
		active                bool
	}{
		{"111111111111", "reader", "Inactive", ErrIAMAccessKeyNotFound, true},
		{DefaultAccountID, "other", "Inactive", ErrIAMAccessKeyNotFound, true},
		{DefaultAccountID, "reader", "Disabled", ErrInvalidRequest, true},
		{DefaultAccountID, "reader", "Inactive", nil, false},
		{DefaultAccountID, "reader", "Active", nil, true},
	} {
		if got := b.UpdateIAMAccessKey(
			tc.account,
			tc.user,
			k.AccessKeyId,
			tc.status,
		); got != tc.want {
			t.Fatalf("%+v: %v", tc, got)
		}
		secret, ok := b.LookupCredential(k.AccessKeyId)
		if ok != tc.active || (secret == k.SecretAccessKey) != tc.active {
			t.Fatalf("%+v: credential lookup", tc)
		}
		keys := b.ListIAMAccessKeys("reader")
		if len(keys) != 1 || (keys[0].Status == "Active") != tc.active {
			t.Fatalf("%+v: key list", tc)
		}
	}
}
