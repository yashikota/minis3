package handler

import (
	"encoding/xml"
	"net/http"
	"sort"

	"github.com/yashikota/minis3/internal/backend"
)

// putACL accepts exactly one of S3's three ACL representations.
func (h *Handler) putACL(w http.ResponseWriter, r *http.Request, bucket, key string) {
	owner := h.bucketOwner(bucket)
	if key != "" {
		owner = h.requesterOwner(r)
	}
	canned := r.Header.Get("x-amz-acl")
	grants, problem := aclFromGrantHeaders(r, owner)
	if canned != "" && (grants != nil || problem != nil) {
		backend.WriteError(
			w,
			400,
			"InvalidRequest",
			"Specifying both Canned ACLs and Header Grants is not allowed",
		)
		return
	}
	if problem != nil {
		backend.WriteError(w, 400, problem.code, problem.message)
		return
	}
	if (canned != "" || grants != nil) && r.ContentLength > 0 {
		backend.WriteError(w, 400, "UnexpectedContent", "This request does not support content")
		return
	}
	var acl *backend.AccessControlPolicy
	switch {
	case canned != "":
		if !backend.IsValidCannedACL(canned) {
			backend.WriteInvalidArgument(w, "x-amz-acl", &canned, "")
			return
		}
		acl = backend.CannedACLToPolicyForOwner(canned, owner, h.bucketOwner(bucket))
	case grants != nil:
		acl = grants
	default:
		defer func() { _ = r.Body.Close() }()
		body, err := h.hooks.readAll(r.Body)
		if err != nil {
			backend.WriteError(w, 400, "InvalidRequest", "Failed to read request body.")
			return
		}
		if !checkContentMD5(w, r, body) {
			return
		}
		acl = decodeACLDocument(body)
		if acl == nil {
			backend.WriteError(w, 400, "MalformedACLError", malformedConfig.Message)
			return
		}
		if e := normalizeAndValidateACL(acl); e != nil {
			backend.WriteError(w, 400, e.code, e.message)
			return
		}
	}
	if config := h.getBucketPublicAccessBlock(
		bucket,
	); config != nil && config.BlockPublicAcls &&
		isPublicACL(acl) {
		action := "s3:PutBucketAcl"
		if key != "" {
			action = "s3:PutObjectAcl"
		}
		h.denyAccess(w, r, action, bucket, key, "because "+blockedPublicACL)
		return
	}
	if enabled, err := h.backend.IsBucketACLEnabled(bucket); err == nil && !enabled {
		h.writePutObjectACLError(w, backend.ErrAccessControlListNotSupported)
		return
	}
	var err error
	if key == "" {
		err = h.hooks.putBucketACL(h, bucket, acl)
	} else {
		err = h.hooks.putObjectACL(h, bucket, key, r.URL.Query().Get("versionId"), acl)
	}
	if err != nil {
		h.writePutObjectACLError(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

const blockedPublicACL = "public ACLs are prevented by the BlockPublicAcls setting in S3 Block Public Access."

// newObjectACL resolves ownership before any object or upload is published.
func (h *Handler) newObjectACL(
	w http.ResponseWriter,
	r *http.Request,
	bucket, key string,
) *backend.AccessControlPolicy {
	owner := h.requesterOwner(r)
	bucketOwner := h.bucketOwner(bucket)
	canned := r.Header.Get("x-amz-acl")
	acl, problem := aclFromGrantHeaders(r, owner)
	b, _ := h.backend.GetBucket(bucket)
	if b != nil && b.ObjectOwnership == backend.ObjectOwnershipBucketOwnerPreferred &&
		canned == string(backend.ACLBucketOwnerFull) {
		owner = bucketOwner
	}
	if problem != nil {
		backend.WriteError(w, 400, problem.code, problem.message)
		return nil
	}
	if canned != "" {
		if acl != nil {
			backend.WriteError(
				w,
				400,
				"InvalidRequest",
				"Specifying both Canned ACLs and Header Grants is not allowed",
			)
			return nil
		}
		if !backend.IsValidCannedACL(canned) {
			backend.WriteInvalidArgument(w, "x-amz-acl", &canned, "")
			return nil
		}
		acl = backend.CannedACLToPolicyForOwner(canned, owner, bucketOwner)
	}
	if b != nil && b.ObjectOwnership == backend.ObjectOwnershipBucketOwnerEnforced {
		sameOwner := owner != nil && bucketOwner != nil && owner.ID == bucketOwner.ID
		ownerOnly := sameOwner &&
			(canned == string(backend.ACLPrivate) || canned == string(backend.ACLBucketOwnerRead))
		if canned == "" && acl != nil && backend.OwnerOnlyBucketACL(acl, bucketOwner.ID) {
			ownerOnly = true
		}
		if acl != nil && canned != string(backend.ACLBucketOwnerFull) && !ownerOnly {
			h.writePutObjectACLError(w, backend.ErrAccessControlListNotSupported)
			return nil
		}
		return backend.NewDefaultACLForOwner(bucketOwner)
	}
	if b != nil && b.PublicAccessBlock != nil && b.PublicAccessBlock.BlockPublicAcls &&
		acl != nil &&
		isPublicACL(acl) {
		if r.Method == http.MethodPost {
			backend.WriteError(w, 403, "AccessDenied", blockedPublicACL)
		} else {
			h.denyAccess(w, r, "s3:PutObject", bucket, key, "because "+blockedPublicACL)
		}
		return nil
	}
	if acl == nil {
		return backend.NewDefaultACLForOwner(owner)
	}
	return acl
}

// The Owner and AccessControlList elements are required even for an empty
// grant list. A missing xsi:type must not be inferred from the grantee's ID.
func decodeACLDocument(body []byte) *backend.AccessControlPolicy {
	var doc struct {
		XMLName           xml.Name `xml:"AccessControlPolicy"`
		Owner             *backend.Owner
		AccessControlList *backend.AccessControlList
	}
	if xml.Unmarshal(body, &doc) != nil || doc.Owner == nil || doc.Owner.ID == "" ||
		doc.AccessControlList == nil {
		return nil
	}
	for _, grant := range doc.AccessControlList.Grants {
		if grant.Grantee == nil {
			return nil
		}
		switch grant.Grantee.Type {
		case "CanonicalUser", "Group", "AmazonCustomerByEmail":
		default:
			return nil
		}
		switch grant.Permission {
		case backend.PermissionFullControl,
			backend.PermissionRead,
			backend.PermissionWrite,
			backend.PermissionReadACP,
			backend.PermissionWriteACP:
		default:
			return nil
		}
	}
	return &backend.AccessControlPolicy{
		Xmlns:             backend.S3Xmlns,
		Owner:             doc.Owner,
		AccessControlList: *doc.AccessControlList,
	}
}

// AWS emits the owner's canonical grant before group grants. RGW uses the
// reverse order. Sort only the detached ACL returned by the backend.
func (h *Handler) aclResponse(
	acl *backend.AccessControlPolicy,
	ignorePublic bool,
) *backend.AccessControlPolicy {
	acl = effectiveACLForResponse(acl, ignorePublic)
	if acl != nil && !h.options.Ceph {
		grants := acl.AccessControlList.Grants
		group := func(i int) bool { return grants[i].Grantee != nil && grants[i].Grantee.URI != "" }
		sort.SliceStable(grants, func(i, j int) bool { return !group(i) && group(j) })
	}
	return acl
}
