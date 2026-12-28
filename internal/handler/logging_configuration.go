package handler

import (
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/yashikota/minis3/internal/backend"
)

const logDeliveryGroup = "http://acs.amazonaws.com/groups/s3/LogDelivery"

func missingLoggingTarget(w http.ResponseWriter, target string) {
	backend.WriteDetailedError(
		w,
		400,
		backend.ErrorResponse{
			Code:         "InvalidTargetBucketForLogging",
			Message:      "The target bucket for logging does not exist",
			TargetBucket: target,
		},
	)
}

// Configuration checks the destination's identity. Authorization of each
// delivery is checked independently at flush, including later policy changes.
func (h *Handler) validateLoggingDestination(
	w http.ResponseWriter,
	source *backend.Bucket,
	logging *backend.LoggingEnabled,
) bool {
	fail := func(err *configurationError) bool { backend.WriteDetailedError(w, 400, *err); return false }
	if logging.TargetBucket == "" {
		return fail(malformedConfig)
	}
	logging.TargetBucket = h.resolveLoggingTargetBucketName(
		source.OwnerAccessKey,
		logging.TargetBucket,
	)
	if logging.TargetBucket == "" {
		backend.WriteError(w, 400, "InvalidArgument", "Invalid bucket logging configuration.")
		return false
	}
	if format := logging.TargetObjectKeyFormat; format != nil {
		if (format.SimplePrefix == nil) == (format.PartitionedPrefix == nil) {
			return fail(malformedConfig)
		}
		if prefix := format.PartitionedPrefix; prefix != nil &&
			prefix.PartitionDateSource != "DeliveryTime" &&
			prefix.PartitionDateSource != "EventTime" {
			return fail(malformedConfig)
		}
	}
	target, ok := h.backend.GetBucket(logging.TargetBucket)
	if h.options.Ceph {
		return h.configureRGWLogging(w, source, target, logging)
	}
	if !ok || strings.HasSuffix(target.Name, "--x-s3") ||
		bucketRegion(source.Location) != bucketRegion(target.Location) {
		missingLoggingTarget(w, logging.TargetBucket)
		return false
	}
	if sourceAccountIDForLogging(
		source.OwnerAccessKey,
	) != sourceAccountIDForLogging(
		target.OwnerAccessKey,
	) {
		backend.WriteError(
			w,
			400,
			"InvalidTargetBucketForLogging",
			"The owner for the bucket to be logged and the target bucket must be the same.",
		)
		return false
	}
	if grants := logging.TargetGrants; grants != nil {
		if target.ObjectOwnership == backend.ObjectOwnershipBucketOwnerEnforced {
			backend.WriteError(
				w,
				400,
				"AccessControlListNotSupported",
				"Target grants not allowed for bucket owner enforced buckets",
			)
			return false
		}
		for _, grant := range grants.Grants {
			switch grant.Permission {
			case backend.PermissionFullControl,
				backend.PermissionRead,
				backend.PermissionWrite,
				backend.PermissionReadACP,
				backend.PermissionWriteACP:
			default:
				return fail(malformedConfig)
			}
			g := grant.Grantee
			if g == nil {
				return fail(malformedConfig)
			}
			switch g.Type {
			case "CanonicalUser":
				if _, err := hex.DecodeString(g.ID); len(g.ID) != 64 || err != nil {
					backend.WriteError(w, 400, "InvalidArgument", "Invalid id")
					return false
				}
			case "Group":
				switch g.URI {
				case backend.AllUsersURI, backend.AuthenticatedUsersURI, logDeliveryGroup:
				default:
					backend.WriteError(w, 400, "InvalidArgument", "Invalid group uri")
					return false
				}
			default:
				return fail(malformedConfig)
			}
		}
	}
	return true
}

func permitsLogDelivery(target *backend.Bucket) bool {
	if target.ACL == nil || target.ObjectOwnership == backend.ObjectOwnershipBucketOwnerEnforced {
		return false
	}
	for _, grant := range target.ACL.AccessControlList.Grants {
		if grant.Grantee != nil && grant.Grantee.URI == logDeliveryGroup &&
			(grant.Permission == backend.PermissionWrite || grant.Permission == backend.PermissionFullControl) {
			return true
		}
	}
	return false
}

// RGW validates delivery access at setup as well as at delivery and persists
// the defaults for its logging extensions.
func (h *Handler) configureRGWLogging(
	w http.ResponseWriter,
	source, target *backend.Bucket,
	logging *backend.LoggingEnabled,
) bool {
	if target == nil {
		backend.WriteError(w, 404, "NoSuchKey", "The specified key does not exist.")
		return false
	}
	if target.Name == source.Name || target.LoggingConfiguration != nil ||
		target.EncryptionConfiguration != nil ||
		target.RequestPaymentPayer == backend.RequestPayerRequester {
		backend.WriteError(w, 400, "InvalidArgument", "Invalid bucket logging configuration.")
		return false
	}
	switch logging.LoggingType {
	case "":
		logging.LoggingType = backend.BucketLoggingTypeStandard
	case backend.BucketLoggingTypeStandard, backend.BucketLoggingTypeJournal:
	default:
		backend.WriteDetailedError(w, 400, *malformedConfig)
		return false
	}
	if allowed, _ := h.bucketLoggingTargetAllowed(
		source.Name,
		target.Name,
		logging.TargetPrefix,
	); !allowed {
		backend.WriteError(w, 403, "AccessDenied", "Access Denied")
		return false
	}
	if logging.TargetObjectKeyFormat == nil {
		logging.TargetObjectKeyFormat = &backend.TargetObjectKeyFormat{
			SimplePrefix: &backend.SimplePrefix{},
		}
	}
	if logging.ObjectRollTime <= 0 {
		logging.ObjectRollTime = backend.DefaultObjectRollTime
	}
	logging.TargetGrants = nil
	return true
}
