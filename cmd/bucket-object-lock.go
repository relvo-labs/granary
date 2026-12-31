// Copyright (c) 2015-2021 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"context"
	"errors"
	"maps"
	"math"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/minio/pkg/v3/policy"
	"github.com/relvo-labs/granary/internal/amztime"
	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/logger"
)

// BucketObjectLockSys - map of bucket and retention configuration.
type BucketObjectLockSys struct{}

// Get - Get retention configuration.
func (sys *BucketObjectLockSys) Get(bucketName string) (r objectlock.Retention, err error) {
	config, _, err := globalBucketMetadataSys.GetObjectLockConfig(bucketName)
	if err != nil {
		if errors.Is(err, BucketObjectLockConfigNotFound{Bucket: bucketName}) {
			return r, nil
		}
		if errors.Is(err, errInvalidArgument) {
			return r, err
		}
		return r, err
	}
	return config.ToRetention(), nil
}

// retentions returns the retentions of a version that must all allow a change, see
// applyLockState. The first one is what the version is said to have, if any.
func (o ObjectInfo) retentions() []objectlock.ObjectRetention {
	rets := []objectlock.ObjectRetention{objectlock.GetObjectRetentionMeta(o.UserDefined)}
	if o.otherRetention != nil {
		rets = append(rets, objectlock.GetObjectRetentionMeta(o.otherRetention))
	}
	return rets
}

// enforceRetentionForDeletion checks if it is appropriate to remove an
// object according to locking configuration when this is lifecycle/ bucket quota asking.
func enforceRetentionForDeletion(ctx context.Context, objInfo ObjectInfo) (locked bool) {
	if objInfo.DeleteMarker {
		return false
	}

	lhold := objectlock.GetObjectLegalHoldMeta(objInfo.UserDefined)
	if lhold.Status.Valid() && lhold.Status == objectlock.LegalHoldOn {
		return true
	}

	now := sync.OnceValues(objectlock.UTCNowNTP)
	for _, ret := range objInfo.retentions() {
		if ret.Mode.Valid() && (ret.Mode == objectlock.RetCompliance || ret.Mode == objectlock.RetGovernance) {
			t, err := now()
			if err != nil {
				internalLogIf(ctx, err, logger.WarningKind)
				return true
			}
			if ret.RetainUntilDate.After(t) {
				return true
			}
		}
	}
	return false
}

// enforceRetentionBypassForDelete enforces whether an existing object under governance can be deleted
// with governance bypass headers set in the request.
// Objects under site wide WORM can never be overwritten.
// For objects in "Governance" mode, overwrite is allowed if a) object retention date is past OR
// governance bypass headers are set and user has governance bypass permissions.
// Objects in "Compliance" mode can be overwritten only if retention date is past.
func enforceRetentionBypassForDelete(ctx context.Context, r *http.Request, bucket string, object ObjectToDelete, oi ObjectInfo, gerr error) error {
	if gerr != nil { // error from GetObjectInfo
		if _, ok := gerr.(MethodNotAllowed); ok {
			// This happens usually for a delete marker
			if oi.DeleteMarker || !oi.VersionPurgeStatus.Empty() {
				// Delete marker should be present and valid.
				return nil
			}
		}
		if isErrObjectNotFound(gerr) || isErrVersionNotFound(gerr) {
			return nil
		}
		return gerr
	}

	lhold := objectlock.GetObjectLegalHoldMeta(oi.UserDefined)
	if lhold.Status.Valid() && lhold.Status == objectlock.LegalHoldOn {
		return ObjectLocked{}
	}

	now := sync.OnceValues(objectlock.UTCNowNTP)
	for _, ret := range oi.retentions() {
		if err := enforceRetentionBypassForDeleteMode(ctx, r, bucket, object, ret, now); err != nil {
			return err
		}
	}
	return nil
}

func enforceRetentionBypassForDeleteMode(ctx context.Context, r *http.Request, bucket string, object ObjectToDelete, ret objectlock.ObjectRetention, now func() (time.Time, error)) error {
	if ret.Mode.Valid() {
		switch ret.Mode {
		case objectlock.RetCompliance:
			// In compliance mode, a protected object version can't be overwritten
			// or deleted by any user, including the root user in your AWS account.
			// When an object is locked in compliance mode, its retention mode can't
			// be changed, and its retention period can't be shortened. Compliance mode
			// ensures that an object version can't be overwritten or deleted for the
			// duration of the retention period.
			t, err := now()
			if err != nil {
				internalLogIf(ctx, err, logger.WarningKind)
				return ObjectLocked{}
			}

			if !ret.RetainUntilDate.Before(t) {
				return ObjectLocked{}
			}
			return nil
		case objectlock.RetGovernance:
			// In governance mode, users can't overwrite or delete an object
			// version or alter its lock settings unless they have special
			// permissions. With governance mode, you protect objects against
			// being deleted by most users, but you can still grant some users
			// permission to alter the retention settings or delete the object
			// if necessary. You can also use governance mode to test retention-period
			// settings before creating a compliance-mode retention period.
			// To override or remove governance-mode retention settings, a
			// user must have the s3:BypassGovernanceRetention permission
			// and must explicitly include x-amz-bypass-governance-retention:true
			// as a request header with any request that requires overriding
			// governance mode.
			//
			byPassSet := objectlock.IsObjectLockGovernanceBypassSet(r.Header)
			if !byPassSet {
				t, err := now()
				if err != nil {
					internalLogIf(ctx, err, logger.WarningKind)
					return ObjectLocked{}
				}

				if !ret.RetainUntilDate.Before(t) {
					return ObjectLocked{}
				}
				return nil
			}
			// https://docs.aws.amazon.com/AmazonS3/latest/dev/object-lock-overview.html#object-lock-retention-modes
			// If you try to delete objects protected by governance mode and have s3:BypassGovernanceRetention, the operation will succeed.
			if checkRequestAuthType(ctx, r, policy.BypassGovernanceRetentionAction, bucket, object.ObjectName) != ErrNone {
				return errAuthentication
			}
		}
	}
	return nil
}

// enforceRetentionBypassForPut enforces whether an existing object under governance can be overwritten
// with governance bypass headers set in the request.
// Objects under site wide WORM cannot be overwritten.
// For objects in "Governance" mode, overwrite is allowed if a) object retention date is past OR
// governance bypass headers are set and user has governance bypass permissions.
// Objects in compliance mode can be overwritten only if retention date is being extended. No mode change is permitted.
func enforceRetentionBypassForPut(ctx context.Context, r *http.Request, oi ObjectInfo, objRetention *objectlock.ObjectRetention, cred auth.Credentials, owner bool) error {
	byPassSet := objectlock.IsObjectLockGovernanceBypassSet(r.Header)

	t, err := objectlock.UTCNowNTP()
	if err != nil {
		internalLogIf(ctx, err, logger.WarningKind)
		return ObjectLocked{Bucket: oi.Bucket, Object: oi.Name, VersionID: oi.VersionID}
	}

	// Pass in relative days from current time, to additionally
	// to verify "object-lock-remaining-retention-days" policy if any.
	days := int(math.Ceil(math.Abs(objRetention.RetainUntilDate.Sub(t).Hours()) / 24))

	for _, ret := range oi.retentions() {
		if err := enforceRetentionBypassForPutMode(r, oi, ret, objRetention, days, t, byPassSet, cred, owner); err != nil {
			return err
		}
	}
	return nil
}

func enforceRetentionBypassForPutMode(r *http.Request, oi ObjectInfo, ret objectlock.ObjectRetention, objRetention *objectlock.ObjectRetention, days int, t time.Time, byPassSet bool, cred auth.Credentials, owner bool) error {
	if ret.Mode.Valid() {
		// Retention has expired you may change whatever you like.
		if ret.RetainUntilDate.Before(t) {
			apiErr := isPutRetentionAllowed(oi.Bucket, oi.Name,
				days, objRetention.RetainUntilDate.Time,
				objRetention.Mode, byPassSet, r, cred,
				owner)
			if apiErr == ErrAccessDenied {
				return errAuthentication
			}
			return nil
		}

		switch ret.Mode {
		case objectlock.RetGovernance:
			govPerm := isPutRetentionAllowed(oi.Bucket, oi.Name, days,
				objRetention.RetainUntilDate.Time, objRetention.Mode,
				byPassSet, r, cred, owner)
			// Governance mode retention period cannot be shortened, if x-amz-bypass-governance is not set.
			if !byPassSet {
				if objRetention.Mode != objectlock.RetGovernance || objRetention.RetainUntilDate.Before(ret.RetainUntilDate.Time) {
					return ObjectLocked{Bucket: oi.Bucket, Object: oi.Name, VersionID: oi.VersionID}
				}
			}
			if govPerm == ErrAccessDenied {
				return errAuthentication
			}
			return nil
		case objectlock.RetCompliance:
			// Compliance retention mode cannot be changed or shortened.
			// https://docs.aws.amazon.com/AmazonS3/latest/dev/object-lock-overview.html#object-lock-retention-modes
			if objRetention.Mode != objectlock.RetCompliance || objRetention.RetainUntilDate.Before(ret.RetainUntilDate.Time) {
				return ObjectLocked{Bucket: oi.Bucket, Object: oi.Name, VersionID: oi.VersionID}
			}
			apiErr := isPutRetentionAllowed(oi.Bucket, oi.Name,
				days, objRetention.RetainUntilDate.Time, objRetention.Mode,
				false, r, cred, owner)
			if apiErr == ErrAccessDenied {
				return errAuthentication
			}
			return nil
		}
		return nil
	} // No pre-existing retention metadata present.

	apiErr := isPutRetentionAllowed(oi.Bucket, oi.Name,
		days, objRetention.RetainUntilDate.Time,
		objRetention.Mode, byPassSet, r, cred, owner)
	if apiErr == ErrAccessDenied {
		return errAuthentication
	}
	return nil
}

// replicaRetentionIncomplete reports whether err only says that one of the
// retention mode and retain-until date headers is missing or empty, while the
// other, if set, is valid. An authorized replica may send such a pair and then
// stores no retention from its headers (upstream #17332). Any value that is
// set but invalid fails the replica like any other write: skipping the error
// would store the replica without the retention the value names (#143).
func replicaRetentionIncomplete(h http.Header, err error) bool {
	if !errors.Is(err, objectlock.ErrObjectLockInvalidHeaders) {
		return false
	}
	if mode := h.Get(xhttp.AmzObjectLockMode); mode != "" && !objectlock.ParseRetMode(mode).Valid() {
		return false
	}
	if date := h.Get(xhttp.AmzObjectLockRetainUntilDate); date != "" {
		if _, err := amztime.ISO8601Parse(date); err != nil {
			return false
		}
	}
	return true
}

// checkPutObjectLockAllowed enforces object retention policy and legal hold policy
// for requests with WORM headers
// See https://docs.aws.amazon.com/AmazonS3/latest/dev/object-lock-managing.html for the spec.
// For non-existing objects with object retention headers set, this method returns ErrNone if bucket has
// locking enabled and user has requisite permissions (s3:PutObjectRetention)
// If object exists on object store and site wide WORM enabled - this method
// returns an error. For objects in "Governance" mode, overwrite is allowed if the retention date has expired.
// For objects in "Compliance" mode, retention date cannot be shortened, and mode cannot be altered.
// For objects with legal hold header set, the s3:PutObjectLegalHold permission is expected to be set
// Both legal hold and retention can be applied independently on an object
func checkPutObjectLockAllowed(ctx context.Context, rq *http.Request, bucket, object string, getObjectInfoFn GetObjectInfoFn, retentionPermErr, legalHoldPermErr APIErrorCode) (objectlock.RetMode, objectlock.RetentionDate, objectlock.ObjectLegalHold, APIErrorCode) {
	return checkObjectLockWriteAllowed(ctx, rq, bucket, object, getObjectInfoFn, retentionPermErr, legalHoldPermErr, objectLockWrite{})
}

// objectLockWrite describes what a request guarded by
// checkObjectLockWriteAllowed is about to write.
type objectLockWrite struct {
	// opts are the options passed to the object layer; their version is the
	// one being replaced. If nil, they are derived from the request, after
	// the check that the bucket has Object Lock enabled.
	opts *ObjectOptions

	// replica is set if the write is stored as a replica although neither the
	// request headers nor opts say so.
	replica bool

	// metadataOnly is set by CopyObject after resolving the source version
	// and every option that can turn a self-copy into a content write.
	// Request headers alone must never grant this exception (#178).
	metadataOnly bool

	// governanceBypass decides whether the caller may bypass GOVERNANCE
	// retention. If nil, the request credentials are checked.
	governanceBypass func() APIErrorCode
}

// checkObjectLockWriteAllowed is checkPutObjectLockAllowed for a write whose
// destination the caller has already resolved. Authorized replication may not
// replace protected content either; it may only update the metadata of the
// same version, subject to replicatedObjectLock.
func checkObjectLockWriteAllowed(ctx context.Context, rq *http.Request, bucket, object string, getObjectInfoFn GetObjectInfoFn, retentionPermErr, legalHoldPermErr APIErrorCode, write objectLockWrite) (objectlock.RetMode, objectlock.RetentionDate, objectlock.ObjectLegalHold, APIErrorCode) {
	var mode objectlock.RetMode
	var retainDate objectlock.RetentionDate
	var legalHold objectlock.ObjectLegalHold

	retentionRequested := objectlock.IsObjectLockRetentionRequested(rq.Header)
	legalHoldRequested := objectlock.IsObjectLockLegalHoldRequested(rq.Header)

	retentionCfg, err := globalBucketObjectLockSys.Get(bucket)
	if err != nil {
		return mode, retainDate, legalHold, ErrInvalidBucketObjectLockConfiguration
	}

	if !retentionCfg.LockEnabled {
		if legalHoldRequested || retentionRequested {
			return mode, retainDate, legalHold, ErrInvalidBucketObjectLockConfiguration
		}

		// If this not a WORM enabled bucket, we should return right here.
		return mode, retainDate, legalHold, ErrNone
	}

	var opts ObjectOptions
	if write.opts != nil {
		opts = *write.opts
	} else {
		if opts, err = getOpts(ctx, rq, bucket, object); err != nil {
			return mode, retainDate, legalHold, toAPIErrorCode(ctx, err)
		}
		opts.VersionID = putVersionID(object, opts.VersionID)
	}

	// Only authorized replicas may inherit retention from the source instead of
	// the bucket default, regardless of which write handler called this guard.
	replica := rq.Header.Get(xhttp.AmzBucketReplicationStatus) == replication.Replica.String() &&
		isPutActionAllowed(ctx, getRequestAuthType(rq), bucket, object, rq, policy.ReplicateObjectAction) == ErrNone

	versionID := opts.VersionID
	if isDirObject(object) && versionID == nullVersionID && !replica && !write.replica && !opts.ReplicationRequest {
		// Only replication can name a version, so this is the null version
		// implied for a directory object. Whether ordinary writes may replace
		// a protected one is tracked in #177.
		versionID = ""
	}
	if versionID != "" && (!replica || !write.metadataOnly) {
		if objInfo, err := getObjectInfoFn(ctx, bucket, object, ObjectOptions{
			VersionID:        versionID,
			Versioned:        opts.Versioned,
			VersionSuspended: opts.VersionSuspended,
		}); err == nil {
			t, err := objectlock.UTCNowNTP()
			if err != nil {
				internalLogIf(ctx, err, logger.WarningKind)
				return mode, retainDate, legalHold, ErrObjectLocked
			}
			rets := objInfo.retentions()
			for _, r := range rets {
				if r.Mode == objectlock.RetCompliance && r.RetainUntilDate.After(t) {
					return mode, retainDate, legalHold, ErrObjectLocked
				}
				if r.Mode == objectlock.RetGovernance && r.RetainUntilDate.After(t) {
					if !objectlock.IsObjectLockGovernanceBypassSet(rq.Header) {
						return mode, retainDate, legalHold, ErrObjectLocked
					}
					governanceBypass := write.governanceBypass
					if governanceBypass == nil {
						governanceBypass = func() APIErrorCode {
							return isPutActionAllowed(ctx, getRequestAuthType(rq), bucket, object, rq, policy.BypassGovernanceRetentionAction)
						}
					}
					if code := governanceBypass(); code != ErrNone {
						return mode, retainDate, legalHold, code
					}
				}
			}
			mode = rets[0].Mode
			retainDate = rets[0].RetainUntilDate
			legalHold = objectlock.GetObjectLegalHoldMeta(objInfo.UserDefined)
			// Disallow overwriting an object on legal hold
			if legalHold.Status == objectlock.LegalHoldOn {
				return mode, retainDate, legalHold, ErrObjectLocked
			}
		}
	}

	if legalHoldRequested {
		var lerr error
		if legalHold, lerr = objectlock.ParseObjectLockLegalHoldHeaders(rq.Header); lerr != nil {
			return mode, retainDate, legalHold, toAPIErrorCode(ctx, lerr)
		}
		if legalHoldPermErr != ErrNone {
			return mode, retainDate, legalHold, legalHoldPermErr
		}
	}

	if retentionRequested {
		legalHold, err := objectlock.ParseObjectLockLegalHoldHeaders(rq.Header)
		if err != nil {
			return mode, retainDate, legalHold, toAPIErrorCode(ctx, err)
		}
		rMode, rDate, err := objectlock.ParseObjectLockRetentionHeaders(rq.Header)
		if err != nil && (!replica || !replicaRetentionIncomplete(rq.Header, err)) {
			return mode, retainDate, legalHold, toAPIErrorCode(ctx, err)
		}
		if retentionPermErr != ErrNone {
			return mode, retainDate, legalHold, retentionPermErr
		}
		return rMode, rDate, legalHold, ErrNone
	}
	if replica { // replica inherits retention metadata only from source
		return "", objectlock.RetentionDate{}, legalHold, ErrNone
	}
	if !retentionRequested && retentionCfg.Validity > 0 {
		if retentionPermErr != ErrNone {
			return mode, retainDate, legalHold, retentionPermErr
		}

		t, err := objectlock.UTCNowNTP()
		if err != nil {
			internalLogIf(ctx, err, logger.WarningKind)
			return mode, retainDate, legalHold, ErrObjectLocked
		}

		if !legalHoldRequested && retentionCfg.LockEnabled {
			// inherit retention from bucket configuration
			return retentionCfg.Mode, objectlock.RetentionDate{Time: t.Add(retentionCfg.Validity)}, legalHold, ErrNone
		}
		return "", objectlock.RetentionDate{}, legalHold, ErrNone
	}
	return mode, retainDate, legalHold, ErrNone
}

// Object Lock metadata of a stored version, including the times at which its
// retention and legal hold were last changed.
var objectLockMetadataKeys = []string{
	strings.ToLower(xhttp.AmzObjectLockMode),
	strings.ToLower(xhttp.AmzObjectLockRetainUntilDate),
	strings.ToLower(xhttp.AmzObjectLockLegalHold),
	ReservedMetadataPrefixLower + ObjectLockRetentionTimestamp,
	ReservedMetadataPrefixLower + ObjectLockLegalHoldTimestamp,
}

// storedObjectLockMetadata returns a copy of the Object Lock metadata in
// metadata, under lowercase keys.
func storedObjectLockMetadata(metadata map[string]string) map[string]string {
	stored := make(map[string]string, len(objectLockMetadataKeys))
	for _, key := range objectLockMetadataKeys {
		if value, ok := caseInsensitiveMap(metadata).Lookup(key); ok {
			stored[key] = value
		}
	}
	return stored
}

// replicatedObjectLock is the Object Lock part of a CopyObject request sent
// by replication.
type replicatedObjectLock struct {
	// Lock requested by the headers, as returned by checkObjectLockWriteAllowed.
	mode      objectlock.RetMode
	date      objectlock.RetentionDate
	legalHold objectlock.ObjectLegalHold

	// Times of the last changes on the source, zero if not sent.
	retentionTime, legalHoldTime time.Time
}

// applyToNewVersion sets the requested lock in the metadata of a version that
// replaces nothing but unprotected content. There is no earlier lock to
// compare timestamps with.
func (l replicatedObjectLock) applyToNewVersion(metadata map[string]string) {
	for _, key := range objectLockMetadataKeys {
		delete(metadata, key)
	}
	if l.mode.Valid() {
		l.setRetention(metadata, objectlock.ObjectRetention{Mode: l.mode, RetainUntilDate: l.date})
	}
	if l.legalHold.Status.Valid() {
		l.setLegalHold(metadata)
	}
}

// applyToStoredVersion merges the requested lock into the metadata of the
// version oi, whose current lock is stored. A retention or legal hold is
// replaced only by an explicit value with a newer source timestamp and is
// otherwise kept as stored, never dropped (#194). A replicated retention
// follows the same rules as PutObjectRetention (#178).
func (l replicatedObjectLock) applyToStoredVersion(ctx context.Context, r *http.Request, oi ObjectInfo, stored, metadata map[string]string) error {
	for _, key := range objectLockMetadataKeys {
		delete(metadata, key)
	}
	maps.Copy(metadata, stored)

	retentionTimeKey := ReservedMetadataPrefixLower + ObjectLockRetentionTimestamp
	legalHoldTimeKey := ReservedMetadataPrefixLower + ObjectLockLegalHoldTimestamp
	// A missing or unreadable time is older than any other.
	storedRetentionTime, _ := time.Parse(time.RFC3339Nano, stored[retentionTimeKey])
	storedLegalHoldTime, _ := time.Parse(time.RFC3339Nano, stored[legalHoldTimeKey])
	storedRetention := objectlock.GetObjectRetentionMeta(stored)
	storedLegalHold := objectlock.GetObjectLegalHoldMeta(stored)

	// Earlier releases recorded the time of a replicated legal hold as that of
	// the retention. The stored time then bounds the legal hold, but says
	// little about the retention.
	misplaced := storedLegalHold.Status.Valid() && storedLegalHoldTime.IsZero() && !storedRetentionTime.IsZero()
	if misplaced {
		storedLegalHoldTime = storedRetentionTime
	}

	if requested, ok := l.requestedRetention(r.Header); ok && !l.retentionTime.IsZero() {
		apply := l.retentionTime.After(storedRetentionTime)
		if !apply && misplaced {
			apply = requested.Mode.Valid() && requested.Mode == storedRetention.Mode &&
				!requested.RetainUntilDate.Before(storedRetention.RetainUntilDate.Time)
		}
		if apply {
			if storedRetention.Mode.Valid() {
				reqInfo := logger.GetReqInfo(ctx)
				oi.UserDefined = stored
				if err := enforceRetentionBypassForPut(ctx, r, oi, &requested, reqInfo.Cred, reqInfo.Owner); err != nil {
					return err
				}
			}
			l.setRetention(metadata, requested)
		}
	}

	if objectlock.IsObjectLockLegalHoldRequested(r.Header) && l.legalHold.Status.Valid() && !l.legalHoldTime.IsZero() {
		switch {
		case l.legalHoldTime.After(storedLegalHoldTime),
			misplaced && l.legalHold.Status == objectlock.LegalHoldOn && storedLegalHold.Status != objectlock.LegalHoldOn:
			l.setLegalHold(metadata)
		case misplaced:
			metadata[legalHoldTimeKey] = stored[retentionTimeKey]
		}
	}
	return nil
}

// requestedRetention returns the retention that the headers explicitly ask
// for. Replication sends both headers empty after the retention was removed
// on the source; a missing or incomplete pair requests nothing.
func (l replicatedObjectLock) requestedRetention(h http.Header) (objectlock.ObjectRetention, bool) {
	if !objectlock.IsObjectLockRetentionRequested(h) {
		return objectlock.ObjectRetention{}, false
	}
	if l.mode.Valid() {
		return objectlock.ObjectRetention{Mode: l.mode, RetainUntilDate: l.date}, true
	}
	_, mode := h[xhttp.AmzObjectLockMode]
	_, date := h[xhttp.AmzObjectLockRetainUntilDate]
	return objectlock.ObjectRetention{}, mode && date &&
		h.Get(xhttp.AmzObjectLockMode) == "" && h.Get(xhttp.AmzObjectLockRetainUntilDate) == ""
}

func (l replicatedObjectLock) setRetention(metadata map[string]string, retention objectlock.ObjectRetention) {
	var date string
	if retention.Mode.Valid() {
		date = amztime.ISO8601Format(retention.RetainUntilDate.UTC())
	}
	metadata[strings.ToLower(xhttp.AmzObjectLockMode)] = string(retention.Mode)
	metadata[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = date
	if !l.retentionTime.IsZero() {
		metadata[ReservedMetadataPrefixLower+ObjectLockRetentionTimestamp] = l.retentionTime.UTC().Format(time.RFC3339Nano)
	}
}

func (l replicatedObjectLock) setLegalHold(metadata map[string]string) {
	metadata[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = string(l.legalHold.Status)
	if !l.legalHoldTime.IsZero() {
		metadata[ReservedMetadataPrefixLower+ObjectLockLegalHoldTimestamp] = l.legalHoldTime.UTC().Format(time.RFC3339Nano)
	}
}

// NewBucketObjectLockSys returns initialized BucketObjectLockSys
func NewBucketObjectLockSys() *BucketObjectLockSys {
	return &BucketObjectLockSys{}
}
