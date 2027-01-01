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
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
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

	ret := objectlock.GetObjectRetentionMeta(objInfo.UserDefined)
	if ret.Mode.Valid() && (ret.Mode == objectlock.RetCompliance || ret.Mode == objectlock.RetGovernance) {
		t, err := objectlock.UTCNowNTP()
		if err != nil {
			internalLogIf(ctx, err, logger.WarningKind)
			return true
		}
		if ret.RetainUntilDate.After(t) {
			return true
		}
	}
	return false
}

// errInvalidLockMeta is returned for a version whose lock metadata is
// incomplete or cannot be parsed.
var errInvalidLockMeta = errors.New("invalid retention or legal hold metadata")

// checkLockMeta returns an error if meta has lock settings that
// the parsers would ignore because they are not valid. Removing the retention
// leaves both of its fields empty, which is valid.
func checkLockMeta(meta map[string]string) error {
	for k := range meta {
		for _, key := range []string{objectlock.AmzObjectLockLegalHold, objectlock.AmzObjectLockMode, objectlock.AmzObjectLockRetainUntilDate} {
			// The parsers only know these two forms.
			if strings.EqualFold(k, key) && k != key && k != strings.ToLower(key) {
				return errInvalidLockMeta
			}
		}
	}
	lookup := func(key string) (string, bool) { // same as the parsers
		v, ok := meta[strings.ToLower(key)]
		if !ok {
			v, ok = meta[key]
		}
		return v, ok
	}
	if _, ok := lookup(objectlock.AmzObjectLockLegalHold); ok && !objectlock.GetObjectLegalHoldMeta(meta).Status.Valid() {
		return errInvalidLockMeta
	}
	mode, hasMode := lookup(objectlock.AmzObjectLockMode)
	until, hasUntil := lookup(objectlock.AmzObjectLockRetainUntilDate)
	if hasMode != hasUntil {
		return errInvalidLockMeta
	}
	if mode == "" && until == "" {
		return nil
	}
	if ret := objectlock.GetObjectRetentionMeta(meta); !ret.Mode.Valid() || ret.RetainUntilDate.IsZero() {
		return errInvalidLockMeta
	}
	return nil
}

// expiryTime returns the time for evalRetentionForExpiry. It can take a network
// request, which times out after some seconds.
func expiryTime() (time.Time, error) {
	now, err := objectlock.UTCNowNTP()
	if err != nil {
		err = fmt.Errorf("unable to check the retention without the time: %w", err)
	}
	return now, err
}

// evalRetentionForExpiry returns a function for expiring versions in the
// background, as part of a batch job or by lifecycle rules. It returns
// ObjectLocked for a version under retention or legal hold, and any other error
// if that cannot be determined. Governance retention cannot be bypassed.
//
// The rules are those of enforceRetentionForDeletion, but the time is given by
// getTime. It is called for every version with a retention while the objects are
// locked, and must not send a request each time.
func evalRetentionForExpiry(getTime func() (time.Time, error)) EvalRetentionBypassFn {
	return func(oi ObjectInfo, gerr error) error {
		// An object version waiting for its deletion to be replicated is
		// presented as a delete marker, but has data and its protection.
		// Only object versions are erasure coded.
		if !oi.DeleteMarker || oi.DataBlocks > 0 {
			locked := objectlock.GetObjectLegalHoldMeta(oi.UserDefined).Status == objectlock.LegalHoldOn
			var timeErr error
			if ret := objectlock.GetObjectRetentionMeta(oi.UserDefined); !locked && ret.Mode.Valid() {
				var now time.Time
				now, timeErr = getTime()
				locked = timeErr == nil && ret.RetainUntilDate.After(now)
			}
			if locked {
				return ObjectLocked{Bucket: oi.Bucket, Object: oi.Name, VersionID: oi.VersionID}
			}
			if err := checkLockMeta(oi.UserDefined); err != nil {
				return err
			}
			if timeErr != nil {
				return timeErr
			}
		}
		if isErrMethodNotAllowed(gerr) && (oi.DeleteMarker || !oi.VersionPurgeStatus.Empty()) {
			return nil
		}
		return gerr
	}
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

	ret := objectlock.GetObjectRetentionMeta(oi.UserDefined)
	if ret.Mode.Valid() {
		switch ret.Mode {
		case objectlock.RetCompliance:
			// In compliance mode, a protected object version can't be overwritten
			// or deleted by any user, including the root user in your AWS account.
			// When an object is locked in compliance mode, its retention mode can't
			// be changed, and its retention period can't be shortened. Compliance mode
			// ensures that an object version can't be overwritten or deleted for the
			// duration of the retention period.
			t, err := objectlock.UTCNowNTP()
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
				t, err := objectlock.UTCNowNTP()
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

// remainingRetentionDays returns the s3:object-lock-remaining-retention-days value for a
// retention that is applied at now: the days left, rounded up, or 0 if the retention is
// removed (zero date) or has expired. The date is used with the precision it is stored with
// (milliseconds), like the s3:object-lock-retain-until-date value.
func remainingRetentionDays(retainUntil, now time.Time) int {
	const day = 24 * 60 * 60
	retainUntil = retainUntil.Truncate(time.Millisecond)
	if !retainUntil.After(now) {
		return 0
	}
	// Do not use a time.Duration: it saturates after about 292 years.
	seconds := retainUntil.Unix() - now.Unix()
	nanoseconds := retainUntil.Nanosecond() - now.Nanosecond()
	if nanoseconds < 0 {
		seconds--
		nanoseconds += int(time.Second)
	}
	days := seconds / day
	if seconds%day > 0 || nanoseconds > 0 {
		days++
	}
	return int(days)
}

// enforceRetentionBypassForPut enforces whether the retention of an existing object can be
// replaced with objRetention. Every change requires s3:PutObjectRetention.
// An active "Governance" retention can be extended with that permission alone. Removing or
// shortening it, or changing its mode, additionally requires the governance bypass header and
// s3:BypassGovernanceRetention, whatever the new mode is.
// An active "Compliance" retention can only be extended. No mode change is permitted.
func enforceRetentionBypassForPut(ctx context.Context, r *http.Request, oi ObjectInfo, objRetention *objectlock.ObjectRetention, cred auth.Credentials, owner bool) error {
	t, err := objectlock.UTCNowNTP()
	if err != nil {
		internalLogIf(ctx, err, logger.WarningKind)
		return ObjectLocked{Bucket: oi.Bucket, Object: oi.Name, VersionID: oi.VersionID}
	}

	// Pass in relative days from current time, to additionally
	// to verify "object-lock-remaining-retention-days" policy if any.
	days := remainingRetentionDays(objRetention.RetainUntilDate.Time, t)

	// Without a retention, or once it has expired, you may change whatever you like.
	var bypassGovernance bool
	ret := objectlock.GetObjectRetentionMeta(oi.UserDefined)
	if ret.Mode.Valid() && !ret.RetainUntilDate.Before(t) {
		// https://docs.aws.amazon.com/AmazonS3/latest/dev/object-lock-overview.html#object-lock-retention-modes
		if objRetention.Mode != ret.Mode || objRetention.RetainUntilDate.Before(ret.RetainUntilDate.Time) {
			if ret.Mode != objectlock.RetGovernance || !objectlock.IsObjectLockGovernanceBypassSet(r.Header) {
				return ObjectLocked{Bucket: oi.Bucket, Object: oi.Name, VersionID: oi.VersionID}
			}
			bypassGovernance = true
		}
	}

	if isPutRetentionAllowed(oi.Bucket, oi.Name, days, objRetention.RetainUntilDate.Time,
		objRetention.Mode, bypassGovernance, r, cred, owner) != ErrNone {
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
		if _, err := objectlock.ParseRetentionDate(date); err != nil {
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
// Both legal hold and retention can be applied independently on an object. Without explicit retention
// headers, the default retention of the bucket is returned.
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

	// marker decides about ordinary writes of folder markers. If nil, they
	// are rejected while the marker is protected.
	marker *folderMarkerWrite

	// replica is set if the write is stored as a replica although neither the
	// request headers nor opts say so.
	replica bool

	// metadataOnly is set by CopyObject after resolving the source version
	// and every option that can turn a self-copy into a content write.
	// Request headers alone must never grant this exception (#178).
	metadataOnly bool

	// complete is set to complete a multipart upload. Its retention was set
	// when it was started.
	complete bool

	// governanceBypass decides whether the caller may bypass GOVERNANCE
	// retention. If nil, the request credentials are checked.
	governanceBypass func() APIErrorCode
}

// folderMarkerWrite is an ordinary write, that is not replication, of a
// directory object (`foo/`). It always replaces the null version. While that is
// protected, the write leaves it as it is: clients create the same folders again
// and again, so an empty write succeeds, but writing content is rejected (#177).
type folderMarkerWrite struct {
	// empty is set if the plaintext is known to be empty.
	empty bool

	// kept is the protected version found by check, or under the lock of the
	// write.
	kept *ObjectInfo

	precond CheckPreconditionFn // of the request
}

// check looks for a protected version. If there is none, it sets a precondition
// in opts that looks again under the lock of the write. A nil m rejects every
// write. An error means that it is not known whether the marker is protected.
func (m *folderMarkerWrite) check(ctx context.Context, bucket, object string, getObjectInfoFn GetObjectInfoFn, opts *ObjectOptions) error {
	oi, err := getObjectInfoFn(ctx, bucket, object, ObjectOptions{
		VersionID:        nullVersionID,
		Versioned:        opts.Versioned,
		VersionSuspended: opts.VersionSuspended,
	})
	switch {
	case err == nil && enforceRetentionForDeletion(ctx, oi):
		if m == nil || !m.empty {
			return ObjectLocked{Bucket: bucket, Object: object, VersionID: nullVersionID}
		}
		m.kept, m.precond = &oi, opts.CheckPrecondFn
		return nil
	case err != nil && oi.DeleteMarker && isErrMethodNotAllowed(err):
		// Nothing to protect. The object layer cannot evaluate preconditions
		// for a delete marker.
		return nil
	case err != nil && !isErrObjectNotFound(err) && !isErrVersionNotFound(err):
		return err
	}
	if m != nil {
		m.precond = opts.CheckPrecondFn
		opts.CheckPrecondFn = func(oi ObjectInfo) bool {
			if enforceRetentionForDeletion(ctx, oi) {
				m.kept = &oi
				return true
			}
			return m.precond != nil && m.precond(oi)
		}
	}
	return nil
}

// put calls write, unless there is a protected version. In that case, kept is
// set and oi is the unchanged version, or an error is returned. content is the
// body of the request, if any. It is read to verify its size, digests and
// signatures, like a write does.
func (m *folderMarkerWrite) put(content io.Reader, write func() (ObjectInfo, error)) (oi ObjectInfo, kept bool, err error) {
	if m.kept == nil {
		if oi, err = write(); m.kept == nil {
			return oi, false, err
		}
	}
	if !m.empty {
		return ObjectInfo{}, false, ObjectLocked{Bucket: m.kept.Bucket, Object: m.kept.Name, VersionID: nullVersionID}
	}
	if m.precond != nil && m.precond(*m.kept) {
		return ObjectInfo{}, false, PreConditionFailed{}
	}
	if content != nil {
		if _, err = io.Copy(io.Discard, content); err != nil {
			return ObjectInfo{}, false, err
		}
	}
	oi = *m.kept
	// The writer may not be allowed to read the marker. The checksum would also
	// not be that of the request.
	oi.Checksum = nil
	return oi, true, nil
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

	opts := write.opts
	if opts == nil {
		reqOpts, err := getOpts(ctx, rq, bucket, object)
		if err != nil {
			return mode, retainDate, legalHold, toAPIErrorCode(ctx, err)
		}
		reqOpts.VersionID = putVersionID(object, reqOpts.VersionID)
		opts = &reqOpts
	}

	// Only authorized replicas may inherit retention from the source instead of
	// the bucket default, regardless of which write handler called this guard.
	replica := rq.Header.Get(xhttp.AmzBucketReplicationStatus) == replication.Replica.String() &&
		isPutActionAllowed(ctx, getRequestAuthType(rq), bucket, object, rq, policy.ReplicateObjectAction) == ErrNone

	versionID := opts.VersionID
	if isDirObject(object) && versionID == nullVersionID && !replica && !write.replica && !opts.ReplicationRequest {
		// Only replication can name a version, so this is the null version
		// implied for a directory object. Unlike for other versions, there is
		// no governance bypass. The checks below apply to the request even if
		// the marker is kept.
		if err := write.marker.check(ctx, bucket, object, getObjectInfoFn, opts); err != nil {
			return mode, retainDate, legalHold, toAPIErrorCode(ctx, err)
		}
		versionID = ""
	}
	if versionID != "" && (!replica || !write.metadataOnly) {
		if objInfo, err := getObjectInfoFn(ctx, bucket, object, ObjectOptions{
			VersionID:        versionID,
			Versioned:        opts.Versioned,
			VersionSuspended: opts.VersionSuspended,
		}); err == nil {
			r := objectlock.GetObjectRetentionMeta(objInfo.UserDefined)
			t, err := objectlock.UTCNowNTP()
			if err != nil {
				internalLogIf(ctx, err, logger.WarningKind)
				return mode, retainDate, legalHold, ErrObjectLocked
			}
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
			mode = r.Mode
			retainDate = r.RetainUntilDate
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
	if replica || write.complete { // replica inherits retention metadata only from source
		return "", objectlock.RetentionDate{}, legalHold, ErrNone
	}
	if retentionCfg.Mode.Valid() {
		// The bucket has a default retention. It applies whether or not the
		// request sets a legal hold (#198).
		if retentionPermErr != ErrNone {
			return mode, retainDate, legalHold, retentionPermErr
		}
		if retentionCfg.Validity <= 0 {
			// Get could not determine the period without a trusted time.
			return mode, retainDate, legalHold, ErrObjectLocked
		}

		t, err := objectlock.UTCNowNTP()
		if err != nil {
			internalLogIf(ctx, err, logger.WarningKind)
			return mode, retainDate, legalHold, ErrObjectLocked
		}
		return retentionCfg.Mode, objectlock.RetentionDate{Time: t.Add(retentionCfg.Validity)}, legalHold, ErrNone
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
