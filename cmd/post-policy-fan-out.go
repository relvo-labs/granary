// Copyright (c) 2015-2023 MinIO, Inc.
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
	"bytes"
	"context"
	"maps"
	"net/http"
	"net/textproto"
	"strings"
	"sync"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/relvo-labs/granary/internal/amztime"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/crypto"
	"github.com/relvo-labs/granary/internal/hash"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/kms"
)

type fanOutOptions struct {
	Kind     crypto.Type
	KeyID    string
	Key      []byte
	KmsCtx   kms.Context
	Checksum *hash.Checksum
	MD5Hex   string
}

// fanOutEntryMetadata separates writable metadata from Object Lock inputs. The
// latter must be validated and authorized before any destination is written.
func fanOutEntryMetadata(ctx context.Context, metadata map[string]string) (map[string]string, http.Header, APIErrorCode) {
	headers := make(textproto.MIMEHeader, len(metadata))
	lockHeaders := make(http.Header)
	hasContentType := false
	for key, value := range metadata {
		// Fan-out is not a replication transport. Reject internal state even
		// when a key is one of the SSE replication aliases.
		if stringsHasPrefixFold(key, ReservedMetadataPrefix) ||
			stringsHasPrefixFold(key, "X-Minio-Replication-") ||
			strings.EqualFold(key, xhttp.MinIOSourceReplicationRequest) ||
			strings.EqualFold(key, xhttp.AmzBucketReplicationStatus) {
			return nil, nil, ErrInvalidArgument
		}
		if strings.EqualFold(key, xhttp.ContentType) {
			hasContentType = true
		}
		canonical := http.CanonicalHeaderKey(key)
		switch canonical {
		case xhttp.AmzObjectLockMode, xhttp.AmzObjectLockRetainUntilDate, xhttp.AmzObjectLockLegalHold:
			if _, exists := lockHeaders[canonical]; exists {
				return nil, nil, ErrInvalidArgument
			}
			lockHeaders.Set(canonical, value)
		}
		headers[key] = []string{value}
	}
	filtered, err := extractMetadata(ctx, headers)
	if err != nil {
		return nil, nil, toAPIErrorCode(ctx, err)
	}
	if !hasContentType {
		// Preserve POST fan-out's extension-based content type inference in
		// the object layer instead of extractMetadata's ordinary PUT default.
		delete(filtered, strings.ToLower(xhttp.ContentType))
	}
	// IAM conditions must use the same canonical values that the PUT lock
	// validator will store, including Unicode case folding and date precision.
	if objectlock.IsObjectLockLegalHoldRequested(lockHeaders) {
		hold, err := objectlock.ParseObjectLockLegalHoldHeaders(lockHeaders)
		if err != nil {
			return nil, nil, toAPIErrorCode(ctx, err)
		}
		lockHeaders.Set(xhttp.AmzObjectLockLegalHold, string(hold.Status))
	}
	if objectlock.IsObjectLockRetentionRequested(lockHeaders) {
		mode, date, err := objectlock.ParseObjectLockRetentionHeaders(lockHeaders)
		if err != nil {
			return nil, nil, toAPIErrorCode(ctx, err)
		}
		lockHeaders.Set(xhttp.AmzObjectLockMode, string(mode))
		lockHeaders.Set(xhttp.AmzObjectLockRetainUntilDate, amztime.ISO8601Format(date.UTC()))
	}
	return filtered, lockHeaders, ErrNone
}

// fanOutPutObject takes an input source reader and fans out multiple PUT operations
// based on the incoming fan-out request, a context cancellation by the caller
// would ensure all fan-out operations are canceled.
func fanOutPutObject(ctx context.Context, bucket string, objectAPI ObjectLayer, fanOutEntries []minio.PutObjectFanOutEntry, fanOutBuf []byte, opts fanOutOptions) ([]ObjectInfo, []error) {
	errs := make([]error, len(fanOutEntries))
	objInfos := make([]ObjectInfo, len(fanOutEntries))

	var wg sync.WaitGroup
	for i, req := range fanOutEntries {
		wg.Add(1)
		go func(idx int, req minio.PutObjectFanOutEntry) {
			defer wg.Done()

			objInfos[idx] = ObjectInfo{Name: req.Key}

			hopts := hash.Options{
				Size:       int64(len(fanOutBuf)),
				MD5Hex:     opts.MD5Hex,
				SHA256Hex:  "",
				ActualSize: -1,
				DisableMD5: true,
			}
			hr, err := hash.NewReaderWithOpts(ctx, bytes.NewReader(fanOutBuf), hopts)
			if err != nil {
				errs[idx] = err
				return
			}

			reader := NewPutObjReader(hr)
			defer func() {
				if err := reader.Close(); err != nil {
					errs[idx] = err
				}
				if err := hr.Close(); err != nil {
					errs[idx] = err
				}
			}()

			userDefined := make(map[string]string, len(req.UserMetadata))
			maps.Copy(userDefined, req.UserMetadata)

			tgs, err := tags.NewTags(req.UserTags, true)
			if err != nil {
				errs[idx] = err
				return
			}

			userDefined[xhttp.AmzObjectTagging] = tgs.String()

			if opts.Kind != nil {
				encrd, objectEncryptionKey, err := newEncryptReader(ctx, hr, opts.Kind, opts.KeyID, opts.Key, bucket, req.Key, userDefined, opts.KmsCtx)
				if err != nil {
					errs[idx] = err
					return
				}

				// do not try to verify encrypted content/
				hr, err = hash.NewReader(ctx, encrd, -1, "", "", -1)
				if err != nil {
					errs[idx] = err
					return
				}

				reader, err = reader.WithEncryption(hr, &objectEncryptionKey)
				if err != nil {
					errs[idx] = err
					return
				}
			}

			objInfo, err := objectAPI.PutObject(ctx, bucket, req.Key, reader, ObjectOptions{
				Versioned:        globalBucketVersioningSys.PrefixEnabled(bucket, req.Key),
				VersionSuspended: globalBucketVersioningSys.PrefixSuspended(bucket, req.Key),
				UserDefined:      userDefined,
			})
			if err != nil {
				errs[idx] = err
				return
			}
			objInfos[idx] = objInfo
		}(i, req)
	}
	wg.Wait()

	return objInfos, errs
}
