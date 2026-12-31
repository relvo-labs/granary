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
	"encoding/base64"
	"fmt"
	"maps"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strings"
	"sync"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/minio/pkg/v3/env"
	"github.com/relvo-labs/granary/internal/amztime"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/config"
	"github.com/relvo-labs/granary/internal/crypto"
	"github.com/relvo-labs/granary/internal/hash"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/kms"
)

const (
	// postPolicyFanOutList is the form field with the entries to write.
	postPolicyFanOutList = "x-minio-fanout-list"

	// envPostFanOutWithoutPolicy set to "on" accepts fan-out lists that the
	// signed POST policy has no condition for, as earlier releases did (#196).
	envPostFanOutWithoutPolicy = "MINIO_API_POST_FANOUT_WITHOUT_POLICY"

	maxFanOutEntries = 1000

	// maxFanOutEntrySize limits the JSON of one entry, since decoding needs a
	// multiple of its size. It leaves room for the longest key, ten of the
	// longest tags and 2 KiB of metadata, escaped as common encoders do.
	maxFanOutEntrySize = 32 << 10
)

// checkFanOutPolicy checks that the signed POST policy has not expired and that
// it allows the fan-out list. The list is only decoded after that. The handler
// checks the policy as a whole later, together with the other form fields.
func checkFanOutPolicy(encodedPolicy string, lists []string) (APIError, bool) {
	policyBytes, err := base64.StdEncoding.DecodeString(encodedPolicy)
	if err != nil {
		return errorCodes.ToAPIErr(ErrMalformedPOSTRequest), false
	}
	var postPolicyForm PostPolicyForm
	if len(policyBytes) > 0 {
		postPolicyForm, err = parsePostPolicyForm(bytes.NewReader(policyBytes))
		if err != nil {
			apiErr := errorCodes.ToAPIErr(ErrPostPolicyConditionInvalidFormat)
			apiErr.Description = fmt.Sprintf("%s '(%s)'", apiErr.Description, err)
			return apiErr, false
		}
		if !postPolicyForm.Expiration.After(UTCNow()) {
			return errorCodes.ToAPIErrWithErr(ErrAccessDenied, errPostPolicyExpired), false
		}
	}
	if err = checkFanOutListCondition(lists, postPolicyForm); err != nil {
		return errorCodes.ToAPIErrWithErr(ErrAccessDenied, err), false
	}
	return APIError{}, true
}

// checkFanOutListCondition applies the policy to the fan-out list like
// checkPostPolicy does to other form fields. The list can have many MiB, so
// it must not become part of an error.
func checkFanOutListCondition(lists []string, postPolicyForm PostPolicyForm) error {
	found := false
	for _, policy := range postPolicyForm.Conditions.Policies {
		if policy.Key != "$"+postPolicyFanOutList {
			continue
		}
		if len(lists) > 1 {
			return fmt.Errorf("Invalid according to Policy: %s has multiple values", postPolicyFanOutList)
		}
		if !checkPolicyCond(policy.Operator, lists[0], policy.Value) {
			return fmt.Errorf("Invalid according to Policy: Policy Condition failed: [%s, %s]", policy.Operator, policy.Key)
		}
		found = true
	}
	if !found && env.Get(envPostFanOutWithoutPolicy, config.EnableOff) != config.EnableOn {
		return fmt.Errorf("Each form field that you specify in a form must appear in the list of policy conditions. %q not specified in the policy.", postPolicyFanOutList)
	}
	return nil
}

// splitFanOutLists returns the undecoded entries of all lists, without copying
// them. It returns multipart.ErrMessageTooLarge if there are too many or if one
// is too large. Other errors only show when an entry is decoded.
func splitFanOutLists(lists []string) ([]string, error) {
	var entries []string
	for _, list := range lists {
		for {
			// Whitespace between entries doesn't count towards their size.
			list = strings.TrimLeft(list, " \t\r\n")
			// A closing bracket ends the list, as for json.Decoder.More.
			if list == "" || list[0] == '}' || list[0] == ']' {
				break
			}
			if len(entries) >= maxFanOutEntries {
				return nil, multipart.ErrMessageTooLarge
			}
			// The extra byte reveals a larger entry.
			size := fanOutEntrySize(list[:min(len(list), maxFanOutEntrySize+1)])
			if size > maxFanOutEntrySize {
				return nil, multipart.ErrMessageTooLarge
			}
			entries = append(entries, list[:size])
			list = list[size:]
		}
	}
	return entries, nil
}

// fanOutEntrySize returns the size of the JSON value that list starts with, or
// the size of list if the value doesn't end in it. It doesn't validate the value.
func fanOutEntrySize(list string) int {
	if list[0] != '{' && list[0] != '[' {
		// Not an object, so decoding it fails unless it is null.
		if end := strings.IndexAny(list, " \t\r\n{}[]"); end >= 0 {
			return end
		}
		return len(list)
	}
	depth, inString := 0, false
	for i := 0; i < len(list); i++ {
		switch c := list[i]; {
		case inString && c == '\\':
			i++ // the escaped character
		case c == '"':
			inString = !inString
		case inString:
		case c == '{' || c == '[':
			depth++
		case c == '}' || c == ']':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return len(list)
}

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
	// validator will store, including letter case and date precision.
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
