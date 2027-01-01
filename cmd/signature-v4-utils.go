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
	"crypto/hmac"
	"encoding/hex"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/minio/pkg/v3/policy"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/hash/sha256"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/logger"
)

// http Header "x-amz-content-sha256" == "UNSIGNED-PAYLOAD" indicates that the
// client did not calculate sha256 of the payload.
const unsignedPayload = "UNSIGNED-PAYLOAD"

// http Header "x-amz-content-sha256" == "STREAMING-UNSIGNED-PAYLOAD-TRAILER" indicates that the
// client did not calculate sha256 of the payload and there is a trailer.
const unsignedPayloadTrailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"

// skipContentSha256Cksum returns true if caller needs to skip
// payload checksum, false if not.
func skipContentSha256Cksum(r *http.Request) bool {
	v, ok := contentSha256Value(r)

	// Skip if no header was set.
	if !ok {
		return true
	}

	// If x-amz-content-sha256 is set and the value is not
	// 'UNSIGNED-PAYLOAD' we should validate the content sha256.
	switch v {
	case unsignedPayload, unsignedPayloadTrailer:
		return true
	case emptySHA256:
		// some broken clients set empty-sha256
		// with > 0 content-length in the body,
		// we should skip such clients and allow
		// blindly such insecure clients only if
		// S3 strict compatibility is disabled.

		// We return true only in situations when
		// deployment has asked MinIO to allow for
		// such broken clients and content-length > 0.
		return r.ContentLength > 0 && !globalServerCtxt.StrictS3Compat
	}
	return false
}

// Returns SHA256 for calculating canonical-request.
func getContentSha256Cksum(r *http.Request, stype serviceType) string {
	if stype == serviceSTS {
		payload, err := io.ReadAll(io.LimitReader(r.Body, stsRequestBodyLimit))
		if err != nil {
			logger.CriticalIf(GlobalContext, err)
		}
		sum256 := sha256.Sum256(payload)
		r.Body = io.NopCloser(bytes.NewReader(payload))
		return hex.EncodeToString(sum256[:])
	}

	// We found 'X-Amz-Content-Sha256' return the captured value.
	if v, ok := contentSha256Value(r); ok {
		return v
	}

	// We couldn't find 'X-Amz-Content-Sha256'. Presigned requests default to
	// 'UNSIGNED-PAYLOAD', signed requests to sha256([]byte("")).
	if isRequestPresignedSignatureV4(r) {
		return unsignedPayload
	}
	return emptySHA256
}

// contentSha256Value returns the single 'X-Amz-Content-Sha256' value SigV4
// signs and verifies: the first query value for a presigned request (falling
// back to the header), the first header value otherwise. Later duplicates are
// neither signed nor checked against the payload, so callers that need the
// request's content hash, such as policy conditions, must use this value.
func contentSha256Value(r *http.Request) (string, bool) {
	var (
		v  []string
		ok bool
	)
	// For a presigned request we look at the query param for sha256.
	if isRequestPresignedSignatureV4(r) {
		v, ok = r.Form[xhttp.AmzContentSha256]
		if !ok {
			v, ok = r.Header[xhttp.AmzContentSha256]
		}
	} else {
		v, ok = r.Header[xhttp.AmzContentSha256]
	}
	if !ok || len(v) == 0 {
		return "", false
	}
	return v[0], true
}

// isValidRegion - verify if incoming region value is valid with configured Region.
func isValidRegion(reqRegion string, confRegion string) bool {
	if confRegion == "" {
		return true
	}
	if confRegion == "US" {
		confRegion = globalMinioDefaultRegion
	}
	// Some older s3 clients set region as "US" instead of
	// globalMinioDefaultRegion, handle it.
	if reqRegion == "US" {
		reqRegion = globalMinioDefaultRegion
	}
	return reqRegion == confRegion
}

// check if the access key is valid and recognized, additionally
// also returns if the access key is owner/admin.
func checkKeyValid(r *http.Request, accessKey string) (auth.Credentials, bool, APIErrorCode) {
	cred := globalActiveCred
	if cred.AccessKey != accessKey {
		if !globalIAMSys.Initialized() {
			// Check if server has initialized, then only proceed
			// to check for IAM users otherwise its okay for clients
			// to retry with 503 errors when server is coming up.
			return auth.Credentials{}, false, ErrIAMNotInitialized
		}

		// Check if the access key is part of users credentials.
		u, ok, err := globalIAMSys.CheckKey(r.Context(), accessKey)
		if err != nil {
			return auth.Credentials{}, false, ErrIAMNotInitialized
		}
		if !ok {
			// Credentials could be valid but disabled - return a different
			// error in such a scenario.
			if u.Credentials.Status == auth.AccountOff {
				return cred, false, ErrAccessKeyDisabled
			}
			return cred, false, ErrInvalidAccessKeyID
		}
		cred = u.Credentials
	}

	claims, s3Err := checkClaimsFromToken(r, cred)
	if s3Err != ErrNone {
		return cred, false, s3Err
	}
	cred.Claims = claims

	owner := cred.AccessKey == globalActiveCred.AccessKey || (cred.ParentUser == globalActiveCred.AccessKey && cred.AccessKey != siteReplicatorSvcAcc)
	if owner && !globalAPIConfig.permitRootAccess() {
		// We disable root access and its service accounts if asked for.
		return cred, owner, ErrAccessKeyDisabled
	}

	if _, ok := claims[policy.SessionPolicyName]; ok {
		owner = false
	}

	return cred, owner, ErrNone
}

// sumHMAC calculate hmac between two input byte array.
func sumHMAC(key []byte, data []byte) []byte {
	hash := hmac.New(sha256.New, key)
	hash.Write(data)
	return hash.Sum(nil)
}

// MinIO extension headers that change what a request writes or deletes, or how
// it is authorized. Like x-amz-* headers they must be covered by the signature,
// otherwise whoever holds a presigned URL could add them to it (#244). Entries
// are lower case.
var (
	mustSignMinIOHeaders = []string{
		xhttp.MinIOForceDelete,
		xhttp.MinIOForceCreate,
	}
	// Signed on uploads only. x-minio-extract selects reading inside an archive,
	// which presigned URLs may do unsigned, but makes an upload store an index.
	mustSignMinIOUploadHeaders = []string{
		xMinIOExtract,
	}
	mustSignMinIOHeaderPrefixes = []string{
		"x-minio-source-",      // replication identity, timestamps and markers
		"x-minio-replication-", // replication state, sealed keys and sizes
		"x-minio-meta-",        // stored as user metadata, see userMetadataKeyPrefixes
	}
)

// isMustSignMinIOHeader reports whether a header received with method, in any
// letter case, is one of the MinIO extension headers that must be signed.
func isMustSignMinIOHeader(method, header string) bool {
	header = strings.ToLower(header)
	isUpload := method == http.MethodPut || method == http.MethodPost
	return slices.Contains(mustSignMinIOHeaders, header) ||
		isUpload && slices.Contains(mustSignMinIOUploadHeaders, header) ||
		slices.ContainsFunc(mustSignMinIOHeaderPrefixes, func(prefix string) bool {
			return strings.HasPrefix(header, prefix)
		})
}

// singleValueSignedHeaders are the x-amz-* headers of which handlers use only the
// first value to authorize a request or to decide what it reads or writes.
// Signatures cover repeated headers as one value joined with ",", so that the
// first one is not the value that was signed (#256). Entries are lower case.
//
// Not listed are headers that are used with all values (x-amz-meta-*,
// x-amz-object-attributes, x-amz-trailer), those that reject repeated values
// themselves (x-amz-storage-class, x-amz-tagging) and those that only select
// what a response contains.
var singleValueSignedHeaders = func() map[string]struct{} {
	names := make(map[string]struct{})
	for _, name := range []string{
		xhttp.AmzDate,
		xhttp.AmzContentSha256,
		xhttp.AmzSecurityToken,
		xhttp.AmzDecodedContentLength,

		xhttp.AmzCopySource,
		xhttp.AmzCopySourceRange,
		xhttp.AmzCopySourceIfMatch,
		xhttp.AmzCopySourceIfNoneMatch,
		xhttp.AmzCopySourceIfModifiedSince,
		xhttp.AmzCopySourceIfUnmodifiedSince,
		xhttp.AmzMetadataDirective,
		xhttp.AmzTagDirective,

		xhttp.AmzObjectLockEnabled,
		xhttp.AmzObjectLockMode,
		xhttp.AmzObjectLockRetainUntilDate,
		xhttp.AmzObjectLockLegalHold,
		xhttp.AmzObjectLockBypassGovernance,
		xhttp.AmzBucketReplicationStatus,

		xhttp.AmzServerSideEncryption,
		xhttp.AmzServerSideEncryptionKmsID,
		xhttp.AmzServerSideEncryptionKmsContext,
		xhttp.AmzServerSideEncryptionCustomerAlgorithm,
		xhttp.AmzServerSideEncryptionCustomerKey,
		xhttp.AmzServerSideEncryptionCustomerKeyMD5,
		xhttp.AmzServerSideEncryptionCopyCustomerAlgorithm,
		xhttp.AmzServerSideEncryptionCopyCustomerKey,
		xhttp.AmzServerSideEncryptionCopyCustomerKeyMD5,

		xhttp.AmzChecksumAlgo,
		xhttp.AmzChecksumType,
		xhttp.AmzChecksumCRC32,
		xhttp.AmzChecksumCRC32C,
		xhttp.AmzChecksumCRC64NVME,
		xhttp.AmzChecksumSHA1,
		xhttp.AmzChecksumSHA256,

		// Metadata that is also read as options of an archive upload.
		xhttp.MinIOSnowballIgnoreDirs,
		xhttp.MinIOSnowballIgnoreErrors,
		xhttp.MinIOSnowballPrefix,
	} {
		names[strings.ToLower(name)] = struct{}{}
	}
	return names
}()

// hasRepeatedSingleValueHeader reports whether a header of
// singleValueSignedHeaders has more than one value, even if they are equal.
func hasRepeatedSingleValueHeader(headers http.Header) bool {
	for name, values := range headers {
		if len(values) < 2 {
			continue
		}
		if _, ok := singleValueSignedHeaders[strings.ToLower(name)]; ok {
			return true
		}
	}
	return false
}

// extractSignedHeaders extract signed headers from Authorization header
func extractSignedHeaders(signedHeaders []string, r *http.Request) (http.Header, APIErrorCode) {
	reqHeaders := r.Header
	reqQueries := r.Form
	// find whether "host" is part of list of signed headers.
	// if not return ErrUnsignedHeaders. "host" is mandatory.
	if !slices.Contains(signedHeaders, "host") {
		return nil, ErrUnsignedHeaders
	}
	// S3 requires every received x-amz-* header to be signed, except the
	// content hash, which is already bound through the canonical payload hash.
	// The same applies to MinIO headers that change the operation.
	// Check names, including empty/multiple values, rather than just walking
	// the client-declared list: an unsigned copy-source can turn PUT into COPY.
	// Query authentication parameters are signed in the canonical query string
	// and are deliberately not treated as received headers here.
	for header, values := range reqHeaders {
		header = strings.ToLower(header)
		if (!strings.HasPrefix(header, "x-amz-") || header == "x-amz-content-sha256") && !isMustSignMinIOHeader(r.Method, header) {
			continue
		}
		// Repeated verification may see our own signature-age scratch header.
		// Exempt only the value generated after successful verification, never
		// an unsigned value supplied by the client.
		if header == "x-amz-signature-age" && len(values) == 1 {
			if age, ok := r.Context().Value(signatureAgeContextKey{}).(string); ok && values[0] == age {
				continue
			}
		}
		if !slices.Contains(signedHeaders, header) {
			return nil, ErrUnsignedHeaders
		}
	}
	if hasRepeatedSingleValueHeader(reqHeaders) {
		return nil, ErrSignatureDoesNotMatch
	}
	extractedSignedHeaders := make(http.Header)
	for _, header := range signedHeaders {
		// `host` will not be found in the headers, can be found in r.Host.
		// but its always necessary that the list of signed headers containing host in it.
		val, ok := reqHeaders[http.CanonicalHeaderKey(header)]
		if !ok {
			// try to set headers from Query String
			val, ok = reqQueries[header]
		}
		if ok {
			extractedSignedHeaders[http.CanonicalHeaderKey(header)] = val
			continue
		}
		switch header {
		case "expect":
			// Golang http server strips off 'Expect' header, if the
			// client sent this as part of signed headers we need to
			// handle otherwise we would see a signature mismatch.
			// `aws-cli` sets this as part of signed headers.
			//
			// According to
			// http://www.w3.org/Protocols/rfc2616/rfc2616-sec14.html#sec14.20
			// Expect header is always of form:
			//
			//   Expect       =  "Expect" ":" 1#expectation
			//   expectation  =  "100-continue" | expectation-extension
			//
			// So it safe to assume that '100-continue' is what would
			// be sent, for the time being keep this work around.
			// Adding a *TODO* to remove this later when Golang server
			// doesn't filter out the 'Expect' header.
			extractedSignedHeaders.Set(header, "100-continue")
		case "host":
			// Go http server removes "host" from Request.Header
			extractedSignedHeaders.Set(header, r.Host)
		case "transfer-encoding":
			// Go http server removes "host" from Request.Header
			extractedSignedHeaders[http.CanonicalHeaderKey(header)] = r.TransferEncoding
		case "content-length":
			// Signature-V4 spec excludes Content-Length from signed headers list for signature calculation.
			// But some clients deviate from this rule. Hence we consider Content-Length for signature
			// calculation to be compatible with such clients.
			extractedSignedHeaders.Set(header, strconv.FormatInt(r.ContentLength, 10))
		default:
			return nil, ErrUnsignedHeaders
		}
	}
	return extractedSignedHeaders, ErrNone
}

// Trim leading and trailing spaces and replace sequential spaces with one space, following Trimall()
// in http://docs.aws.amazon.com/general/latest/gr/sigv4-create-canonical-request.html
func signV4TrimAll(input string) string {
	// Compress adjacent spaces (a space is determined by
	// unicode.IsSpace() internally here) to one space and return
	return strings.Join(strings.Fields(input), " ")
}

// checkMetaHeaders will check if the metadata from header/url is the same with the one from signed headers
func checkMetaHeaders(signedHeadersMap http.Header, r *http.Request) APIErrorCode {
	// check values from http header
	for k, val := range r.Header {
		if stringsHasPrefixFold(k, "X-Amz-Meta-") {
			if signedHeadersMap.Get(k) == val[0] {
				continue
			}
			return ErrUnsignedHeaders
		}
	}

	return ErrNone
}
