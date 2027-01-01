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
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	xhttp "github.com/relvo-labs/granary/internal/http"

	"github.com/relvo-labs/granary/internal/auth"
)

// Whitelist resource list that will be used in query string for signature-V2 calculation.
//
// This list should be kept alphabetically sorted, do not hastily edit.
var resourceList = []string{
	"acl",
	"cors",
	"delete",
	"encryption",
	"legal-hold",
	"lifecycle",
	"location",
	"logging",
	"notification",
	"partNumber",
	"policy",
	"requestPayment",
	"response-cache-control",
	"response-content-disposition",
	"response-content-encoding",
	"response-content-language",
	"response-content-type",
	"response-expires",
	"retention",
	"select",
	"select-type",
	"tagging",
	"torrent",
	"uploadId",
	"uploads",
	"versionId",
	"versioning",
	"versions",
	"website",
}

// Subresources that select another write operation but are missing from
// resourceList, so that a V2 signature doesn't cover them.
var unsignedWriteSubresourcesV2 = []string{
	"object-lock",
	"replication",
	"replication-reset",
	"restore",
}

// Signature and API related constants.
const (
	signV2Algorithm = "AWS"
)

// AWS S3 Signature V2 calculation rule is give here:
// http://docs.aws.amazon.com/AmazonS3/latest/dev/RESTAuthentication.html#RESTAuthenticationStringToSign
func doesPolicySignatureV2Match(formValues http.Header) (auth.Credentials, APIErrorCode) {
	accessKey := formValues.Get(xhttp.AmzAccessKeyID)

	r := &http.Request{Header: formValues}
	cred, _, s3Err := checkKeyValid(r, accessKey)
	if s3Err != ErrNone {
		return cred, s3Err
	}
	policy := formValues.Get("Policy")
	signature := formValues.Get(xhttp.AmzSignatureV2)
	if !compareSignatureV2(signature, calculateSignatureV2(policy, cred.SecretKey)) {
		return cred, ErrSignatureDoesNotMatch
	}
	return cred, ErrNone
}

// Escape encodedQuery string into unescaped list of query params, returns error
// if any while unescaping the values.
func unescapeQueries(encodedQuery string) (unescapedQueries []string, err error) {
	for query := range strings.SplitSeq(encodedQuery, "&") {
		var unescapedQuery string
		unescapedQuery, err = url.QueryUnescape(query)
		if err != nil {
			return nil, err
		}
		unescapedQueries = append(unescapedQueries, unescapedQuery)
	}
	return unescapedQueries, nil
}

// Query parameters of a presigned V2 URL.
var presignV2QueryParams = []string{xhttp.AmzAccessKeyID, xhttp.AmzSignatureV2, xhttp.Expires}

// preSignValuesV2 are the authentication parameters of a presigned V2 URL.
type preSignValuesV2 struct {
	accessKey string
	signature string
	expires   string

	query         url.Values // all parameters, as handlers read them
	unescapedRest string     // all others, unescaped as the signature needs them
}

// parsePreSignV2 is the only parser of presigned V2 authentication parameters,
// so that the verified account is also the one used for everything else. Each
// parameter must be present exactly once, under its exact name, and be read the
// same way by the signature and by handlers.
func parsePreSignV2(r *http.Request) (v preSignValuesV2, s3Err APIErrorCode) {
	// r.RequestURI has the raw encoded URI as sent by the client.
	_, encodedQuery, _ := strings.Cut(r.RequestURI, "?")
	unescapedQueries, err := unescapeQueries(encodedQuery)
	if err != nil {
		return v, ErrInvalidQueryParams
	}
	if v.query, err = url.ParseQuery(encodedQuery); err != nil {
		return v, ErrInvalidQueryParams
	}

	var rest []string
	params := make(map[string]string, len(presignV2QueryParams))
	for _, query := range unescapedQueries {
		name, value, ok := strings.Cut(query, "=")
		if !ok {
			return v, ErrInvalidQueryParams
		}
		if !isPresignV2QueryParam(name) {
			rest = append(rest, query)
			continue
		}
		if _, repeated := params[name]; repeated || !slices.Equal(v.query[name], []string{value}) {
			return v, ErrSignatureDoesNotMatch
		}
		params[name] = value
	}
	for _, name := range presignV2QueryParams {
		if params[name] == "" {
			return v, ErrInvalidQueryParams
		}
	}
	if len(params) != len(presignV2QueryParams) { // a name in another letter case
		return v, ErrSignatureDoesNotMatch
	}
	v.accessKey, v.signature, v.expires = params[xhttp.AmzAccessKeyID], params[xhttp.AmzSignatureV2], params[xhttp.Expires]
	v.unescapedRest = strings.Join(rest, "&")
	return v, ErrNone
}

// isPresignV2QueryParam reports whether name is a presigned V2 authentication
// parameter in any letter case.
func isPresignV2QueryParam(name string) bool {
	return slices.ContainsFunc(presignV2QueryParams, func(param string) bool {
		return strings.EqualFold(name, param)
	})
}

// doesPresignV2SignatureMatch - Verify query headers with presigned signature
//   - http://docs.aws.amazon.com/AmazonS3/latest/dev/RESTAuthentication.html#RESTAuthenticationQueryStringAuth
//
// returns ErrNone if matches. S3 errors otherwise.
func doesPresignV2SignatureMatch(r *http.Request) APIErrorCode {
	values, s3Err := parsePreSignV2(r)
	if s3Err != ErrNone {
		return s3Err
	}

	cred, _, s3Err := checkKeyValid(r, values.accessKey)
	if s3Err != ErrNone {
		return s3Err
	}

	// Make sure the request has not expired.
	expiresInt, err := strconv.ParseInt(values.expires, 10, 64)
	if err != nil {
		return ErrMalformedExpires
	}

	// Check if the presigned URL has expired.
	if expiresInt < UTCNow().Unix() {
		return ErrExpiredPresignRequest
	}

	// The V2 string to sign covers no x-minio-* header, so the signer can't have
	// approved one that changes the operation (#244).
	for header := range r.Header {
		if isMustSignMinIOHeader(r.Method, header) {
			return ErrUnsignedHeaders
		}
	}

	if hasAmbiguousHeaderV2(r.Header) {
		return ErrSignatureDoesNotMatch
	}

	if !isPresignV2QuerySigned(r.Method, values.query, values.unescapedRest, r.Header) {
		return ErrSignatureDoesNotMatch
	}

	encodedResource, _, _ := strings.Cut(r.RequestURI, "?")
	encodedResource, err = getResource(encodedResource, r.Host, globalDomainNames)
	if err != nil {
		return ErrInvalidRequest
	}

	expectedSignature := preSignatureV2(cred, r.Method, encodedResource, values.unescapedRest, r.Header, values.expires)
	if !compareSignatureV2(values.signature, expectedSignature) {
		return ErrSignatureDoesNotMatch
	}

	r.Form.Del(xhttp.Expires)

	return ErrNone
}

// isPresignV2QuerySigned reports whether a presigned V2 signature covers what
// handlers read from query (#248). signedQuery is the query the signature is
// calculated from.
//
// V2 signs only the parameters in resourceList, so the signed value must be the
// only one handlers see. Writes must not have unsigned parameters that become
// object metadata or that select another operation. SDKs repeat signed headers
// in the query, which is fine as extractMetadataFromReq uses the headers.
func isPresignV2QuerySigned(method string, query url.Values, signedQuery string, header http.Header) bool {
	signed := queryValuesV2(signedQuery)
	for _, name := range resourceList {
		values, received := query[name]
		value, ok := signed[name]
		if received != ok || received && (len(values) != 1 || values[0] != value) {
			return false
		}
	}
	if method == http.MethodGet || method == http.MethodHead {
		return true
	}
	copies := make(map[string]struct{})
	for name, values := range query {
		if name == xhttp.Expires { // verified by parsePreSignV2
			continue
		}
		if slices.Contains(unsignedWriteSubresourcesV2, name) {
			return false
		}
		if !isMetadataQueryName(name) {
			continue
		}
		canonical := http.CanonicalHeaderKey(name)
		if _, repeated := copies[canonical]; repeated || !isSignedHeaderV2(canonical, values, header) {
			return false
		}
		copies[canonical] = struct{}{}
	}
	return true
}

// isSignedHeaderV2 reports whether values, a query parameter, is the exact value
// of a received header that getStringToSignV2 covers. Both must have one value:
// V2 signs only the first Content-Type and joins repeated x-amz-* headers.
func isSignedHeaderV2(canonicalName string, values []string, header http.Header) bool {
	if canonicalName != xhttp.ContentType && !strings.HasPrefix(canonicalName, "X-Amz-") {
		return false
	}
	received := header[canonicalName]
	return len(values) == 1 && len(received) == 1 && values[0] == received[0]
}

// isMetadataQueryName reports whether extractMetadataFromMime would store the
// query parameter name as object metadata.
func isMetadataQueryName(name string) bool {
	return slices.ContainsFunc(userMetadataKeyPrefixes, func(prefix string) bool {
		return stringsHasPrefixFold(name, prefix)
	}) || slices.ContainsFunc(supportedHeaders, func(header string) bool {
		return http.CanonicalHeaderKey(name) == http.CanonicalHeaderKey(header)
	})
}

// hasAmbiguousHeaderV2 reports whether a repeated header makes the value that
// getStringToSignV2 covers differ from the one that is used (#256). Only the
// first Content-Type is signed, but all are stored. Of Content-MD5 and Date,
// the first value is signed and also the only one used.
func hasAmbiguousHeaderV2(header http.Header) bool {
	return len(header.Values(xhttp.ContentType)) > 1 || hasRepeatedSingleValueHeader(header)
}

// getReqAccessKeyV2 returns the credentials of the account whose signature
// isReqAuthenticatedV2 verifies.
func getReqAccessKeyV2(r *http.Request) (auth.Credentials, bool, APIErrorCode) {
	accessKey, s3Err := parseReqAccessKeyV2(r)
	if s3Err != ErrNone {
		return auth.Credentials{}, false, s3Err
	}
	return checkKeyValid(r, accessKey)
}

// parseReqAccessKeyV2 returns the access key of a V2 request. An Authorization
// header is never combined with, or replaced by, presigned parameters.
func parseReqAccessKeyV2(r *http.Request) (string, APIErrorCode) {
	if !isRequestSignatureV2(r) {
		values, s3Err := parsePreSignV2(r)
		return values.accessKey, s3Err
	}
	for name := range r.Form {
		if strings.EqualFold(name, xhttp.AmzAccessKeyID) || strings.EqualFold(name, xhttp.AmzSignatureV2) {
			return "", ErrInvalidRequest
		}
	}

	// below is V2 Signed Auth header format, splitting on `space` (after the `AWS` string).
	// Authorization = "AWS" + " " + AWSAccessKeyId + ":" + Signature
	authFields := strings.Split(r.Header.Get(xhttp.Authorization), " ")
	if len(authFields) != 2 {
		return "", ErrMissingFields
	}

	// Then will be splitting on ":", this will separate `AWSAccessKeyId` and `Signature` string.
	keySignFields := strings.Split(strings.TrimSpace(authFields[1]), ":")
	if len(keySignFields) != 2 {
		return "", ErrMissingFields
	}

	return keySignFields[0], ErrNone
}

// Authorization = "AWS" + " " + AWSAccessKeyId + ":" + Signature;
// Signature = Base64( HMAC-SHA1( YourSecretKey, UTF-8-Encoding-Of( StringToSign ) ) );
//
// StringToSign = HTTP-Verb + "\n" +
//  	Content-Md5 + "\n" +
//  	Content-Type + "\n" +
//  	Date + "\n" +
//  	CanonicalizedProtocolHeaders +
//  	CanonicalizedResource;
//
// CanonicalizedResource = [ SlashSeparator + Bucket ] +
//  	<HTTP-Request-URI, from the protocol name up to the query string> +
//  	[ subresource, if present. For example "?acl", "?location", "?logging", or "?torrent"];
//
// CanonicalizedProtocolHeaders = <described below>

// doesSignV2Match - Verify authorization header with calculated header in accordance with
//     - http://docs.aws.amazon.com/AmazonS3/latest/dev/auth-request-sig-v2.html
// returns true if matches, false otherwise. if error is not nil then it is always false

func validateV2AuthHeader(r *http.Request) (auth.Credentials, APIErrorCode) {
	var cred auth.Credentials
	v2Auth := r.Header.Get(xhttp.Authorization)
	if v2Auth == "" {
		return cred, ErrAuthHeaderEmpty
	}

	// Verify if the header algorithm is supported or not.
	if !strings.HasPrefix(v2Auth, signV2Algorithm) {
		return cred, ErrSignatureVersionNotSupported
	}

	cred, _, apiErr := getReqAccessKeyV2(r)
	if apiErr != ErrNone {
		return cred, apiErr
	}

	return cred, ErrNone
}

func doesSignV2Match(r *http.Request) APIErrorCode {
	v2Auth := r.Header.Get(xhttp.Authorization)
	cred, apiError := validateV2AuthHeader(r)
	if apiError != ErrNone {
		return apiError
	}

	if hasAmbiguousHeaderV2(r.Header) {
		return ErrSignatureDoesNotMatch
	}

	// r.RequestURI will have raw encoded URI as sent by the client.
	tokens := strings.SplitN(r.RequestURI, "?", 2)
	encodedResource := tokens[0]
	encodedQuery := ""
	if len(tokens) == 2 {
		encodedQuery = tokens[1]
	}

	unescapedQueries, err := unescapeQueries(encodedQuery)
	if err != nil {
		return ErrInvalidQueryParams
	}

	encodedResource, err = getResource(encodedResource, r.Host, globalDomainNames)
	if err != nil {
		return ErrInvalidRequest
	}

	prefix := fmt.Sprintf("%s %s:", signV2Algorithm, cred.AccessKey)
	if !strings.HasPrefix(v2Auth, prefix) {
		return ErrSignatureDoesNotMatch
	}
	v2Auth = v2Auth[len(prefix):]
	expectedAuth := signatureV2(cred, r.Method, encodedResource, strings.Join(unescapedQueries, "&"), r.Header)
	if !compareSignatureV2(v2Auth, expectedAuth) {
		return ErrSignatureDoesNotMatch
	}
	return ErrNone
}

func calculateSignatureV2(stringToSign string, secret string) string {
	hm := hmac.New(sha1.New, []byte(secret))
	hm.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(hm.Sum(nil))
}

// Return signature-v2 for the presigned request.
func preSignatureV2(cred auth.Credentials, method string, encodedResource string, encodedQuery string, headers http.Header, expires string) string {
	stringToSign := getStringToSignV2(method, encodedResource, encodedQuery, headers, expires)
	return calculateSignatureV2(stringToSign, cred.SecretKey)
}

// Return the signature v2 of a given request.
func signatureV2(cred auth.Credentials, method string, encodedResource string, encodedQuery string, headers http.Header) string {
	stringToSign := getStringToSignV2(method, encodedResource, encodedQuery, headers, "")
	signature := calculateSignatureV2(stringToSign, cred.SecretKey)
	return signature
}

// compareSignatureV2 returns true if and only if both signatures
// are equal. The signatures are expected to be base64 encoded strings
// according to the AWS S3 signature V2 spec.
func compareSignatureV2(sig1, sig2 string) bool {
	// Decode signature string to binary byte-sequence representation is required
	// as Base64 encoding of a value is not unique:
	// For example "aGVsbG8=" and "aGVsbG8=\r" will result in the same byte slice.
	signature1, err := base64.StdEncoding.DecodeString(sig1)
	if err != nil {
		return false
	}
	signature2, err := base64.StdEncoding.DecodeString(sig2)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(signature1, signature2) == 1
}

// Return canonical headers.
func canonicalizedAmzHeadersV2(headers http.Header) string {
	var keys []string
	keyval := make(map[string]string, len(headers))
	for key := range headers {
		lkey := strings.ToLower(key)
		if !strings.HasPrefix(lkey, "x-amz-") {
			continue
		}
		keys = append(keys, lkey)
		keyval[lkey] = strings.Join(headers[key], ",")
	}
	sort.Strings(keys)
	var canonicalHeaders []string
	for _, key := range keys {
		canonicalHeaders = append(canonicalHeaders, key+":"+keyval[key])
	}
	return strings.Join(canonicalHeaders, "\n")
}

// queryValuesV2 returns the query parameters as the V2 signature sees them. The
// last value of a repeated parameter wins.
func queryValuesV2(query string) map[string]string {
	keyval := make(map[string]string)
	for param := range strings.SplitSeq(query, "&") {
		key, val, _ := strings.Cut(param, "=")
		keyval[key] = val
	}
	return keyval
}

// Return canonical resource string.
func canonicalizedResourceV2(encodedResource, encodedQuery string) string {
	keyval := queryValuesV2(encodedQuery)

	var canonicalQueries []string
	for _, key := range resourceList {
		val, ok := keyval[key]
		if !ok {
			continue
		}
		if val == "" {
			canonicalQueries = append(canonicalQueries, key)
			continue
		}
		canonicalQueries = append(canonicalQueries, key+"="+val)
	}

	// The queries will be already sorted as resourceList is sorted, if canonicalQueries
	// is empty strings.Join returns empty.
	canonicalQuery := strings.Join(canonicalQueries, "&")
	if canonicalQuery != "" {
		return encodedResource + "?" + canonicalQuery
	}
	return encodedResource
}

// Return string to sign under two different conditions.
// - if expires string is set then string to sign includes date instead of the Date header.
// - if expires string is empty then string to sign includes date header instead.
func getStringToSignV2(method string, encodedResource, encodedQuery string, headers http.Header, expires string) string {
	canonicalHeaders := canonicalizedAmzHeadersV2(headers)
	if len(canonicalHeaders) > 0 {
		canonicalHeaders += "\n"
	}

	date := expires // Date is set to expires date for presign operations.
	if date == "" {
		// If expires date is empty then request header Date is used.
		date = headers.Get(xhttp.Date)
	}

	// From the Amazon docs:
	//
	// StringToSign = HTTP-Verb + "\n" +
	// 	 Content-Md5 + "\n" +
	//	 Content-Type + "\n" +
	//	 Date/Expires + "\n" +
	//	 CanonicalizedProtocolHeaders +
	//	 CanonicalizedResource;
	stringToSign := strings.Join([]string{
		method,
		headers.Get(xhttp.ContentMD5),
		headers.Get(xhttp.ContentType),
		date,
		canonicalHeaders,
	}, "\n")

	return stringToSign + canonicalizedResourceV2(encodedResource, encodedQuery)
}
