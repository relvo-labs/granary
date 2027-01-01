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
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	jsoniter "github.com/json-iterator/go"
	miniogopolicy "github.com/minio/minio-go/v7/pkg/policy"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/minio/pkg/v3/policy"
	"github.com/minio/pkg/v3/policy/condition"
	"github.com/relvo-labs/granary/internal/amztime"
	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/handlers"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/logger"
)

// PolicySys - policy subsystem.
type PolicySys struct{}

// Get returns stored bucket policy
func (sys *PolicySys) Get(bucket string) (*policy.BucketPolicy, error) {
	policy, _, err := globalBucketMetadataSys.GetPolicyConfig(bucket)
	return policy, err
}

// IsAllowed - checks given policy args is allowed to continue the Rest API.
func (sys *PolicySys) IsAllowed(args policy.BucketPolicyArgs) bool {
	p, err := sys.Get(args.BucketName)
	if err == nil {
		return p.IsAllowed(args)
	}

	// Log unhandled errors.
	if _, ok := err.(BucketPolicyNotFound); !ok {
		internalLogIf(GlobalContext, err, logger.WarningKind)
	}

	// As policy is not available for given bucket name, returns IsOwner i.e.
	// operation is allowed only for owner.
	return args.IsOwner
}

// NewPolicySys - creates new policy system.
func NewPolicySys() *PolicySys {
	return &PolicySys{}
}

func getSTSConditionValues(r *http.Request, lc string, cred auth.Credentials) map[string][]string {
	m := make(map[string][]string)
	if !cred.Expiration.IsZero() && !cred.Expiration.Equal(timeSentinel) {
		// Validate has already resolved the token expiration and any server
		// duration override. Authorize the lifetime actually issued, including
		// when the request omits DurationSeconds. Expiration has second precision.
		seconds := cred.Expiration.Unix() - UTCNow().Unix()
		m["DurationSeconds"] = []string{strconv.FormatInt(seconds, 10)}
	}
	return m
}

// objectTagConditions is server-owned policy input. It is never imported from
// HTTP condition names, and does not alter headers that were authenticated.
type objectTagConditions struct {
	existing  string
	request   string
	versionID *string
}

type objectTagConditionKey struct{}

func setExistingObjectTags(r *http.Request, userTags string) {
	values, _ := r.Context().Value(objectTagConditionKey{}).(objectTagConditions)
	values.existing = userTags
	*r = *r.WithContext(context.WithValue(r.Context(), objectTagConditionKey{}, values))
}

// Selected versions supplied by copy headers or multi-delete XML are not the
// destination request's versionId query parameter.
func setExistingObjectTagsForVersion(r *http.Request, userTags, versionID string) {
	setExistingObjectTags(r, userTags)
	values, _ := r.Context().Value(objectTagConditionKey{}).(objectTagConditions)
	values.versionID = &versionID
	*r = *r.WithContext(context.WithValue(r.Context(), objectTagConditionKey{}, values))
}

func setRequestObjectTags(r *http.Request, userTags string) {
	values, _ := r.Context().Value(objectTagConditionKey{}).(objectTagConditions)
	values.request = userTags
	*r = *r.WithContext(context.WithValue(r.Context(), objectTagConditionKey{}, values))
}

// Reserve names before importing raw headers/forms, including encoded aliases.
func reservedConditionName(name string) string {
	if decoded, err := url.QueryUnescape(name); err == nil {
		name = decoded
	}
	name = strings.ToLower(name)
	if prefix, rest, ok := strings.Cut(name, ":"); ok {
		switch prefix {
		case "aws", "s3", "jwt", "ldap", "sts", "svc":
			name = rest
		}
	}
	return name
}

func reservedTagCondition(name string) bool {
	name = reservedConditionName(name)
	return name == "existingobjecttag" || strings.HasPrefix(name, "existingobjecttag/") ||
		name == "requestobjecttag" || strings.HasPrefix(name, "requestobjecttag/") ||
		name == "requestobjecttagkeys"
}

// Request condition keys whose handlers read a single value from one source:
// the first value of the header (http.Header.Get) or of the exact query
// parameter (url.Values.Get). getConditionValues imports exactly that value.
// Importing every repeated value, or a differently cased, encoded or
// header/query alias, would let a value the handler ignores satisfy a
// condition (issue #90). Policies evaluate "any value matches".
// s3:x-amz-storage-class is likewise reserved and set from the value the
// write applies (requestStorageClass, setStorageClassCondition).
var (
	singleValueConditionHeaders = []string{
		xhttp.AmzCopySource,
		xhttp.AmzServerSideEncryption,
		xhttp.AmzServerSideEncryptionCustomerAlgorithm,
		xhttp.AmzServerSideEncryptionKmsID,
		xhttp.AmzMetadataDirective,
	}
	singleValueConditionQueries = []string{"prefix", "delimiter", "max-keys"}
)

// storageClassConditionKey holds a storageClassResolver for handlers that do not
// apply the storage class requestStorageClass returns.
type storageClassConditionKey struct{}

// storageClassResolver returns the s3:x-amz-storage-class values for a request:
// the storage class the handler applies, or nil when the request sets none.
type storageClassResolver func(r *http.Request) []string

// setStorageClassCondition makes s3:x-amz-storage-class evaluate resolve(r)
// instead of requestStorageClass. resolve runs when conditions are built, after
// r.Form holds the parsed query.
func setStorageClassCondition(r *http.Request, resolve storageClassResolver) {
	*r = *r.WithContext(context.WithValue(r.Context(), storageClassConditionKey{}, resolve))
}

// requestStorageClass returns the storage class PutObject and
// NewMultipartUpload store (extractMetadataFromReq): the header values joined
// with ",", otherwise those of the query parameter whose name canonicalizes to
// X-Amz-Storage-Class.
func requestStorageClass(r *http.Request) (string, bool) {
	if class, ok := mimeStorageClass(r.Header); ok {
		return class, true
	}
	return mimeStorageClass(r.Form)
}

var reservedConditionNames = func() map[string]bool {
	names := map[string]bool{
		"versionid": true, "object-lock-mode": true, "object-lock-legal-hold": true,
		"object-lock-retain-until-date": true, "object-lock-remaining-retention-days": true,
		"x-amz-signature-age": true, "durationseconds": true,
	}
	for _, key := range condition.CommonKeys {
		names[reservedConditionName(key.Name())] = true
	}
	names[reservedConditionName(xhttp.AmzStorageClass)] = true
	for _, list := range [][]string{singleValueConditionHeaders, singleValueConditionQueries} {
		for _, name := range list {
			names[reservedConditionName(name)] = true
		}
	}
	return names
}()

// identityConditionNames are the reserved names that claims of the identity
// supply: jwt:*, ldap:*, and aws:username and aws:groups, which have the same
// names as ldap:username, ldap:groups and jwt:groups.
var identityConditionNames = func() map[string]bool {
	names := make(map[string]bool)
	for _, key := range append([]condition.KeyName{
		condition.AWSUsername, condition.AWSGroups,
		condition.LDAPUser, condition.LDAPUsername, condition.LDAPGroups,
	}, condition.JWTKeys...) {
		names[reservedConditionName(key.Name())] = true
	}
	return names
}()

// singleValueConditionValues returns the request condition values that the
// handlers actually read; see singleValueConditionHeaders.
func singleValueConditionValues(r *http.Request) map[string][]string {
	args := make(map[string][]string)
	for _, name := range singleValueConditionHeaders {
		if values := r.Header.Values(name); len(values) > 0 {
			args[http.CanonicalHeaderKey(name)] = []string{values[0]}
		}
	}
	// The storage class the write applies; see requestStorageClass and
	// setStorageClassCondition.
	if resolve, ok := r.Context().Value(storageClassConditionKey{}).(storageClassResolver); ok {
		if values := resolve(r); values != nil {
			args[http.CanonicalHeaderKey(xhttp.AmzStorageClass)] = values
		}
	} else if class, ok := requestStorageClass(r); ok {
		args[http.CanonicalHeaderKey(xhttp.AmzStorageClass)] = []string{class}
	}
	for _, name := range singleValueConditionQueries {
		if values := r.Form[name]; len(values) > 0 {
			args[name] = []string{values[0]}
		}
	}
	// Object lock parsers use the first header value. Use the lower-case
	// condition name, which isPutRetentionAllowed overrides with the mode and
	// date it applies (e.g. from a PutObjectRetention body); a canonical
	// "Object-Lock-Mode" entry would take precedence in lookup.
	for _, name := range []string{
		xhttp.AmzObjectLockMode,
		xhttp.AmzObjectLockLegalHold,
		xhttp.AmzObjectLockRetainUntilDate,
	} {
		if values := r.Header.Values(name); len(values) > 0 {
			args[strings.ToLower(strings.TrimPrefix(name, "X-Amz-"))] = []string{objectLockConditionValue(name, values[0])}
		}
	}
	return args
}

// objectLockConditionValue returns the value that the write stores for an
// Object Lock header (see checkPutObjectLockAllowed): the canonical mode or
// legal hold status, or the retain-until date in UTC with millisecond
// precision. A value the lock parser rejects is returned unchanged; the write
// fails with an invalid object lock error (#143).
func objectLockConditionValue(name, value string) string {
	switch name {
	case xhttp.AmzObjectLockMode:
		if mode := objectlock.ParseRetMode(value); mode.Valid() {
			return string(mode)
		}
	case xhttp.AmzObjectLockLegalHold:
		if status := objectlock.ParseLegalHoldStatus(value); status.Valid() {
			return string(status)
		}
	case xhttp.AmzObjectLockRetainUntilDate:
		if date, err := amztime.ISO8601Parse(value); err == nil {
			return amztime.ISO8601Format(date.UTC())
		}
	}
	return value
}

func reservedConditionInput(name string, claims map[string]any) bool {
	if reservedTagCondition(name) || reservedConditionNames[reservedConditionName(name)] {
		return true
	}
	for key := range claims {
		if reservedConditionName(name) == reservedConditionName(strings.TrimPrefix(key, "ldap")) {
			return true
		}
	}
	return false
}

// reservedClaim reports whether a claim has the name of a condition that the
// server or the request supplies, which the claim must not replace (issue #241).
// It also applies to encoded and namespaced names, such as s3:prefix: the
// built-in policies don't read them, but external authorization plugins could.
func reservedClaim(claim string) bool {
	for _, name := range []string{claim, strings.TrimPrefix(claim, "ldap")} {
		if identityConditionNames[reservedConditionName(name)] {
			continue
		}
		if reservedConditionInput(name, nil) {
			return true
		}
	}
	return false
}

// contentSHA256ConditionValues returns only the payload hash the SigV4
// verifier selected (see contentSha256Value): the first query value for
// presigned requests, the first header value otherwise. A presigned request
// signs only its query, so its header value is not authenticated, and values
// repeated after the first are neither signed nor checked against the body.
func contentSHA256ConditionValues(r *http.Request) []string {
	if value, ok := contentSha256Value(r); ok {
		return []string{value}
	}
	return nil
}

// versionIDConditionValue returns the s3:versionid value for a version ID that a
// request selects: the ID of the version the operation uses, as the server
// reports it. Operations accept every form uuid.Parse does, and the storage
// layer keeps the null version under the nil UUID (issue #238). Most operations
// trim the ID first, but multi-delete parses it as received. uuid.Parse ignores
// the first and last of 38 bytes, so an ID can be valid only before trimming;
// if both forms are valid, they are the same UUID. A value that no operation
// accepts is returned unchanged.
func versionIDConditionValue(versionID string) string {
	vid := strings.TrimSpace(versionID)
	if vid == "" || vid == nullVersionID {
		return vid
	}
	id, err := uuid.Parse(vid)
	if err != nil {
		id, err = uuid.Parse(versionID)
	}
	if err != nil {
		return versionID
	}
	if id == uuid.Nil {
		return nullVersionID
	}
	return id.String()
}

func getConditionValues(r *http.Request, lc string, cred auth.Credentials) map[string][]string {
	currTime := UTCNow()

	var (
		username = cred.AccessKey
		claims   = cred.Claims
		groups   = cred.Groups
	)

	if cred.IsTemp() || cred.IsServiceAccount() {
		// For derived credentials, check the parent user's permissions.
		username = cred.ParentUser
	}

	principalType := "Anonymous"
	if username != "" {
		principalType = "User"
		if len(claims) > 0 {
			principalType = "AssumedRole"
		}
		if username == globalActiveCred.AccessKey {
			principalType = "Account"
		}
	}

	// s3:versionid is the version this request selects. Handlers that authorize
	// another object (copy sources, multi-delete entries) set it explicitly;
	// X-Amz-Copy-Source never supplies it for the request's own object.
	vid := r.Form.Get(xhttp.VersionID)
	if values, ok := r.Context().Value(objectTagConditionKey{}).(objectTagConditions); ok && values.versionID != nil {
		vid = *values.versionID
	}

	authType := getRequestAuthType(r)
	var signatureVersion string
	switch authType {
	case authTypeSignedV2, authTypePresignedV2:
		signatureVersion = signV2Algorithm
	case authTypeSigned, authTypePresigned, authTypeStreamingSigned, authTypeStreamingSignedTrailer, authTypePostPolicy:
		signatureVersion = signV4Algorithm
	case authTypeStreamingUnsignedTrailer:
		if isRequestSignatureV4(r) {
			signatureVersion = signV4Algorithm
		}
	}

	var authtype string
	switch authType {
	case authTypePresignedV2, authTypePresigned:
		authtype = "REST-QUERY-STRING"
	case authTypeSignedV2, authTypeSigned, authTypeStreamingSigned, authTypeStreamingSignedTrailer:
		authtype = "REST-HEADER"
	case authTypeStreamingUnsignedTrailer:
		if isRequestSignatureV4(r) {
			authtype = "REST-HEADER"
		}
	case authTypePostPolicy:
		authtype = "POST"
	}

	args := map[string][]string{
		"CurrentTime":      {currTime.Format(time.RFC3339)},
		"EpochTime":        {strconv.FormatInt(currTime.Unix(), 10)},
		"SecureTransport":  {strconv.FormatBool(r.TLS != nil)},
		"SourceIp":         {handlers.GetSourceIPRaw(r)},
		"UserAgent":        {r.UserAgent()},
		"Referer":          {r.Referer()},
		"principaltype":    {principalType},
		"userid":           {username},
		"username":         {username},
		"signatureversion": {signatureVersion},
		"authType":         {authtype},
	}

	if lc != "" {
		args["LocationConstraint"] = []string{lc}
	}

	cloneHeader := r.Header.Clone()
	if age, ok := r.Context().Value(signatureAgeContextKey{}).(string); ok {
		args["signatureAge"] = []string{age}
	}
	cloneHeader.Del("x-amz-signature-age")

	// Tag conditions are filled from typed server state below, never this header.
	cloneHeader.Del(xhttp.AmzObjectTagging)
	if values := contentSHA256ConditionValues(r); len(values) > 0 {
		args["x-amz-content-sha256"] = values
	}

	// The raw import below skips these keys (reserved names) and their aliases.
	maps.Copy(args, singleValueConditionValues(r))
	for _, objLock := range []string{
		xhttp.AmzObjectLockMode,
		xhttp.AmzObjectLockLegalHold,
		xhttp.AmzObjectLockRetainUntilDate,
	} {
		cloneHeader.Del(objLock)
	}

	for key, values := range cloneHeader {
		if strings.EqualFold(key, xhttp.AmzObjectTagging) || reservedConditionInput(key, claims) {
			continue
		}
		if existingValues, found := args[key]; found {
			args[key] = append(existingValues, values...)
		} else {
			args[key] = values
		}
	}

	cloneURLValues := make(url.Values, len(r.Form))
	maps.Copy(cloneURLValues, r.Form)

	for key, values := range cloneURLValues {
		if strings.EqualFold(key, xhttp.AmzObjectTagging) || reservedConditionInput(key, claims) {
			continue
		}
		if existingValues, found := args[key]; found {
			args[key] = append(existingValues, values...)
		} else {
			args[key] = values
		}
	}

	// JWT specific values
	//
	// Add all string claims, except those named like a condition above.
	for k, v := range claims {
		if reservedClaim(k) {
			continue
		}
		vStr, ok := v.(string)
		if ok {
			// Trim any LDAP specific prefix
			args[strings.ToLower(strings.TrimPrefix(k, "ldap"))] = []string{vStr}
		}
	}

	// Add groups claim which could be a list. This will ensure that the claim
	// `jwt:groups` works.
	if grpsVal, ok := claims["groups"]; ok {
		if grpsIs, ok := grpsVal.([]any); ok {
			grps := []string{}
			for _, gI := range grpsIs {
				if g, ok := gI.(string); ok {
					grps = append(grps, g)
				}
			}
			if len(grps) > 0 {
				args["groups"] = grps
			}
		}
	}

	// if not claim groups are available use the one with auth.Credentials
	if _, ok := args["groups"]; !ok {
		if len(groups) > 0 {
			args["groups"] = groups
		}
	}

	tagValues, _ := r.Context().Value(objectTagConditionKey{}).(objectTagConditions)
	for _, input := range []struct {
		namespace string
		value     string
	}{{"ExistingObjectTag", tagValues.existing}, {"RequestObjectTag", tagValues.request}} {
		tagSet, err := tags.ParseObjectTags(input.value)
		if err != nil || tagSet == nil {
			continue
		}
		var keys []string
		for key, value := range tagSet.ToMap() {
			args[input.namespace+"/"+key] = []string{value}
			keys = append(keys, key)
		}
		if input.namespace == "RequestObjectTag" && len(keys) > 0 {
			args["RequestObjectTagKeys"] = keys
		}
	}

	args["versionid"] = []string{versionIDConditionValue(vid)}

	// PutObjectLegalHold applies XML rather than headers. Its parsed status
	// must also win when metadata authorization rechecks the stored tags.
	if status, ok := r.Context().Value(legalHoldConditionKey{}).(string); ok {
		args["object-lock-legal-hold"] = []string{status}
	}
	return args
}

// PolicyToBucketAccessPolicy converts a MinIO policy into a minio-go policy data structure.
func PolicyToBucketAccessPolicy(bucketPolicy *policy.BucketPolicy) (*miniogopolicy.BucketAccessPolicy, error) {
	// Return empty BucketAccessPolicy for empty bucket policy.
	if bucketPolicy == nil {
		return &miniogopolicy.BucketAccessPolicy{Version: policy.DefaultVersion}, nil
	}

	data, err := json.Marshal(bucketPolicy)
	if err != nil {
		// This should not happen because bucketPolicy is valid to convert to JSON data.
		return nil, err
	}

	var policyInfo miniogopolicy.BucketAccessPolicy
	json := jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.Unmarshal(data, &policyInfo); err != nil {
		// This should not happen because data is valid to JSON data.
		return nil, err
	}

	return &policyInfo, nil
}

// BucketAccessPolicyToPolicy - converts minio-go/policy.BucketAccessPolicy to policy.BucketPolicy.
func BucketAccessPolicyToPolicy(policyInfo *miniogopolicy.BucketAccessPolicy) (*policy.BucketPolicy, error) {
	data, err := json.Marshal(policyInfo)
	if err != nil {
		// This should not happen because policyInfo is valid to convert to JSON data.
		return nil, err
	}

	var bucketPolicy policy.BucketPolicy
	json := jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.Unmarshal(data, &bucketPolicy); err != nil {
		// This should not happen because data is valid to JSON data.
		return nil, err
	}

	return &bucketPolicy, nil
}
