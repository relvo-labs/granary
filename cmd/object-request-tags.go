// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/minio/minio-go/v7/pkg/tags"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// invalidObjectTagsError is a tags.Error, which is answered with HTTP 400.
type invalidObjectTagsError string

func (e invalidObjectTagsError) Error() string { return string(e) }

// Code returns the S3 error code.
func (invalidObjectTagsError) Code() string { return "InvalidTag" }

// validatedObjectTags returns the only x-amz-tagging value in sources, or "" if
// there is none. Metadata extraction joins repeated values, picks one of several
// names that differ in case, and lets one source override another. A value that
// is unambiguous here is the one it stores, so that it can also be used for
// s3:RequestObjectTag conditions (#197). Different sources may repeat the value,
// as presigned URLs do.
func validatedObjectTags(sources ...map[string][]string) (string, error) {
	var objTags string
	found := false
	for _, source := range sources {
		count := 0
		for name, values := range source {
			if !strings.EqualFold(name, xhttp.AmzObjectTagging) {
				continue
			}
			for _, value := range values {
				if count++; count > 1 || found && value != objTags {
					return "", invalidObjectTagsError("The request has more than one x-amz-tagging value")
				}
				objTags = value
			}
		}
		found = found || count > 0
	}
	// ParseObjectTags ignores a pair with an invalid encoding if a valid one
	// follows, but the whole value would be stored.
	if _, err := url.QueryUnescape(objTags); err != nil {
		return "", invalidObjectTagsError("The x-amz-tagging value you have provided is invalid")
	}
	if _, err := tags.ParseObjectTags(objTags); err != nil {
		return "", err
	}
	return objTags, nil
}

// requestObjectTags returns the tags in the header or query of a request, from
// the same sources as extractMetadataFromReq. Call it after r.Form is set.
func requestObjectTags(r *http.Request) (string, error) {
	if isRequestPresignedSignatureV2(r) {
		return validatedObjectTags(r.Header)
	}
	return validatedObjectTags(r.Header, r.Form)
}

// setObjectTagMetadata records objTags, the tags that were authorized, as the
// tags to store.
func setObjectTagMetadata(metadata map[string]string, objTags string) {
	if objTags == "" {
		delete(metadata, xhttp.AmzObjectTagging)
		return
	}
	metadata[xhttp.AmzObjectTagging] = objTags
}
