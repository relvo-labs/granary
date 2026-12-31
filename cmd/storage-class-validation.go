// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/relvo-labs/granary/internal/config/storageclass"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// validatedStorageClass rejects ambiguity before metadata canonicalization can
// discard aliases or join repeated values. Validate the exact stored value:
// parity selection trims whitespace, but policy StringEquals does not (#147).
func validatedStorageClass(sources ...map[string][]string) (string, error) {
	var class string
	count := 0
	for _, source := range sources {
		for key, values := range source {
			if !strings.EqualFold(key, xhttp.AmzStorageClass) {
				continue
			}
			count += len(values)
			if count > 1 {
				return "", errInvalidStorageClass
			}
			if len(values) == 1 {
				class = values[0]
			}
		}
	}
	if class != "" && !storageclass.IsValid(class) {
		return "", errInvalidStorageClass
	}
	return class, nil
}

// validateRequestStorageClass validates the class in the header and query. AWS
// SDKs repeat signed headers in presigned V2 queries. Such a copy isn't a second
// class: the signature covers the equal header, which is the value stored (#248).
func validateRequestStorageClass(r *http.Request) error {
	query := r.URL.Query()
	if _, ok := query[xhttp.AmzAccessKeyID]; ok {
		for name, values := range query {
			if strings.EqualFold(name, xhttp.AmzStorageClass) && isSignedHeaderV2(http.CanonicalHeaderKey(name), values, r.Header) {
				delete(query, name)
				break // any further copy is ambiguous
			}
		}
	}
	_, err := validatedStorageClass(r.Header, query)
	return err
}

// fanOutStorageClasses preserves repeated JSON keys, including identical keys
// and repeated metadata objects, which ordinary map decoding would discard.
type fanOutStorageClasses []string

func (values *fanOutStorageClasses) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if _, err := dec.Token(); err != nil {
		return err
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		var value string
		if err := dec.Decode(&value); err != nil {
			return err
		}
		if name, ok := key.(string); ok && strings.EqualFold(name, xhttp.AmzStorageClass) {
			*values = append(*values, value)
		}
	}
	_, err := dec.Token()
	return err
}

func decodeStorageClassFanOutEntry(dec *json.Decoder) (minio.PutObjectFanOutEntry, error) {
	var raw json.RawMessage
	var entry minio.PutObjectFanOutEntry
	if err := dec.Decode(&raw); err != nil {
		return entry, err
	}
	if err := json.Unmarshal(raw, &entry); err != nil {
		return entry, err
	}
	var fields struct {
		Metadata fanOutStorageClasses `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return entry, err
	}
	_, err := validatedStorageClass(map[string][]string{xhttp.AmzStorageClass: fields.Metadata})
	return entry, err
}
