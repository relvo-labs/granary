// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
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

func validateRequestStorageClass(r *http.Request) error {
	_, err := validatedStorageClass(r.Header, r.URL.Query())
	return err
}

type storageClassConditionKey struct{}

type effectiveStorageClassCondition struct {
	class   string
	present bool
}

// applyEffectiveStorageClassCondition runs after request inputs have been
// imported. getRequestAuthType can reparse the signed URL into Form, so clearing
// Header/Form alone cannot exclude query metadata that this entry does not use.
func applyEffectiveStorageClassCondition(r *http.Request, values map[string][]string) {
	effective, ok := r.Context().Value(storageClassConditionKey{}).(effectiveStorageClassCondition)
	if !ok {
		return
	}
	for key := range values {
		if strings.EqualFold(key, xhttp.AmzStorageClass) {
			delete(values, key)
		}
	}
	if effective.present {
		values[xhttp.AmzStorageClass] = []string{effective.class}
	}
}

// storageClassAuthRequest exposes an entry's effective class to authorization
// without changing the original signed HTTP request. POST and Extract can take
// metadata from a different source than their outer headers and query.
func storageClassAuthRequest(r *http.Request, class string, present bool) *http.Request {
	authReq := r.Clone(context.WithValue(r.Context(), storageClassConditionKey{}, effectiveStorageClassCondition{class, present}))
	authReq.Form = maps.Clone(r.Form)
	for key := range authReq.Header {
		if strings.EqualFold(key, xhttp.AmzStorageClass) {
			delete(authReq.Header, key)
		}
	}
	for key := range authReq.Form {
		if strings.EqualFold(key, xhttp.AmzStorageClass) {
			delete(authReq.Form, key)
		}
	}
	if present {
		authReq.Header.Set(xhttp.AmzStorageClass, class)
	}
	return authReq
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
