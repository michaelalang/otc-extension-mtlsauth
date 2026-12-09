// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsresourceprocessor

import (
	"context"
	"errors"
	"unicode"
	"unicode/utf8"

	"go.opentelemetry.io/collector/client"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/pcommon"
)

const (
	maxMappings           = 32
	maxKeyBytes           = 256
	maxSourceBytes        = 64
	maxValueBytes         = 4096
	maxArrayItems         = 128
	maxIdentityBytes      = 32 * 1024
	maxResources          = 4096
	maxResourceAttributes = 1024
	maxBatchAttributes    = 64 * 1024
	maxEnrichmentBytes    = 8 * 1024 * 1024
)

var errUnsafeIdentity = consumererror.NewPermanent(errors.New("mtlsresource: authentication attributes are malformed or exceed safety limits"))
var errEnrichmentLimit = consumererror.NewPermanent(errors.New("mtlsresource: resource enrichment exceeds safety limits; reduce the request size"))

func safeText(s string, limit int) bool {
	if len(s) > limit || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// AuthData can be implemented by other extensions. Contain a panic from this
// narrow callback (including typed-nil implementations), never downstream code.
// A callback must still honor the Collector API contract and return promptly.
func readAttribute(auth client.AuthData, key string) (value any, err error) {
	defer func() {
		if recover() != nil {
			value, err = nil, errUnsafeIdentity
		}
	}()
	return auth.GetAttribute(key), nil
}

// Read and validate once per request. No partial identities are forwarded.
func (p *resourceProcessor) values(ctx context.Context) (pcommon.Map, int, error) {
	values := pcommon.NewMap()
	if err := ctx.Err(); err != nil {
		return values, 0, err
	}
	auth := client.FromContext(ctx).Auth
	if auth == nil {
		return values, 0, nil
	}
	size := 0
	for key, source := range p.attributes {
		if err := ctx.Err(); err != nil {
			return values, 0, err
		}
		value, err := readAttribute(auth, source)
		if err != nil {
			return values, 0, err
		}
		size += len(key) + 64
		switch value := value.(type) {
		case nil:
			continue
		case string:
			if !safeText(value, maxValueBytes) {
				return values, 0, errUnsafeIdentity
			}
			size += len(value) + 32
			if size > maxIdentityBytes {
				return values, 0, errUnsafeIdentity
			}
			values.PutStr(key, value)
		case []string:
			if len(value) > maxArrayItems {
				return values, 0, errUnsafeIdentity
			}
			for _, item := range value {
				if !safeText(item, maxValueBytes) {
					return values, 0, errUnsafeIdentity
				}
				size += len(item) + 32
				if size > maxIdentityBytes {
					return values, 0, errUnsafeIdentity
				}
			}
			slice := values.PutEmptySlice(key)
			for _, item := range value {
				slice.AppendEmpty().SetStr(item)
			}
		default:
			// Binary, nested and arbitrary values must never reach OTLP string fields.
			return values, 0, errUnsafeIdentity
		}
	}
	if err := ctx.Err(); err != nil {
		return values, 0, err
	}
	return values, size, nil
}

// Validate the whole batch before mutation or forwarding. The budget includes
// per-value overhead, not just string bytes, and division avoids overflow.
func (p *resourceProcessor) prepare(ctx context.Context, count int, attrs func(int) pcommon.Map) (pcommon.Map, error) {
	if err := ctx.Err(); err != nil {
		return pcommon.Map{}, err
	}
	if count > maxResources {
		return pcommon.Map{}, errEnrichmentLimit
	}
	total := 0
	for i := 0; i < count; i++ {
		n := attrs(i).Len()
		if n > maxResourceAttributes || n > maxBatchAttributes-total {
			return pcommon.Map{}, errEnrichmentLimit
		}
		total += n
	}
	values, size, err := p.values(ctx)
	if err != nil {
		return pcommon.Map{}, err
	}
	if count > 0 && size > maxEnrichmentBytes/count {
		return pcommon.Map{}, errEnrichmentLimit
	}
	return values, nil
}
