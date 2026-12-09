// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"fmt"
	"slices"

	"go.opentelemetry.io/collector/confmap"
)

var _ confmap.Unmarshaler = (*MatchRule)(nil)

// Unmarshal preserves scalar match values, including commas and empty strings.
// Collector's default string-to-slice hook would otherwise split a DN (or a CN
// containing commas) into alternative identities, changing the intended policy.
func (r *MatchRule) Unmarshal(conf *confmap.Conf) error {
	var raw map[string]any
	if err := conf.Unmarshal(&raw); err != nil {
		return err
	}
	if len(raw) > len(certificateAttributeNames) {
		return fmt.Errorf("mtlsauth: rule exceeds the supported attribute count")
	}
	rule := make(MatchRule, len(raw))
	remaining := maxPolicyValues
	for field, value := range raw {
		if !safeText(field, 64) {
			return fmt.Errorf("mtlsauth: invalid rule attribute name")
		}
		switch value := value.(type) {
		case string:
			if remaining == 0 {
				return fmt.Errorf("mtlsauth: rule exceeds the allowed value count")
			}
			rule[field] = []string{value}
			remaining--
		case []string:
			if len(value) > remaining {
				return fmt.Errorf("mtlsauth: rule exceeds the allowed value count")
			}
			rule[field] = slices.Clone(value)
			remaining -= len(value)
		case []any:
			if len(value) > remaining {
				return fmt.Errorf("mtlsauth: rule exceeds the allowed value count")
			}
			values := make([]string, len(value))
			for i, item := range value {
				text, ok := item.(string)
				if !ok {
					return fmt.Errorf("mtlsauth: %s[%d] must be a quoted string", field, i)
				}
				values[i] = text
			}
			rule[field] = values
			remaining -= len(value)
		default:
			return fmt.Errorf("mtlsauth: %s must be a string or a list of strings", field)
		}
	}
	// Check the rule before changing the destination. Config.Validate also enforces
	// aggregate limits and conflicts between rules and legacy policies.
	if err := (&Config{Allow: []MatchRule{rule}}).Validate(); err != nil {
		return err
	}
	*r = rule
	return nil
}
