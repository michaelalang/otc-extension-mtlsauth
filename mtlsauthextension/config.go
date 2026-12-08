// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"fmt"
	"slices"
	"strings"
)

// MatchRule combines exact matches on exposed certificate attributes. Fields
// within a rule are ANDed; values within a field and separate rules are ORed.
type MatchRule map[string][]string

// Config authorizes a TLS-verified client using either attribute rules or the
// legacy URI/DNS allowlists. No rules or allowlists accepts any verified client.
type Config struct {
	Allow           []MatchRule `mapstructure:"allow"`
	AllowedURIs     []string    `mapstructure:"allowed_uris"`
	AllowedDNSNames []string    `mapstructure:"allowed_dns_names"`
}

// Validate rejects invalid rules and legacy allowlist entries. Omitted or empty
// policy lists accept any TLS-verified client.
func (c *Config) Validate() error {
	if len(c.Allow) > 0 && (len(c.AllowedURIs) > 0 || len(c.AllowedDNSNames) > 0) {
		return fmt.Errorf("mtlsauth: allow cannot be combined with allowed_uris or allowed_dns_names; express the policy using allow rules")
	}
	for i, rule := range c.Allow {
		if len(rule) == 0 {
			return fmt.Errorf("mtlsauth: allow[%d] must contain at least one attribute", i)
		}
		for field, values := range rule {
			if !slices.Contains(certificateAttributeNames, field) {
				return fmt.Errorf("mtlsauth: allow[%d]: unknown attribute %q (supported: %s)", i, field, strings.Join(certificateAttributeNames, ", "))
			}
			if len(values) == 0 {
				return fmt.Errorf("mtlsauth: allow[%d].%s must contain at least one value", i, field)
			}
		}
	}
	for name, entries := range map[string][]string{
		"allowed_uris": c.AllowedURIs, "allowed_dns_names": c.AllowedDNSNames,
	} {
		for i, entry := range entries {
			if strings.TrimSpace(entry) == "" {
				return fmt.Errorf("mtlsauth: %s[%d] must not be empty", name, i)
			}
		}
	}
	return nil
}
