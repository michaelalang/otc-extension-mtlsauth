// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import "slices"

func matchesRule(identity interface{ GetAttribute(string) any }, rule MatchRule) bool {
	// An explicitly empty rule is invalid; also fail closed if validation was
	// bypassed. An empty allow list is handled separately by isAuthorized.
	if len(rule) == 0 {
		return false
	}
	for field, allowed := range rule {
		if !matchesAttribute(identity.GetAttribute(field), allowed) {
			return false
		}
	}
	return true
}

func matchesAttribute(value any, allowed []string) bool {
	switch value := value.(type) {
	case string:
		return slices.Contains(allowed, value)
	case []string:
		// Avoid a SAN-count times allowlist-length string comparison loop.
		set := make(map[string]struct{}, len(allowed))
		for _, item := range allowed {
			set[item] = struct{}{}
		}
		for _, item := range value {
			if _, ok := set[item]; ok {
				return true
			}
		}
	}
	return false
}
