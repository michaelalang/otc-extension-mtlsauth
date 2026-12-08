// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import "slices"

func matchesRule(identity *certAuthData, rule MatchRule) bool {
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
		for _, item := range value {
			if slices.Contains(allowed, item) {
				return true
			}
		}
	}
	return false
}
