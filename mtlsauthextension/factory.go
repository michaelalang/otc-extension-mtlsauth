// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"context"
	"fmt"
	"slices"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
)

var typeStr = component.MustNewType("mtlsauth")

// NewFactory creates the mtlsauth server authentication extension factory.
func NewFactory() extension.Factory {
	return extension.NewFactory(
		typeStr,
		createDefaultConfig,
		createExtension,
		component.StabilityLevelAlpha,
	)
}

func createDefaultConfig() component.Config {
	return &Config{
		AllowedURIs:     []string{},
		AllowedDNSNames: []string{},
	}
}

func createExtension(
	_ context.Context,
	_ extension.Settings,
	cfg component.Config,
) (extension.Extension, error) {
	c, ok := cfg.(*Config)
	if !ok || c == nil {
		return nil, fmt.Errorf("mtlsauth: expected *Config, got %T", cfg)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	rules := make([]MatchRule, len(c.Allow))
	for i, rule := range c.Allow {
		rules[i] = make(MatchRule, len(rule))
		for field, values := range rule {
			rules[i][field] = slices.Clone(values)
		}
	}
	return &mtlsAuth{
		cfg: &Config{
			Allow:           rules,
			AllowedURIs:     slices.Clone(c.AllowedURIs),
			AllowedDNSNames: slices.Clone(c.AllowedDNSNames),
		},
	}, nil
}
