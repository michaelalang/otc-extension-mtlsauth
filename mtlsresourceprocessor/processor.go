// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

// Package mtlsresourceprocessor copies authenticated certificate attributes to
// telemetry resources while the receiver's request context is still available.
package mtlsresourceprocessor

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor"
)

// Config maps resource attribute keys to names exposed in client.Info.Auth.
// Configured keys are overwritten, or removed if authentication data is missing.
// Other resource attributes are preserved.
type Config struct {
	Attributes map[string]string `mapstructure:"attributes"`
}

func (c *Config) Validate() error {
	if c == nil || len(c.Attributes) > maxMappings {
		return fmt.Errorf("mtlsresource: invalid configuration or too many attribute mappings")
	}
	for key, source := range c.Attributes {
		if !safeText(key, maxKeyBytes) || !safeText(source, maxSourceBytes) || strings.TrimSpace(key) == "" || strings.TrimSpace(source) == "" {
			return fmt.Errorf("mtlsresource: attribute key or auth source is blank, unsafe, or too long")
		}
	}
	return nil
}

func defaultConfig() component.Config {
	return &Config{}
}

func defaultAttributes() map[string]string {
	return map[string]string{
		"mtls.subject_cn": "subject_cn", "mtls.subject": "subject",
		"mtls.issuer": "issuer", "mtls.serial_number": "serial_number",
		"mtls.fingerprint_sha256":        "fingerprint_sha256",
		"mtls.issuer_fingerprint_sha256": "issuer_fingerprint_sha256",
		"mtls.not_before":                "not_before", "mtls.not_after": "not_after",
		"mtls.san_uris": "san_uris", "mtls.san_dns": "san_dns",
		"mtls.san_ips": "san_ips", "mtls.san_emails": "san_emails",
		"mtls.protocol": "protocol",
	}
}

// NewFactory creates a processor for logs, metrics and traces.
func NewFactory() processor.Factory {
	return processor.NewFactory(component.MustNewType("mtlsresource"), defaultConfig,
		processor.WithLogs(func(_ context.Context, _ processor.Settings, cfg component.Config, next consumer.Logs) (processor.Logs, error) {
			p, err := newProcessor(cfg)
			if err != nil {
				return nil, err
			}
			return &logsProcessor{resourceProcessor: p, next: next}, nil
		}, component.StabilityLevelAlpha),
		processor.WithMetrics(func(_ context.Context, _ processor.Settings, cfg component.Config, next consumer.Metrics) (processor.Metrics, error) {
			p, err := newProcessor(cfg)
			if err != nil {
				return nil, err
			}
			return &metricsProcessor{resourceProcessor: p, next: next}, nil
		}, component.StabilityLevelAlpha),
		processor.WithTraces(func(_ context.Context, _ processor.Settings, cfg component.Config, next consumer.Traces) (processor.Traces, error) {
			p, err := newProcessor(cfg)
			if err != nil {
				return nil, err
			}
			return &tracesProcessor{resourceProcessor: p, next: next}, nil
		}, component.StabilityLevelAlpha),
	)
}

type resourceProcessor struct{ attributes map[string]string }

func newProcessor(cfg component.Config) (*resourceProcessor, error) {
	c, ok := cfg.(*Config)
	if !ok || c == nil {
		return nil, fmt.Errorf("mtlsresource: expected *Config, got %T", cfg)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	attributes := c.Attributes
	if attributes == nil {
		attributes = defaultAttributes()
	}
	return &resourceProcessor{attributes: maps.Clone(attributes)}, nil
}

func (*resourceProcessor) Start(context.Context, component.Host) error { return nil }
func (*resourceProcessor) Shutdown(context.Context) error              { return nil }
func (*resourceProcessor) Capabilities() consumer.Capabilities {
	return consumer.Capabilities{MutatesData: true}
}

func (p *resourceProcessor) apply(attrs, values pcommon.Map) {
	for key := range p.attributes {
		// Never preserve a sender's claimed certificate identity when verified
		// context is missing (for example if this processor follows a batch).
		attrs.Remove(key)
	}
	values.Range(func(key string, value pcommon.Value) bool {
		value.CopyTo(attrs.PutEmpty(key))
		return true
	})
}

type logsProcessor struct {
	*resourceProcessor
	next consumer.Logs
}

func (p *logsProcessor) ConsumeLogs(ctx context.Context, data plog.Logs) error {
	resources := data.ResourceLogs()
	values, err := p.prepare(ctx, resources.Len(), func(i int) pcommon.Map { return resources.At(i).Resource().Attributes() })
	if err != nil {
		return err
	}
	for i := 0; i < resources.Len(); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		p.apply(resources.At(i).Resource().Attributes(), values)
	}
	return p.next.ConsumeLogs(ctx, data)
}

type metricsProcessor struct {
	*resourceProcessor
	next consumer.Metrics
}

func (p *metricsProcessor) ConsumeMetrics(ctx context.Context, data pmetric.Metrics) error {
	resources := data.ResourceMetrics()
	values, err := p.prepare(ctx, resources.Len(), func(i int) pcommon.Map { return resources.At(i).Resource().Attributes() })
	if err != nil {
		return err
	}
	for i := 0; i < resources.Len(); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		p.apply(resources.At(i).Resource().Attributes(), values)
	}
	return p.next.ConsumeMetrics(ctx, data)
}

type tracesProcessor struct {
	*resourceProcessor
	next consumer.Traces
}

func (p *tracesProcessor) ConsumeTraces(ctx context.Context, data ptrace.Traces) error {
	resources := data.ResourceSpans()
	values, err := p.prepare(ctx, resources.Len(), func(i int) pcommon.Map { return resources.At(i).Resource().Attributes() })
	if err != nil {
		return err
	}
	for i := 0; i < resources.Len(); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		p.apply(resources.At(i).Resource().Attributes(), values)
	}
	return p.next.ConsumeTraces(ctx, data)
}
