// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsresourceprocessor

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"go.opentelemetry.io/collector/client"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor"
)

type authData map[string]any

func (a authData) GetAttribute(key string) any { return a[key] }
func (a authData) GetAttributeNames() []string {
	names := make([]string, 0, len(a))
	for key := range a {
		names = append(names, key)
	}
	return names
}

func TestResourceAttributesAllSignals(t *testing.T) {
	factory := NewFactory()
	settings := processor.Settings{ID: component.NewID(factory.Type())}
	cfg := factory.CreateDefaultConfig()
	for _, signal := range []string{"logs", "metrics", "traces"} {
		t.Run(signal, func(t *testing.T) {
			var createData func() []pcommon.Map
			var consume func(context.Context) error
			var resourceMaps []pcommon.Map
			calls := 0
			wantErr := errors.New("downstream error")
			check := func(ctx context.Context) error {
				calls++
				auth := client.FromContext(ctx).Auth
				for _, attrs := range resourceMaps {
					if service, _ := attrs.Get("service.name"); service.Str() != "test-service" {
						t.Error("existing resource attribute was lost")
					}
					if auth == nil {
						if _, ok := attrs.Get("mtls.subject_cn"); ok {
							t.Error("sender-supplied identity survived missing authentication context")
						}
						continue
					}
					if got, _ := attrs.Get("mtls.subject_cn"); got.Str() != auth.GetAttribute("subject_cn") {
						t.Errorf("subject = %q", got.Str())
					}
					if got, _ := attrs.Get("mtls.san_uris"); !reflect.DeepEqual(got.AsRaw(), []any{"spiffe://test/one", "spiffe://test/two"}) {
						t.Errorf("URI SANs were not preserved as an array: %v", got.AsRaw())
					}
					if got, _ := attrs.Get("mtls.san_dns"); got.Type() != pcommon.ValueTypeSlice || got.Slice().Len() != 0 {
						t.Error("empty SAN list must remain an empty array")
					}
					if _, ok := attrs.Get("mtls.issuer"); ok {
						t.Error("missing verified field retained a sender-supplied value")
					}
				}
				return wantErr
			}
			var component processor.Logs // lifecycle/capabilities are checked on logs below
			switch signal {
			case "logs":
				next, _ := consumer.NewLogs(func(ctx context.Context, _ plog.Logs) error { return check(ctx) })
				p, err := factory.CreateLogs(context.Background(), settings, cfg, next)
				if err != nil {
					t.Fatal(err)
				}
				component = p
				var data plog.Logs
				createData = func() []pcommon.Map {
					data = plog.NewLogs()
					return []pcommon.Map{data.ResourceLogs().AppendEmpty().Resource().Attributes(), data.ResourceLogs().AppendEmpty().Resource().Attributes()}
				}
				consume = func(ctx context.Context) error { return p.ConsumeLogs(ctx, data) }
			case "metrics":
				next, _ := consumer.NewMetrics(func(ctx context.Context, _ pmetric.Metrics) error { return check(ctx) })
				p, err := factory.CreateMetrics(context.Background(), settings, cfg, next)
				if err != nil {
					t.Fatal(err)
				}
				var data pmetric.Metrics
				createData = func() []pcommon.Map {
					data = pmetric.NewMetrics()
					return []pcommon.Map{data.ResourceMetrics().AppendEmpty().Resource().Attributes(), data.ResourceMetrics().AppendEmpty().Resource().Attributes()}
				}
				consume = func(ctx context.Context) error { return p.ConsumeMetrics(ctx, data) }
			case "traces":
				next, _ := consumer.NewTraces(func(ctx context.Context, _ ptrace.Traces) error { return check(ctx) })
				p, err := factory.CreateTraces(context.Background(), settings, cfg, next)
				if err != nil {
					t.Fatal(err)
				}
				var data ptrace.Traces
				createData = func() []pcommon.Map {
					data = ptrace.NewTraces()
					return []pcommon.Map{data.ResourceSpans().AppendEmpty().Resource().Attributes(), data.ResourceSpans().AppendEmpty().Resource().Attributes()}
				}
				consume = func(ctx context.Context) error { return p.ConsumeTraces(ctx, data) }
			}
			if component != nil {
				if !component.Capabilities().MutatesData {
					t.Fatal("processor must advertise resource mutation")
				}
				if err := component.Start(context.Background(), nil); err != nil {
					t.Fatal(err)
				}
				defer component.Shutdown(context.Background())
			}
			// Reuse the processor across clients, then a request without context.
			for _, name := range []string{"client-one", "client-two", ""} {
				ctx := context.Background()
				if name != "" {
					ctx = client.NewContext(ctx, client.Info{Auth: authData{
						"subject_cn": name, "san_uris": []string{"spiffe://test/one", "spiffe://test/two"}, "san_dns": []string{},
					}})
				}
				resourceMaps = createData()
				for _, attrs := range resourceMaps {
					attrs.PutStr("service.name", "test-service")
					attrs.PutStr("mtls.subject_cn", "spoofed")
					attrs.PutStr("mtls.issuer", "spoofed issuer")
				}
				if err := consume(ctx); !errors.Is(err, wantErr) {
					t.Fatalf("downstream error = %v", err)
				}
			}
			if calls != 3 {
				t.Fatalf("downstream called %d times", calls)
			}
		})
	}
}

func TestCustomMappingAndConfigSnapshot(t *testing.T) {
	cfg := &Config{Attributes: map[string]string{"client.identity": "subject_cn"}}
	p, err := newProcessor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Attributes["client.identity"] = "issuer"
	ctx := client.NewContext(context.Background(), client.Info{Auth: authData{"subject_cn": "client", "issuer": "CA"}})
	attrs := pcommon.NewMap()
	values, _, err := p.values(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p.apply(attrs, values)
	if got, _ := attrs.Get("client.identity"); got.Str() != "client" {
		t.Fatalf("custom attribute = %v", got.AsRaw())
	}
	for _, cfg := range []*Config{nil, {Attributes: map[string]string{"": "subject_cn"}}, {Attributes: map[string]string{"test": " "}}} {
		if _, err := newProcessor(cfg); err == nil {
			t.Fatalf("accepted invalid config %#v", cfg)
		}
	}
}
