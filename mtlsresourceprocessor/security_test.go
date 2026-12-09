// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsresourceprocessor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"go.opentelemetry.io/collector/client"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor"
)

type panicAuth struct{}

func (*panicAuth) GetAttribute(string) any     { panic("sensitive untrusted payload") }
func (*panicAuth) GetAttributeNames() []string { return nil }

type callbackAuth func(string) any

func (f callbackAuth) GetAttribute(s string) any { return f(s) }
func (callbackAuth) GetAttributeNames() []string { return nil }

func signalRequest(t *testing.T, signal string, p *resourceProcessor, count int, next func() error) ([]pcommon.Map, func(context.Context) error) {
	t.Helper()
	attrs := make([]pcommon.Map, count)
	switch signal {
	case "logs":
		data := plog.NewLogs()
		for i := range attrs {
			attrs[i] = data.ResourceLogs().AppendEmpty().Resource().Attributes()
		}
		sink, _ := consumer.NewLogs(func(context.Context, plog.Logs) error { return next() })
		processor := &logsProcessor{resourceProcessor: p, next: sink}
		return attrs, func(ctx context.Context) error { return processor.ConsumeLogs(ctx, data) }
	case "metrics":
		data := pmetric.NewMetrics()
		for i := range attrs {
			attrs[i] = data.ResourceMetrics().AppendEmpty().Resource().Attributes()
		}
		sink, _ := consumer.NewMetrics(func(context.Context, pmetric.Metrics) error { return next() })
		processor := &metricsProcessor{resourceProcessor: p, next: sink}
		return attrs, func(ctx context.Context) error { return processor.ConsumeMetrics(ctx, data) }
	case "traces":
		data := ptrace.NewTraces()
		for i := range attrs {
			attrs[i] = data.ResourceSpans().AppendEmpty().Resource().Attributes()
		}
		sink, _ := consumer.NewTraces(func(context.Context, ptrace.Traces) error { return next() })
		processor := &tracesProcessor{resourceProcessor: p, next: sink}
		return attrs, func(ctx context.Context) error { return processor.ConsumeTraces(ctx, data) }
	default:
		t.Fatal("unknown signal")
		return nil, nil
	}
}

func TestUnsafeIdentityAllSignals(t *testing.T) {
	var typedNil *panicAuth
	cases := map[string]client.AuthData{
		"oversized scalar": authData{"subject_cn": strings.Repeat("x", maxValueBytes+1)},
		"NUL":              authData{"subject_cn": "private\x00payload"},
		"invalid UTF8":     authData{"subject_cn": "private\xffpayload"},
		"line injection":   authData{"subject_cn": "private\r\npayload"},
		"bidi":             authData{"subject_cn": "private\u202epayload"},
		"binary":           authData{"subject_cn": []byte{0, 255}},
		"nested":           authData{"subject_cn": map[string]any{"nested": "value"}},
		"array count":      authData{"subject_cn": make([]string, maxArrayItems+1)},
		"array item":       authData{"subject_cn": []string{"safe", strings.Repeat("x", maxValueBytes+1)}},
		"array binary":     authData{"subject_cn": []string{"safe", "private\x00payload"}},
		"identity budget":  authData{"subject_cn": strings.Split(strings.Repeat(strings.Repeat("x", maxValueBytes)+",", 8), ",")},
		"provider panic":   &panicAuth{}, "typed nil": typedNil,
	}
	for _, signal := range []string{"logs", "metrics", "traces"} {
		for name, auth := range cases {
			t.Run(signal+"/"+name, func(t *testing.T) {
				p, err := newProcessor(&Config{})
				if err != nil {
					t.Fatal(err)
				}
				attrs, consume := signalRequest(t, signal, p, 2, func() error { t.Error("unsafe identity forwarded"); return nil })
				for _, a := range attrs {
					a.PutStr("mtls.subject_cn", "sender-supplied")
				}
				err = consume(client.NewContext(context.Background(), client.Info{Auth: auth}))
				if !consumererror.IsPermanent(err) || !errors.Is(err, errUnsafeIdentity) {
					t.Fatalf("want permanent rejection: %v", err)
				}
				if strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "sensitive") {
					t.Fatal("identity leaked in error")
				}
				for _, a := range attrs {
					if v, _ := a.Get("mtls.subject_cn"); v.Str() != "sender-supplied" {
						t.Fatal("rejected batch was partially mutated")
					}
				}
			})
		}
	}
}

func TestEnrichmentLimitsAllSignals(t *testing.T) {
	for _, signal := range []string{"logs", "metrics", "traces"} {
		for _, kind := range []string{"resources", "per-resource attributes", "total attributes", "amplification"} {
			t.Run(signal+"/"+kind, func(t *testing.T) {
				p, _ := newProcessor(&Config{Attributes: map[string]string{"identity": "subject_cn"}})
				count := 2
				auth := authData{"subject_cn": "agent"}
				switch kind {
				case "resources":
					count = maxResources + 1
				case "total attributes":
					count = maxBatchAttributes/maxResourceAttributes + 1
				case "amplification":
					count = 1024
					auth["subject_cn"] = []string{strings.Repeat("x", 4096), strings.Repeat("y", 4096)}
				}
				attrs, consume := signalRequest(t, signal, p, count, func() error { t.Error("oversized enrichment forwarded"); return nil })
				for _, a := range attrs {
					if kind == "per-resource attributes" || kind == "total attributes" {
						n := maxResourceAttributes
						if kind == "per-resource attributes" {
							n++
						}
						for i := 0; i < n; i++ {
							a.PutStr(fmt.Sprint(i), "x")
						}
					}
				}
				err := consume(client.NewContext(context.Background(), client.Info{Auth: auth}))
				if !consumererror.IsPermanent(err) || !errors.Is(err, errEnrichmentLimit) {
					t.Fatalf("want permanent size error, got %v", err)
				}
				for _, a := range attrs {
					if _, ok := a.Get("identity"); ok {
						t.Fatal("partially enriched rejected batch")
					}
				}
			})
		}
	}
}

func TestProcessorCancellationAndConcurrency(t *testing.T) {
	p, _ := newProcessor(&Config{})
	for _, signal := range []string{"logs", "metrics", "traces"} {
		t.Run(signal, func(t *testing.T) {
			_, consume := signalRequest(t, signal, p, 2, func() error { t.Error("canceled data forwarded"); return nil })
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := consume(ctx); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			ctx, cancel = context.WithCancel(context.Background())
			defer cancel()
			auth := callbackAuth(func(string) any { cancel(); return "value" })
			if err := consume(client.NewContext(ctx, client.Info{Auth: auth})); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		})
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("client-%d", i)
			attrs, consume := signalRequest(t, "logs", p, 2, func() error { return nil })
			if err := consume(client.NewContext(context.Background(), client.Info{Auth: authData{"subject_cn": name}})); err != nil {
				t.Error(err)
				return
			}
			for _, a := range attrs {
				if v, _ := a.Get("mtls.subject_cn"); v.Str() != name {
					t.Error("cross-client identity leak")
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestProcessorConfigAndAcceptedBoundaries(t *testing.T) {
	tooMany := map[string]string{}
	for i := 0; i <= maxMappings; i++ {
		tooMany[fmt.Sprint(i)] = "subject_cn"
	}
	for _, mapping := range []map[string]string{tooMany, {strings.Repeat("x", maxKeyBytes+1): "subject_cn"}, {"test": strings.Repeat("x", maxSourceBytes+1)}, {"test\x00": "subject_cn"}, {"test": "source\xff"}} {
		if _, err := newProcessor(&Config{Attributes: mapping}); err == nil {
			t.Fatal("unsafe mapping accepted")
		}
	}
	p, err := newProcessor(&Config{Attributes: map[string]string{strings.Repeat("k", maxKeyBytes): strings.Repeat("s", maxSourceBytes)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.attributes) != 1 {
		t.Fatal("boundary mapping lost")
	}
	p, _ = newProcessor(&Config{Attributes: map[string]string{"identity": "subject_cn"}})
	for _, value := range []any{"日本", strings.Repeat("x", maxValueBytes), make([]string, maxArrayItems), []string{}} {
		attrs, consume := signalRequest(t, "logs", p, 1, func() error { return nil })
		if err := consume(client.NewContext(context.Background(), client.Info{Auth: authData{"subject_cn": value}})); err != nil {
			t.Fatal(err)
		}
		if _, ok := attrs[0].Get("identity"); !ok {
			t.Fatal("valid identity lost")
		}
	}
	_, consume := signalRequest(t, "logs", p, maxResources, func() error { return nil })
	if err := consume(client.NewContext(context.Background(), client.Info{Auth: authData{"subject_cn": "agent"}})); err != nil {
		t.Fatal(err)
	}
}

func TestDownstreamPanicsAreNotSwallowed(t *testing.T) {
	p, _ := newProcessor(&Config{})
	_, consume := signalRequest(t, "logs", p, 1, func() error { panic("downstream") })
	defer func() {
		if recover() != "downstream" {
			t.Fatal("downstream panic was hidden")
		}
	}()
	_ = consume(context.Background())
}

func FuzzResourceAttributes(f *testing.F) {
	for _, s := range []string{"agent", "日本", "", "\x00\xff", strings.Repeat("x", maxValueBytes+1)} {
		f.Add(s, uint8(2), uint8(0))
		f.Add(s, uint8(129), uint8(1))
	}
	f.Fuzz(func(t *testing.T, s string, count, kind uint8) {
		if len(s) > 64*1024 {
			t.Skip()
		}
		p, _ := newProcessor(&Config{Attributes: map[string]string{"identity": "subject_cn"}})
		var value any = s
		if kind%3 == 1 {
			items := make([]string, int(count))
			for i := range items {
				items[i] = s
			}
			value = items
		} else if kind%3 == 2 {
			value = []byte(s)
		}
		forwarded := false
		attrs, consume := signalRequest(t, "logs", p, 2, func() error { forwarded = true; return nil })
		for _, a := range attrs {
			a.PutStr("identity", "spoofed")
		}
		err := consume(client.NewContext(context.Background(), client.Info{Auth: authData{"subject_cn": value}}))
		if err != nil {
			if forwarded || !consumererror.IsPermanent(err) {
				t.Fatal("invalid rejection")
			}
			for _, a := range attrs {
				if v, _ := a.Get("identity"); v.Str() != "spoofed" {
					t.Fatal("partial mutation")
				}
			}
			return
		}
		if !forwarded {
			t.Fatal("valid data not forwarded")
		}
		for _, a := range attrs {
			v, ok := a.Get("identity")
			if !ok {
				t.Fatal("missing value")
			}
			if v.Type() == pcommon.ValueTypeStr && !safeText(v.Str(), maxValueBytes) {
				t.Fatal("unsafe string exported")
			}
		}
	})
}

func TestFactoriesRejectUnsafeConfig(t *testing.T) {
	factory := NewFactory()
	settings := processor.Settings{ID: component.NewID(factory.Type())}
	cfg := &Config{Attributes: map[string]string{"bad\x00key": "subject_cn"}}
	if p, err := factory.CreateLogs(context.Background(), settings, cfg, nil); p != nil || err == nil {
		t.Fatal("logs accepted unsafe config")
	}
	if p, err := factory.CreateMetrics(context.Background(), settings, cfg, nil); p != nil || err == nil {
		t.Fatal("metrics accepted unsafe config")
	}
	if p, err := factory.CreateTraces(context.Background(), settings, cfg, nil); p != nil || err == nil {
		t.Fatal("traces accepted unsafe config")
	}
}

func TestScalarBudgetAndLastCallbackCancellation(t *testing.T) {
	p, _ := newProcessor(&Config{})
	ctx := client.NewContext(context.Background(), client.Info{Auth: callbackAuth(func(string) any { return strings.Repeat("x", maxValueBytes) })})
	if _, _, err := p.values(ctx); !errors.Is(err, errUnsafeIdentity) {
		t.Fatalf("scalar identity budget: %v", err)
	}
	p, _ = newProcessor(&Config{Attributes: map[string]string{"identity": "subject_cn"}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = client.NewContext(ctx, client.Info{Auth: callbackAuth(func(string) any { cancel(); return "value" })})
	if _, _, err := p.values(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("last callback cancellation: %v", err)
	}
	if _, _, err := p.values(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("already canceled: %v", err)
	}
}
