// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.opentelemetry.io/collector/client"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type testStream struct {
	grpc.ServerStream
	ctx  context.Context
	sent any
}

func (s *testStream) Context() context.Context { return s.ctx }
func (s *testStream) SendMsg(msg any) error    { s.sent = msg; return nil }

func TestGRPCMiddleware(t *testing.T) {
	m := createAuth(t, &Config{Allow: []MatchRule{{"issuer": {"CN=trusted-ca"}, "protocol": {"grpc"}}}})
	constructionCtx, cancel := context.WithCancel(context.Background())
	cancel()
	options, err := m.GetGRPCServerOptions(constructionCtx)
	if err != nil || len(options) != 2 {
		t.Fatalf("middleware options: %v, %v", options, err)
	}
	validCtx := policyContext(policyIdentity())
	canceledCtx, cancel := context.WithCancel(validCtx)
	cancel()
	deadlineCtx, cancel := context.WithDeadline(validCtx, time.Now().Add(-time.Hour))
	defer cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want codes.Code
	}{
		{"allowed", validCtx, codes.OK},
		{"missing TLS", context.Background(), codes.Unauthenticated},
		{"canceled", canceledCtx, codes.Canceled},
		{"deadline", deadlineCtx, codes.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			next := func(ctx context.Context, req any) (any, error) {
				called = true
				auth := client.FromContext(ctx).Auth
				if auth == nil || auth.GetAttribute("subject_cn") != "agent" || auth.GetAttribute("protocol") != "grpc" {
					t.Error("verified identity missing")
				}
				return req, nil
			}
			value, err := m.authenticateUnary(tc.ctx, "request", nil, next)
			if status.Code(err) != tc.want || called != (tc.want == codes.OK) {
				t.Fatalf("unary error %v, called %v", err, called)
			}
			if tc.want == codes.OK && value != "request" {
				t.Fatal("request was not forwarded")
			}
			called = false
			stream := &testStream{ctx: tc.ctx}
			err = m.authenticateStream("service", stream, nil, func(srv any, ss grpc.ServerStream) error {
				if srv != "service" {
					t.Error("service was not forwarded")
				}
				if _, err := next(ss.Context(), nil); err != nil {
					return err
				}
				return ss.SendMsg("response")
			})
			if status.Code(err) != tc.want || called != (tc.want == codes.OK) {
				t.Fatalf("stream error %v, called %v", err, called)
			}
			if tc.want == codes.OK && stream.sent != "response" {
				t.Fatal("stream methods were not forwarded")
			}
		})
	}
	want := errors.New("downstream error")
	if _, err := m.authenticateUnary(validCtx, nil, nil, func(context.Context, any) (any, error) { return nil, want }); err != want {
		t.Fatal(err)
	}
	if err := m.authenticateStream(nil, &testStream{ctx: validCtx}, nil, func(any, grpc.ServerStream) error { return want }); err != want {
		t.Fatal(err)
	}
}
