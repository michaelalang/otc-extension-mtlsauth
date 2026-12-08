// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"context"
	"errors"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Structurally implements extensionmiddleware.GRPCServer in Collector 0.147+
// without raising the dependency baseline of the legacy auth interface.
var _ interface {
	GetGRPCServerOptions(context.Context) ([]grpc.ServerOption, error)
} = (*mtlsAuth)(nil)

// GetGRPCServerOptions protects unary and streaming RPCs and carries verified
// identity into their handlers. Chain options preserve the Collector's own
// interceptors (including client address and metadata propagation).
func (m *mtlsAuth) GetGRPCServerOptions(_ context.Context) ([]grpc.ServerOption, error) {
	return []grpc.ServerOption{
		grpc.ChainUnaryInterceptor(m.authenticateUnary),
		grpc.ChainStreamInterceptor(m.authenticateStream),
	}, nil
}

func (m *mtlsAuth) authenticateUnary(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
	ctx, err := m.Authenticate(ctx, nil)
	if err != nil {
		return nil, grpcAuthError(err)
	}
	return next(ctx, req)
}

func (m *mtlsAuth) authenticateStream(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, next grpc.StreamHandler) error {
	ctx, err := m.Authenticate(stream.Context(), nil)
	if err != nil {
		return grpcAuthError(err)
	}
	return next(srv, &authenticatedStream{ServerStream: stream, ctx: ctx})
}

type authenticatedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *authenticatedStream) Context() context.Context { return s.ctx }

func grpcAuthError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(err).Err()
	}
	return status.Error(codes.Unauthenticated, err.Error())
}
