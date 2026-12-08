// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"context"
	"net/http"
)

// This structurally implements extensionmiddleware.HTTPServer in Collector
// 0.147+. WrapHTTPHandlerFunc is a function alias upstream, so no dependency on
// the newer middleware module is needed for older gRPC-only builds.
var _ interface {
	GetHTTPHandler(context.Context) (func(context.Context, http.Handler) (http.Handler, error), error)
} = (*mtlsAuth)(nil)

// GetHTTPHandler authorizes the TLS client certificate from the HTTP request.
// Configure this through protocols.http.middlewares, not protocols.http.auth:
// the HTTP auth interface does not receive the request's TLS connection state.
func (m *mtlsAuth) GetHTTPHandler(_ context.Context) (func(context.Context, http.Handler) (http.Handler, error), error) {
	return func(_ context.Context, next http.Handler) (http.Handler, error) {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, err := m.authenticateTLS(r.Context(), r.TLS, "http")
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		}), nil
	}, nil
}
