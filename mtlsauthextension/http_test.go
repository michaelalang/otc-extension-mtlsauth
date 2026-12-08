// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/client"
)

func TestHTTPMiddleware(t *testing.T) {
	m := &mtlsAuth{cfg: &Config{AllowedURIs: []string{allowedURI}, AllowedDNSNames: []string{allowedDNS}}}
	allowed := certificate([]string{allowedURI}, []string{allowedDNS}, "agent")
	verified := func(cert *x509.Certificate) *tls.ConnectionState {
		return &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
	}
	cases := []struct {
		name     string
		state    *tls.ConnectionState
		canceled bool
		want     int
	}{
		{"URI SAN", verified(certificate([]string{allowedURI}, nil, "agent")), false, http.StatusNoContent},
		{"DNS SAN", verified(certificate(nil, []string{allowedDNS}, "agent")), false, http.StatusNoContent},
		{"unlisted", verified(certificate([]string{"spiffe://other/agent"}, nil, "agent")), false, http.StatusUnauthorized},
		{"CN only", verified(certificate(nil, nil, allowedDNS)), false, http.StatusUnauthorized},
		{"no TLS", nil, false, http.StatusUnauthorized},
		{"unverified certificate", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{allowed}}, false, http.StatusUnauthorized},
		{"empty chain", &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}}, false, http.StatusUnauthorized},
		{"nil leaf", verified(nil), false, http.StatusUnauthorized},
		{"canceled", verified(allowed), true, http.StatusUnauthorized},
	}
	// The construction context is not the lifetime of an individual request.
	constructionCtx, cancel := context.WithCancel(context.Background())
	wrap, err := m.GetHTTPHandler(constructionCtx)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			handler, err := wrap(constructionCtx, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				info := client.FromContext(r.Context())
				if info.Auth == nil || info.Auth.GetAttribute("subject_cn") != "agent" {
					t.Error("verified identity missing from request context")
				}
				if !reflect.DeepEqual(info.Metadata.Get("tenant"), []string{"test"}) {
					t.Error("existing client metadata lost")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			if err != nil {
				t.Fatal(err)
			}
			// Even a gRPC identity in the context must not override HTTP TLS state.
			ctx := client.NewContext(verifiedContext(allowed), client.Info{
				Metadata: client.NewMetadata(map[string][]string{"tenant": {"test"}}),
			})
			if tc.canceled {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			req := httptest.NewRequest(http.MethodPost, "https://localhost/v1/logs", strings.NewReader("{}"))
			req = req.WithContext(ctx)
			req.TLS = tc.state
			req.Header.Set("X-Forwarded-Client-Cert", allowedURI)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != tc.want {
				t.Fatalf("HTTP status %d, want %d: %s", response.Code, tc.want, response.Body.String())
			}
			if called != (tc.want == http.StatusNoContent) {
				t.Fatalf("downstream handler called = %v", called)
			}
		})
	}
}
