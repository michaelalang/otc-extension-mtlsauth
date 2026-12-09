// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"

	"go.opentelemetry.io/collector/client"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

type mtlsAuth struct {
	cfg *Config
}

// Go interfaces are structural: this satisfies both the older extension/auth.Server
// and the newer extension/extensionauth.Server without depending on either module.
// Importing the newer package would force newer Go/gRPC dependencies on old builds.
var _ interface {
	extension.Extension
	Authenticate(context.Context, map[string][]string) (context.Context, error)
} = (*mtlsAuth)(nil)

func (m *mtlsAuth) Start(_ context.Context, _ component.Host) error { return nil }
func (m *mtlsAuth) Shutdown(_ context.Context) error                { return nil }

func (m *mtlsAuth) Authenticate(ctx context.Context, _ map[string][]string) (context.Context, error) {
	if err := ctx.Err(); err != nil {
		return ctx, err
	}
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil || p.AuthInfo == nil {
		return ctx, errors.New("mtlsauth: missing gRPC peer TLS info; HTTP receivers must use mtlsauth middleware")
	}

	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return ctx, errors.New("mtlsauth: no verified client certificate chain")
	}
	return m.authenticateTLS(ctx, &tlsInfo.State, "grpc")
}

// authenticateTLS uses only the transport's verified chain. Legacy gRPC auth
// and both protocol middlewares share the same authorization policy.
func (m *mtlsAuth) authenticateTLS(ctx context.Context, state *tls.ConnectionState, protocol string) (context.Context, error) {
	if err := ctx.Err(); err != nil {
		return ctx, err
	}
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 || state.VerifiedChains[0][0] == nil {
		return ctx, errors.New("mtlsauth: no verified client certificate chain")
	}

	cert := state.VerifiedChains[0][0]
	var issuer *x509.Certificate
	if len(state.VerifiedChains[0]) > 1 {
		issuer = state.VerifiedChains[0][1]
	}
	identity, err := newCertAuthData(cert, issuer, protocol)
	if err != nil {
		return ctx, err
	}
	if !m.isAuthorized(identity) {
		return ctx, errors.New("mtlsauth: client certificate does not match the authorization policy")
	}
	if err := ctx.Err(); err != nil {
		return ctx, err
	}

	// Preserve receiver metadata while exposing the verified identity to processors.
	cl := client.FromContext(ctx)
	cl.Auth = identity
	return client.NewContext(ctx, cl), nil
}

func (m *mtlsAuth) isAuthorized(identity *certAuthData) bool {
	if len(m.cfg.Allow) > 0 {
		for _, rule := range m.cfg.Allow {
			if matchesRule(identity, rule) {
				return true
			}
		}
		return false
	}
	if len(m.cfg.AllowedURIs) == 0 && len(m.cfg.AllowedDNSNames) == 0 {
		return true
	}
	return matchesAttribute(identity.attributes["san_uris"], m.cfg.AllowedURIs) ||
		matchesAttribute(identity.attributes["san_dns"], m.cfg.AllowedDNSNames)
}

// Exposes cert attributes to processors (e.g., from_context: auth.subject_cn)
type certAuthData struct {
	attributes map[string]any
}

var _ client.AuthData = (*certAuthData)(nil)

func (c *certAuthData) GetAttribute(name string) any {
	if c == nil {
		return nil
	}
	value := c.attributes[name]
	if items, ok := value.([]string); ok {
		return slices.Clone(items)
	}
	return value
}

var certificateAttributeNames = []string{
	"subject_cn", "san_uris", "san_dns", "subject", "issuer", "serial_number",
	"fingerprint_sha256", "not_before", "not_after", "san_ips", "san_emails", "protocol",
	"issuer_fingerprint_sha256",
}

func (*certAuthData) GetAttributeNames() []string {
	return slices.Clone(certificateAttributeNames)
}
