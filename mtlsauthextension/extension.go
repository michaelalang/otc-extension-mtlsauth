// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"
	"time"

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
	identity := &certAuthData{cert: cert, protocol: protocol}
	if len(state.VerifiedChains[0]) > 1 {
		identity.issuer = state.VerifiedChains[0][1]
	}
	if !m.isAuthorized(identity) {
		return ctx, errors.New("mtlsauth: client certificate does not match the authorization policy")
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
	for _, u := range identity.cert.URIs {
		if u != nil && slices.Contains(m.cfg.AllowedURIs, u.String()) {
			return true
		}
	}
	for _, dns := range identity.cert.DNSNames {
		if slices.Contains(m.cfg.AllowedDNSNames, dns) {
			return true
		}
	}
	return false
}

// Exposes cert attributes to processors (e.g., from_context: auth.subject_cn)
type certAuthData struct {
	cert     *x509.Certificate
	issuer   *x509.Certificate
	protocol string
}

var _ client.AuthData = (*certAuthData)(nil)

func (c *certAuthData) GetAttribute(name string) any {
	switch name {
	case "protocol":
		return c.protocol
	case "subject":
		return c.cert.Subject.String()
	case "subject_cn":
		return c.cert.Subject.CommonName
	case "issuer":
		return c.cert.Issuer.String()
	case "issuer_fingerprint_sha256":
		if c.issuer == nil || len(c.issuer.Raw) == 0 {
			return nil
		}
		return certificateFingerprint(c.issuer)
	case "serial_number":
		if c.cert.SerialNumber != nil {
			return c.cert.SerialNumber.Text(16)
		}
		return ""
	case "fingerprint_sha256":
		if len(c.cert.Raw) == 0 {
			return ""
		}
		return certificateFingerprint(c.cert)
	case "not_before":
		return c.cert.NotBefore.UTC().Format(time.RFC3339)
	case "not_after":
		return c.cert.NotAfter.UTC().Format(time.RFC3339)
	case "san_uris":
		uris := make([]string, len(c.cert.URIs))
		for i, u := range c.cert.URIs {
			uris[i] = u.String()
		}
		return uris
	case "san_dns":
		return slices.Clone(c.cert.DNSNames)
	case "san_ips":
		ips := make([]string, len(c.cert.IPAddresses))
		for i, ip := range c.cert.IPAddresses {
			ips[i] = ip.String()
		}
		return ips
	case "san_emails":
		return slices.Clone(c.cert.EmailAddresses)
	}
	return nil
}

var certificateAttributeNames = []string{
	"subject_cn", "san_uris", "san_dns", "subject", "issuer", "serial_number",
	"fingerprint_sha256", "not_before", "not_after", "san_ips", "san_emails", "protocol",
	"issuer_fingerprint_sha256",
}

func (*certAuthData) GetAttributeNames() []string {
	return slices.Clone(certificateAttributeNames)
}

func certificateFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}
