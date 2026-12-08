// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/url"
	"reflect"
	"testing"
	"time"

	"go.opentelemetry.io/collector/client"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

const allowedURI = "spiffe://cluster.local/ns/prod/sa/collector-agent"
const allowedDNS = "agent-01.internal.local"

func certificate(uris, dns []string, cn string) *x509.Certificate {
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: cn}, DNSNames: dns}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			panic(err)
		}
		cert.URIs = append(cert.URIs, u)
	}
	return cert
}

func verifiedContext(cert *x509.Certificate) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
			VerifiedChains: [][]*x509.Certificate{{cert}},
		}},
	})
}

func TestAuthenticate(t *testing.T) {
	m := &mtlsAuth{cfg: &Config{AllowedURIs: []string{allowedURI}, AllowedDNSNames: []string{allowedDNS}}}
	matching := certificate([]string{allowedURI}, []string{allowedDNS}, "display name")
	cases := []struct {
		name string
		ctx  context.Context
		ok   bool
	}{
		{"URI SAN", verifiedContext(certificate([]string{allowedURI}, nil, "")), true},
		{"DNS SAN", verifiedContext(certificate(nil, []string{allowedDNS}, "")), true},
		{"either list may match", verifiedContext(certificate([]string{"spiffe://other/agent"}, []string{allowedDNS}, "")), true},
		{"later SAN may match", verifiedContext(certificate([]string{"spiffe://other/agent", allowedURI}, nil, "")), true},
		{"unlisted", verifiedContext(certificate(nil, []string{"other.internal.local"}, "")), false},
		{"CN is not an identity", verifiedContext(certificate(nil, nil, allowedDNS)), false},
		{"no prefix matching", verifiedContext(certificate([]string{allowedURI + "/child"}, nil, "")), false},
		{"no wildcard matching", verifiedContext(certificate(nil, []string{"*.internal.local"}, "")), false},
		{"case sensitive", verifiedContext(certificate(nil, []string{"AGENT-01.internal.local"}, "")), false},
		{"no peer", context.Background(), false},
		{"nil peer", peer.NewContext(context.Background(), nil), false},
		{"no TLS", peer.NewContext(context.Background(), &peer.Peer{}), false},
		{"unverified peer cert", peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{matching}}}}), false},
		{"empty chain", peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}}}}), false},
		{"nil leaf", verifiedContext(nil), false},
		{"CA SAN cannot authorize leaf", peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{certificate(nil, nil, ""), matching}}}}}), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Headers must never substitute for a verified certificate.
			ctx, err := m.Authenticate(tc.ctx, map[string][]string{"x-forwarded-client-cert": {allowedURI}, "san_dns": {allowedDNS}})
			if (err == nil) != tc.ok {
				t.Fatalf("Authenticate error = %v, want success %v", err, tc.ok)
			}
			if !tc.ok && client.FromContext(ctx).Auth != nil {
				t.Fatal("failed authentication attached an identity")
			}
		})
	}
	ctx, cancel := context.WithCancel(verifiedContext(matching))
	cancel()
	if _, err := m.Authenticate(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled request: %v", err)
	}
	if _, err := (&mtlsAuth{cfg: &Config{}}).Authenticate(verifiedContext(matching), nil); err != nil {
		t.Fatalf("empty allowlist must accept a verified certificate: %v", err)
	}
}

func TestIdentityAndContext(t *testing.T) {
	cert := certificate([]string{allowedURI}, []string{allowedDNS}, "agent")
	cert.Raw = []byte("abc")
	cert.Issuer = pkix.Name{CommonName: "test-ca"}
	cert.SerialNumber = big.NewInt(42)
	cert.NotBefore = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cert.NotAfter = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	cert.IPAddresses = []net.IP{net.ParseIP("192.0.2.1")}
	cert.EmailAddresses = []string{"agent@example.com"}
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
	ctx := client.NewContext(verifiedContext(cert), client.Info{
		Addr: addr, Metadata: client.NewMetadata(map[string][]string{"tenant": {"example"}}),
	})
	m := &mtlsAuth{cfg: &Config{AllowedURIs: []string{allowedURI}}}
	result, err := m.Authenticate(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	info := client.FromContext(result)
	if info.Addr != addr || !reflect.DeepEqual(info.Metadata.Get("tenant"), []string{"example"}) {
		t.Fatal("receiver address or metadata was lost")
	}
	if _, ok := peer.FromContext(result); !ok {
		t.Fatal("peer context was lost")
	}
	want := map[string]any{
		"subject_cn": "agent", "san_uris": []string{allowedURI}, "san_dns": []string{allowedDNS},
		"subject": "CN=agent", "issuer": "CN=test-ca", "serial_number": "2a", "protocol": "grpc",
		"fingerprint_sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		"not_before":         "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
		"san_ips": []string{"192.0.2.1"}, "san_emails": []string{"agent@example.com"}, "unknown": nil,
	}
	for key, value := range want {
		if got := info.Auth.GetAttribute(key); !reflect.DeepEqual(got, value) {
			t.Errorf("%s = %#v, want %#v", key, got, value)
		}
	}
	if names := info.Auth.GetAttributeNames(); !reflect.DeepEqual(names, []string{"subject_cn", "san_uris", "san_dns", "subject", "issuer", "serial_number", "fingerprint_sha256", "not_before", "not_after", "san_ips", "san_emails", "protocol", "issuer_fingerprint_sha256"}) {
		t.Fatalf("attribute names = %v", names)
	}
	info.Auth.GetAttribute("san_dns").([]string)[0] = "mutated"
	if cert.DNSNames[0] != allowedDNS {
		t.Fatal("attributes exposed mutable certificate data")
	}
}

func TestFactoryAndValidation(t *testing.T) {
	factory := NewFactory()
	settings := extension.Settings{ID: component.NewID(factory.Type())}
	for _, cfg := range []*Config{nil, {AllowedURIs: []string{""}}, {AllowedDNSNames: []string{"  "}}} {
		if _, err := factory.Create(context.Background(), settings, cfg); err == nil {
			t.Fatalf("expected invalid config: %#v", cfg)
		}
	}
	for _, cfg := range []*Config{{}, {AllowedURIs: []string{allowedURI}}, {AllowedDNSNames: []string{allowedDNS}}} {
		ext, err := factory.Create(context.Background(), settings, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := ext.Start(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		if err := ext.Shutdown(context.Background()); err != nil {
			t.Fatal(err)
		}
		// Mutating the caller's config must not change active authorization.
		cfg.AllowedURIs = []string{"spiffe://other/agent"}
		if len(cfg.AllowedDNSNames) > 0 {
			cfg.AllowedDNSNames[0] = "other"
		}
		if _, err := ext.(*mtlsAuth).Authenticate(verifiedContext(certificate([]string{allowedURI}, []string{allowedDNS}, "")), nil); err != nil {
			t.Fatalf("configuration was not isolated: %v", err)
		}
	}
	if cfg := factory.CreateDefaultConfig().(*Config); cfg.Validate() != nil {
		t.Fatal("default configuration must accept an empty allowlist")
	}
}

func TestEmptyAllowlistStillRequiresVerifiedCertificate(t *testing.T) {
	m := &mtlsAuth{cfg: &Config{}}
	cert := certificate(nil, nil, "arbitrary-client")
	if _, err := m.Authenticate(verifiedContext(cert), nil); err != nil {
		t.Fatalf("certificate without SANs must be accepted without filters: %v", err)
	}
	for _, ctx := range []context.Context{
		context.Background(),
		peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}}}),
	} {
		if _, err := m.Authenticate(ctx, nil); err == nil {
			t.Fatal("empty allowlist must not bypass TLS verification")
		}
	}
}
