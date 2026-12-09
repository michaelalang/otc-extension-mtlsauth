// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"go.opentelemetry.io/collector/client"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

// Mutable certificate fixtures are deliberately separate from production's
// immutable identity snapshot.
type policyCertificate struct {
	cert     *x509.Certificate
	issuer   *x509.Certificate
	protocol string
}

func (p *policyCertificate) GetAttribute(name string) any {
	identity, err := newCertAuthData(p.cert, p.issuer, p.protocol)
	if err != nil {
		panic(err)
	}
	return identity.GetAttribute(name)
}
func (*policyCertificate) GetAttributeNames() []string { return (&certAuthData{}).GetAttributeNames() }

func policyIdentity() *policyCertificate {
	cert := certificate([]string{allowedURI, "spiffe://test/other"}, []string{allowedDNS, "other.example.test"}, "agent")
	cert.Raw = []byte("leaf DER")
	cert.Issuer = pkix.Name{CommonName: "trusted-ca"}
	cert.SerialNumber = big.NewInt(42)
	cert.NotBefore = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cert.NotAfter = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	cert.IPAddresses = []net.IP{net.ParseIP("192.0.2.1")}
	cert.EmailAddresses = []string{"agent@example.test"}
	return &policyCertificate{cert: cert, issuer: &x509.Certificate{Raw: []byte("issuer DER"), Subject: cert.Issuer}, protocol: "grpc"}
}

func policyContext(identity *policyCertificate) context.Context {
	chain := []*x509.Certificate{identity.cert}
	if identity.issuer != nil {
		chain = append(chain, identity.issuer)
	}
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{chain}}}})
}

func createAuth(t *testing.T, cfg *Config) *mtlsAuth {
	t.Helper()
	factory := NewFactory()
	ext, err := factory.Create(context.Background(), extension.Settings{ID: component.NewID(factory.Type())}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return ext.(*mtlsAuth)
}

func TestMatchEveryExposedField(t *testing.T) {
	identity := policyIdentity()
	for _, field := range identity.GetAttributeNames() {
		t.Run(field, func(t *testing.T) {
			var expected string
			switch value := identity.GetAttribute(field).(type) {
			case string:
				expected = value
			case []string:
				expected = value[len(value)-1]
			default:
				t.Fatalf("no matching representation for exposed field %q", field)
			}
			m := createAuth(t, &Config{Allow: []MatchRule{{field: {"no-match", expected}}}})
			ctx, err := m.Authenticate(policyContext(identity), nil)
			if err != nil {
				t.Fatalf("matching %s: %v", field, err)
			}
			if got := client.FromContext(ctx).Auth.GetAttribute("issuer_fingerprint_sha256"); got != identity.GetAttribute("issuer_fingerprint_sha256") {
				t.Fatalf("verified issuer fingerprint = %v", got)
			}
			m = createAuth(t, &Config{Allow: []MatchRule{{field: {"no-match"}}}})
			if _, err := m.Authenticate(policyContext(identity), nil); err == nil {
				t.Fatalf("nonmatching %s was accepted", field)
			}
		})
	}
}

func TestRuleCombinations(t *testing.T) {
	identity := policyIdentity()
	for _, tc := range []struct {
		name  string
		rules []MatchRule
		want  bool
	}{
		{"issuer and URI", []MatchRule{{"issuer": {"CN=trusted-ca"}, "san_uris": {allowedURI}}}, true},
		{"issuer alone", []MatchRule{{"issuer": {"CN=trusted-ca"}}}, true},
		{"URI cannot bypass wrong issuer", []MatchRule{{"issuer": {"CN=other-ca"}, "san_uris": {allowedURI}}}, false},
		{"issuer cannot bypass wrong URI", []MatchRule{{"issuer": {"CN=trusted-ca"}, "san_uris": {"spiffe://wrong"}}}, false},
		{"OR between rules", []MatchRule{{"issuer": {"CN=other-ca"}, "san_uris": {allowedURI}}, {"serial_number": {"2a"}}}, true},
		{"URI prefix is not a match", []MatchRule{{"san_uris": {"spiffe://cluster.local"}}}, false},
		{"DNS wildcard is literal", []MatchRule{{"san_dns": {"*.internal.local"}}}, false},
		{"case sensitive", []MatchRule{{"subject_cn": {"AGENT"}}}, false},
		{"protocol is trusted transport", []MatchRule{{"protocol": {"http"}}}, false},
		{"no filters", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := createAuth(t, &Config{Allow: tc.rules})
			_, err := m.Authenticate(policyContext(identity), map[string][]string{"protocol": {"http"}, "issuer": {"CN=other-ca"}})
			if (err == nil) != tc.want {
				t.Fatalf("error = %v, want allowed %v", err, tc.want)
			}
		})
	}
}

func TestIssuerScopeAndFingerprint(t *testing.T) {
	identity := policyIdentity()
	byName := createAuth(t, &Config{Allow: []MatchRule{{"issuer": {"CN=trusted-ca"}}}})
	byFingerprint := createAuth(t, &Config{Allow: []MatchRule{{"issuer_fingerprint_sha256": {identity.GetAttribute("issuer_fingerprint_sha256").(string)}}}})
	// The same issuer may issue different subjects, serial numbers and SANs.
	other := *identity
	other.cert = certificate(nil, nil, "another-client")
	other.cert.Issuer = identity.cert.Issuer
	other.cert.SerialNumber = big.NewInt(99)
	for _, m := range []*mtlsAuth{byName, byFingerprint} {
		if _, err := m.Authenticate(policyContext(&other), nil); err != nil {
			t.Fatal(err)
		}
	}
	// Names alone intentionally cannot distinguish two trusted CAs with the same DN.
	other.issuer = &x509.Certificate{Raw: []byte("different issuer DER"), Subject: identity.issuer.Subject}
	if _, err := byName.Authenticate(policyContext(&other), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := byFingerprint.Authenticate(policyContext(&other), nil); err == nil {
		t.Fatal("issuer fingerprint accepted a different CA with the same name")
	}
	other.issuer = nil
	if _, err := byFingerprint.Authenticate(policyContext(&other), nil); err == nil {
		t.Fatal("issuer fingerprint accepted an unavailable issuer")
	}
}

func TestRuleValidationAndSnapshot(t *testing.T) {
	for _, cfg := range []*Config{
		{Allow: []MatchRule{{}}},
		{Allow: []MatchRule{{"unknown": {"value"}}}},
		{Allow: []MatchRule{{"issuer": {}}}},
		{Allow: []MatchRule{{"issuer": {"CA"}}}, AllowedURIs: []string{allowedURI}},
		{Allow: []MatchRule{{"issuer": {"CA"}}}, AllowedDNSNames: []string{allowedDNS}},
	} {
		if err := cfg.Validate(); err == nil {
			t.Fatalf("accepted invalid policy: %#v", cfg)
		}
	}
	identity := policyIdentity()
	cfg := &Config{Allow: []MatchRule{{"issuer": {"CN=trusted-ca"}}}}
	m := createAuth(t, cfg)
	cfg.Allow[0]["issuer"][0] = "CN=wrong"
	cfg.Allow[0]["san_uris"] = []string{"spiffe://wrong"}
	cfg.Allow[0] = MatchRule{"protocol": {"http"}}
	if _, err := m.Authenticate(policyContext(identity), nil); err != nil {
		t.Fatalf("caller mutated active policy: %v", err)
	}
	if matchesRule(identity, MatchRule{}) {
		t.Fatal("invalid empty rule must fail closed")
	}
	// An explicit empty scalar value is a real match, not an unrestricted rule.
	identity.cert.Subject.CommonName = ""
	m = createAuth(t, &Config{Allow: []MatchRule{{"subject_cn": {""}}}})
	if _, err := m.Authenticate(policyContext(identity), nil); err != nil {
		t.Fatal(err)
	}
	identity.cert.Subject.CommonName = "agent"
	if _, err := m.Authenticate(policyContext(identity), nil); err == nil {
		t.Fatal("empty-string match accepted a non-empty field")
	}
}
