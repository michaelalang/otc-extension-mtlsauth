// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/client"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type hostileDNValue struct{}

func (hostileDNValue) String() string { panic("untrusted String method invoked") }

func TestUnsafeCertificatesRejectedOnEveryTransport(t *testing.T) {
	cases := map[string]func(*x509.Certificate){
		"DN preformat budget": func(c *x509.Certificate) {
			c.Subject.Organization = []string{strings.Repeat("x", maxFieldBytes), strings.Repeat("x", maxFieldBytes), strings.Repeat("x", maxFieldBytes), strings.Repeat("x", maxFieldBytes), strings.Repeat("x", maxFieldBytes)}
		},
		"DN list count":  func(c *x509.Certificate) { c.Subject.Names = make([]pkix.AttributeTypeAndValue, maxNameEntries+1) },
		"DN serial text": func(c *x509.Certificate) { c.Subject.SerialNumber = "private\x00payload" },
		"OID negative arc": func(c *x509.Certificate) {
			c.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, -1}, Value: "value"}}
		},
		"URI aggregate": func(c *x509.Certificate) {
			c.URIs = []*url.URL{{Host: strings.Repeat("x", maxFieldBytes), Path: strings.Repeat("y", maxFieldBytes)}}
		},
		"raw DER":         func(c *x509.Certificate) { c.Raw = make([]byte, maxCertificateBytes+1) },
		"CN size":         func(c *x509.Certificate) { c.Subject.CommonName = strings.Repeat("x", maxFieldBytes+1) },
		"CN binary":       func(c *x509.Certificate) { c.Subject.CommonName = "private\x00payload" },
		"CN invalid UTF8": func(c *x509.Certificate) { c.Subject.CommonName = "private\xffpayload" },
		"CN newline":      func(c *x509.Certificate) { c.Subject.CommonName = "private\r\npayload" },
		"CN bidi":         func(c *x509.Certificate) { c.Subject.CommonName = "private\u202epayload" },
		"issuer":          func(c *x509.Certificate) { c.Issuer.Organization = []string{"private\x1bpayload"} },
		"DN aggregate":    func(c *x509.Certificate) { c.Subject.Organization = []string{strings.Repeat("x", maxFieldBytes)} },
		"DN entries":      func(c *x509.Certificate) { c.Subject.Country = make([]string, maxNameEntries+1) },
		"DN raw": func(c *x509.Certificate) {
			c.Subject.Names = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 3}, Value: asn1.RawValue{Bytes: []byte{0, 255}}}}
		},
		"DN callback": func(c *x509.Certificate) {
			c.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 3}, Value: hostileDNValue{}}}
		},
		"OID size": func(c *x509.Certificate) {
			c.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: make(asn1.ObjectIdentifier, maxOIDParts+1), Value: "value"}}
		},
		"OID invalid": func(c *x509.Certificate) {
			c.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{3, 2}, Value: "value"}}
		},
		"nil URI": func(c *x509.Certificate) { c.URIs = append(c.URIs, nil) },
		"URI size": func(c *x509.Certificate) {
			c.URIs = []*url.URL{{Scheme: "spiffe", Host: strings.Repeat("x", maxFieldBytes+1)}}
		},
		"URI escaped expansion": func(c *x509.Certificate) {
			c.URIs = []*url.URL{{Scheme: "spiffe", Path: strings.Repeat(" ", maxFieldBytes/2)}}
		},
		"URI userinfo": func(c *x509.Certificate) {
			c.URIs = []*url.URL{{Scheme: "spiffe", Host: "test", User: url.UserPassword("private", "\x00")}}
		},
		"URI decoded binary": func(c *x509.Certificate) { c.URIs = []*url.URL{{Scheme: "spiffe", Host: "test", Path: "/\x00"}} },
		"DNS size":           func(c *x509.Certificate) { c.DNSNames = []string{strings.Repeat("x", maxFieldBytes+1)} },
		"DNS binary":         func(c *x509.Certificate) { c.DNSNames = []string{"private\x00payload"} },
		"SAN count":          func(c *x509.Certificate) { c.DNSNames = make([]string, maxSANs+1) },
		"SAN combined count": func(c *x509.Certificate) { c.DNSNames = make([]string, maxSANs); c.EmailAddresses = []string{"x@test"} },
		"identity budget": func(c *x509.Certificate) {
			c.DNSNames = []string{strings.Repeat("x", maxFieldBytes), strings.Repeat("y", maxFieldBytes), strings.Repeat("z", maxFieldBytes), strings.Repeat("w", maxFieldBytes)}
		},
		"email invalid UTF8": func(c *x509.Certificate) { c.EmailAddresses = []string{"private\xffpayload"} },
		"IP nil":             func(c *x509.Certificate) { c.IPAddresses = []net.IP{nil} },
		"IP size":            func(c *x509.Certificate) { c.IPAddresses = []net.IP{make([]byte, maxFieldBytes)} },
		"serial size":        func(c *x509.Certificate) { c.SerialNumber = new(big.Int).Lsh(big.NewInt(1), maxSerialBytes*8) },
		"serial negative":    func(c *x509.Certificate) { c.SerialNumber = big.NewInt(-1) },
		"date out of range":  func(c *x509.Certificate) { c.NotAfter = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cert := certificate([]string{allowedURI}, []string{allowedDNS}, "agent")
			mutate(cert)
			for _, cfg := range []*Config{{}, {AllowedURIs: []string{allowedURI}}} {
				m := createAuth(t, cfg)
				ctx := verifiedContext(cert)
				if _, err := m.Authenticate(ctx, nil); !errors.Is(err, errInvalidIdentity) {
					t.Fatalf("legacy auth: %v", err)
				}
				if _, err := m.authenticateUnary(ctx, nil, nil, func(context.Context, any) (any, error) { t.Error("unsafe unary request forwarded"); return nil, nil }); status.Code(err) != codes.Unauthenticated {
					t.Fatal(err)
				}
				if err := m.authenticateStream(nil, &testStream{ctx: ctx}, nil, func(any, grpc.ServerStream) error { t.Error("unsafe stream forwarded"); return nil }); status.Code(err) != codes.Unauthenticated {
					t.Fatal(err)
				}
				wrap, _ := m.GetHTTPHandler(context.Background())
				handler, _ := wrap(context.Background(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unsafe HTTP request forwarded") }))
				req := httptest.NewRequest(http.MethodPost, "https://localhost/v1/logs", nil)
				req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, req)
				if response.Code != http.StatusUnauthorized || response.Body.String() != errInvalidIdentity.Error()+"\n" {
					t.Fatalf("unsafe/error disclosure response: %q", response.Body.String())
				}
			}
		})
	}
}

func TestIdentityBoundsAndSnapshot(t *testing.T) {
	for name, mutate := range map[string]func(*x509.Certificate){
		"Unicode": func(c *x509.Certificate) { c.Subject.CommonName = "München-日本" },
		"binary signatures and extensions": func(c *x509.Certificate) {
			c.Raw = []byte{0, 255}
			c.Signature = []byte{0, 255}
			c.Extensions = []pkix.Extension{{Value: []byte{0, 255}}}
		},
		"DER boundary":   func(c *x509.Certificate) { c.Raw = make([]byte, maxCertificateBytes) },
		"field boundary": func(c *x509.Certificate) { c.DNSNames = []string{strings.Repeat("x", maxFieldBytes)} },
		"SAN boundary":   func(c *x509.Certificate) { c.URIs = nil; c.DNSNames = make([]string, maxSANs) },
		"serial boundary": func(c *x509.Certificate) {
			c.SerialNumber = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), maxSerialBytes*8), big.NewInt(1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			cert := certificate([]string{allowedURI}, []string{allowedDNS}, "agent")
			mutate(cert)
			if _, err := newCertAuthData(cert, nil, "grpc"); err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, err := newCertAuthData(nil, nil, "grpc"); err == nil {
		t.Fatal("nil cert accepted")
	}
	if _, err := newCertAuthData(certificate(nil, nil, "agent"), nil, "forged"); err == nil {
		t.Fatal("unknown protocol accepted")
	}
	if _, err := newCertAuthData(certificate(nil, nil, "agent"), &x509.Certificate{Raw: make([]byte, maxCertificateBytes+1)}, "grpc"); err == nil {
		t.Fatal("oversized issuer accepted")
	}
	cert := certificate([]string{allowedURI}, []string{allowedDNS}, "agent")
	identity, err := newCertAuthData(cert, nil, "grpc")
	if err != nil {
		t.Fatal(err)
	}
	cert.Subject.CommonName = "changed"
	cert.DNSNames[0] = "changed"
	cert.URIs[0].Host = "changed"
	if identity.GetAttribute("subject_cn") != "agent" || !reflect.DeepEqual(identity.GetAttribute("san_dns"), []string{allowedDNS}) || !reflect.DeepEqual(identity.GetAttribute("san_uris"), []string{allowedURI}) {
		t.Fatal("certificate mutation changed identity")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				identity.GetAttribute("san_dns").([]string)[0] = "changed"
				identity.GetAttributeNames()[0] = "changed"
			}
		}()
	}
	wg.Wait()
	if !reflect.DeepEqual(identity.GetAttribute("san_dns"), []string{allowedDNS}) {
		t.Fatal("attribute mutation changed identity")
	}
	var nilIdentity *certAuthData
	if nilIdentity.GetAttribute("subject") != nil {
		t.Fatal("nil identity")
	}
}

func TestPolicySafetyLimits(t *testing.T) {
	for name, cfg := range map[string]*Config{
		"nil": nil, "rules": {Allow: make([]MatchRule, maxPolicyRules+1)},
		"values":          {AllowedDNSNames: make([]string, maxPolicyValues+1)},
		"field":           {Allow: []MatchRule{{strings.Repeat("x", 65): {"test"}}}},
		"value bytes":     {AllowedURIs: []string{strings.Repeat("x", maxFieldBytes+1)}},
		"binary":          {Allow: []MatchRule{{"subject_cn": {"private\x00payload"}}}},
		"Unicode control": {AllowedDNSNames: []string{"test\u202e"}},
		"total bytes":     {AllowedDNSNames: strings.Split(strings.Repeat(strings.Repeat("x", maxFieldBytes)+",", 65), ",")},
	} {
		t.Run(name, func(t *testing.T) {
			if err := cfg.Validate(); err == nil {
				t.Fatal("unsafe policy accepted")
			}
		})
	}
	cfg := &Config{AllowedDNSNames: make([]string, maxPolicyValues)}
	for i := range cfg.AllowedDNSNames {
		cfg.AllowedDNSNames[i] = "x"
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg = &Config{Allow: make([]MatchRule, maxPolicyRules)}
	for i := range cfg.Allow {
		cfg.Allow[i] = MatchRule{"subject_cn": {""}}
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (&Config{Allow: []MatchRule{{"subject_cn": {"日本"}}}}).Validate(); err != nil {
		t.Fatal(err)
	}
}

func FuzzCertificateFields(f *testing.F) {
	for _, s := range []string{"agent", "", "\x00\xff", "\r\n", "日本", "\u202e", strings.Repeat("x", maxFieldBytes+1)} {
		f.Add(s, uint8(0))
		f.Add(s, uint8(3))
	}
	f.Fuzz(func(t *testing.T, s string, mode uint8) {
		if len(s) > maxCertificateBytes+1 {
			t.Skip()
		}
		c := certificate(nil, nil, "agent")
		switch mode % 7 {
		case 0:
			c.Subject.CommonName = s
		case 1:
			c.Issuer.Organization = []string{s}
		case 2:
			c.DNSNames = []string{s}
		case 3:
			if u, err := url.Parse(s); err == nil {
				c.URIs = []*url.URL{u}
			} else {
				c.URIs = []*url.URL{nil}
			}
		case 4:
			c.EmailAddresses = []string{s}
		case 5:
			c.IPAddresses = []net.IP{[]byte(s)}
		case 6:
			c.Subject.Names = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 3}, Value: s}}
		}
		a, err := newCertAuthData(c, nil, "grpc")
		if err != nil {
			return
		}
		for _, key := range a.GetAttributeNames() {
			switch v := a.GetAttribute(key).(type) {
			case string:
				if !safeText(v, maxFieldBytes) {
					t.Fatal("unsafe scalar escaped")
				}
			case []string:
				for _, s := range v {
					if !safeText(s, maxFieldBytes) {
						t.Fatal("unsafe array escaped")
					}
				}
			}
		}
		if _, err := createAuth(t, &Config{}).Authenticate(verifiedContext(c), nil); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzCertificateDER(f *testing.F) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(2000000000, 0)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(der)
	f.Add([]byte{0, 255})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxCertificateBytes {
			t.Skip()
		}
		c, err := x509.ParseCertificate(data)
		if err != nil {
			return
		}
		// Parsing alone never authenticates: this exercises only identity extraction.
		a, err := newCertAuthData(c, nil, "http")
		if err != nil {
			return
		}
		for _, key := range a.GetAttributeNames() {
			_ = a.GetAttribute(key)
		}
		if client.AuthData(a) == nil {
			t.Fatal("missing identity")
		}
	})
}
