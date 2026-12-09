// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

// This file is copied into the generated Collector module by scripts/integration.sh.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/client"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configgrpc"
	"go.opentelemetry.io/collector/config/confighttp"
	"go.opentelemetry.io/collector/config/configtls"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/extension"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

const testURI = "spiffe://cluster.local/ns/prod/sa/collector-agent"
const testDNS = "agent-01.internal.local"

type testHost map[component.ID]component.Component

func (h testHost) GetExtensions() map[component.ID]component.Component { return h }

type identityServer struct {
	healthpb.UnimplementedHealthServer
}

func (*identityServer) Check(ctx context.Context, _ *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
	info := client.FromContext(ctx)
	if info.Auth == nil || info.Auth.GetAttribute("subject_cn") != "test-client" {
		return nil, status.Error(codes.Internal, "verified identity did not reach the handler")
	}
	return &healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_SERVING}, nil
}

func (s *identityServer) Watch(req *healthpb.HealthCheckRequest, stream healthpb.Health_WatchServer) error {
	response, err := s.Check(stream.Context(), req)
	if err != nil {
		return err
	}
	return stream.Send(response)
}

type testCert struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	keyPEM  []byte
	pair    tls.Certificate
}

func issue(t *testing.T, parent *testCert, cn string, dns, uris []string, expired bool) *testCert {
	t.Helper()
	return issueWithSubject(t, parent, pkix.Name{CommonName: cn}, dns, uris, expired)
}

func issueWithSubject(t *testing.T, parent *testCert, subject pkix.Name, dns, uris []string, expired bool) *testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: serial, Subject: subject,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, DNSNames: dns,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	if expired {
		cert.NotAfter = time.Now().Add(-time.Minute)
	}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		cert.URIs = append(cert.URIs, u)
	}
	issuer, issuerKey := cert, key
	if parent == nil {
		cert.IsCA, cert.BasicConstraintsValid = true, true
		cert.KeyUsage |= x509.KeyUsageCertSign
	} else {
		issuer, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	result := &testCert{cert: cert, key: key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
	result.pair, err = tls.X509KeyPair(result.certPEM, result.keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestCollectorMTLS(t *testing.T) {
	t.Run("auth", func(t *testing.T) { testCollectorGRPC(t, false) })
	t.Run("middleware", func(t *testing.T) {
		if _, ok := reflect.TypeOf(configgrpc.ServerConfig{}).FieldByName("Middlewares"); !ok {
			t.Skip("this Collector predates gRPC middleware support")
		}
		testCollectorGRPC(t, true)
	})
}

func testCollectorGRPC(t *testing.T, middleware bool) {
	ca := issue(t, nil, "test-ca", nil, nil, false)
	serverCert := issue(t, ca, "localhost", []string{"localhost"}, nil, false)
	foreignCA := issue(t, nil, "untrusted-ca", nil, nil, false)
	dir := t.TempDir()
	for name, data := range map[string][]byte{"ca.crt": ca.certPEM, "server.crt": serverCert.certPEM, "server.key": serverCert.keyPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	factories, err := components()
	if err != nil {
		t.Fatal(err)
	}
	factory := factories.Extensions[component.MustNewType("mtlsauth")]
	if factory == nil {
		t.Fatal("mtlsauth is missing from the generated Collector")
	}
	cfg := factory.CreateDefaultConfig()
	if err := confmap.NewFromStringMap(map[string]any{
		"allowed_uris": []any{testURI}, "allowed_dns_names": []any{testDNS},
	}).Unmarshal(cfg); err != nil {
		t.Fatal(err)
	}
	settings := component.TelemetrySettings{
		Logger: zap.NewNop(), MeterProvider: metricnoop.NewMeterProvider(), TracerProvider: tracenoop.NewTracerProvider(),
	}
	id := component.NewID(factory.Type())
	ext, err := factory.Create(context.Background(), extension.Settings{ID: id, TelemetrySettings: settings}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	host := testHost{id: ext}
	if err := ext.Start(context.Background(), host); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ext.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})

	cases := []struct {
		name      string
		cert      *testCert
		plaintext bool
		want      codes.Code
	}{
		{"allowed URI", issue(t, ca, "test-client", nil, []string{testURI}, false), false, codes.OK},
		{"allowed DNS", issue(t, ca, "test-client", []string{testDNS}, nil, false), false, codes.OK},
		{"unlisted SAN", issue(t, ca, "test-client", []string{"other"}, nil, false), false, codes.Unauthenticated},
		{"CN only", issue(t, ca, testDNS, nil, nil, false), false, codes.Unauthenticated},
		{"untrusted CA", issue(t, foreignCA, "test-client", nil, []string{testURI}, false), false, codes.Unavailable},
		{"expired", issue(t, ca, "test-client", nil, []string{testURI}, true), false, codes.Unavailable},
		{"missing certificate", nil, false, codes.Unavailable},
		{"plaintext and forged headers", nil, true, codes.Unauthenticated},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serverMap := map[string]any{"auth": map[string]any{"authenticator": "mtlsauth"}}
			if middleware {
				serverMap = map[string]any{"middlewares": []any{map[string]any{"id": "mtlsauth"}}}
			}
			if !tc.plaintext {
				serverMap["tls"] = map[string]any{
					"cert_file": filepath.Join(dir, "server.crt"), "key_file": filepath.Join(dir, "server.key"),
					"client_ca_file": filepath.Join(dir, "ca.crt"),
				}
			}
			var sc configgrpc.ServerConfig
			if err := confmap.NewFromStringMap(serverMap).Unmarshal(&sc); err != nil {
				t.Fatal(err)
			}
			// ToServer changed from accepting a Host to an extension map. Exercise
			// the actual API of each distribution without version-specific builds.
			var server *grpc.Server
			var err error
			switch sc := any(&sc).(type) {
			case interface {
				ToServer(context.Context, component.Host, component.TelemetrySettings, ...configgrpc.ToServerOption) (*grpc.Server, error)
			}:
				server, err = sc.ToServer(context.Background(), host, settings)
			case interface {
				ToServer(context.Context, map[component.ID]component.Component, component.TelemetrySettings, ...configgrpc.ToServerOption) (*grpc.Server, error)
			}:
				server, err = sc.ToServer(context.Background(), host.GetExtensions(), settings)
			default:
				t.Fatal("unsupported Collector gRPC server API")
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(server.Stop)
			var registrar grpc.ServiceRegistrar = server
			// Recent Collectors authenticate unary requests before decoding them.
			if provider, ok := any(&sc).(interface {
				ServiceRegistrar(context.Context, map[component.ID]component.Component, *grpc.Server) (grpc.ServiceRegistrar, error)
			}); ok {
				registrar, err = provider.ServiceRegistrar(context.Background(), host.GetExtensions(), server)
				if err != nil {
					t.Fatal(err)
				}
			}
			healthpb.RegisterHealthServer(registrar, &identityServer{})
			listener := bufconn.Listen(1024 * 1024)
			t.Cleanup(func() { _ = listener.Close() })
			go func() { _ = server.Serve(listener) }()
			var creds credentials.TransportCredentials = insecure.NewCredentials()
			if !tc.plaintext {
				roots := x509.NewCertPool()
				roots.AppendCertsFromPEM(ca.certPEM)
				tlsConfig := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
				if tc.cert != nil {
					// Always present the selected certificate, including the untrusted one.
					tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &tc.cert.pair, nil }
				}
				creds = credentials.NewTLS(tlsConfig)
			}
			conn, err := grpc.NewClient("passthrough:///localhost", grpc.WithTransportCredentials(creds), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return listener.DialContext(ctx)
			}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ctx = metadata.AppendToOutgoingContext(ctx, "x-forwarded-client-cert", testURI)
			_, err = healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
			if status.Code(err) != tc.want {
				t.Fatalf("unary RPC error = %v, want code %v", err, tc.want)
			}
			stream, err := healthpb.NewHealthClient(conn).Watch(ctx, &healthpb.HealthCheckRequest{})
			if err == nil {
				_, err = stream.Recv()
			}
			if status.Code(err) != tc.want {
				t.Fatalf("streaming RPC error = %v, want code %v", err, tc.want)
			}
		})
	}
}

func TestCollectorHTTPMTLS(t *testing.T) {
	if _, ok := reflect.TypeOf(confighttp.ServerConfig{}).FieldByName("Middlewares"); !ok {
		t.Skip("this Collector predates HTTP middleware support; gRPC authentication is tested separately")
	}
	ca := issue(t, nil, "test-ca", nil, nil, false)
	serverCert := issue(t, ca, "localhost", []string{"localhost"}, nil, false)
	foreignCA := issue(t, nil, "untrusted-ca", nil, nil, false)
	dir := t.TempDir()
	for name, data := range map[string][]byte{"ca.crt": ca.certPEM, "server.crt": serverCert.certPEM, "server.key": serverCert.keyPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	tlsMap := map[string]any{
		"cert_file": filepath.Join(dir, "server.crt"), "key_file": filepath.Join(dir, "server.key"),
		"client_ca_file": filepath.Join(dir, "ca.crt"),
	}
	var tlsSettings configtls.ServerConfig
	if err := confmap.NewFromStringMap(tlsMap).Unmarshal(&tlsSettings); err != nil {
		t.Fatal(err)
	}
	serverTLS, err := tlsSettings.LoadTLSConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	factories, err := components()
	if err != nil {
		t.Fatal(err)
	}
	factory := factories.Extensions[component.MustNewType("mtlsauth")]
	if factory == nil {
		t.Fatal("mtlsauth is missing from the generated Collector")
	}
	cfg := factory.CreateDefaultConfig()
	if err := confmap.NewFromStringMap(map[string]any{
		"allowed_uris": []any{testURI}, "allowed_dns_names": []any{testDNS},
	}).Unmarshal(cfg); err != nil {
		t.Fatal(err)
	}
	settings := component.TelemetrySettings{
		Logger: zap.NewNop(), MeterProvider: metricnoop.NewMeterProvider(), TracerProvider: tracenoop.NewTracerProvider(),
	}
	id := component.NewID(factory.Type())
	ext, err := factory.Create(context.Background(), extension.Settings{ID: id, TelemetrySettings: settings}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	host := testHost{id: ext}
	if err := ext.Start(context.Background(), host); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ext.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})

	cases := []struct {
		name        string
		cert        *testCert
		plaintext   bool
		wantStatus  int // zero means the TLS handshake must fail
		alsoUseAuth bool
	}{
		{"allowed URI", issue(t, ca, "test-client", nil, []string{testURI}, false), false, http.StatusOK, false},
		{"allowed DNS", issue(t, ca, "test-client", []string{testDNS}, nil, false), false, http.StatusOK, false},
		{"unlisted SAN", issue(t, ca, "test-client", []string{"other"}, nil, false), false, http.StatusUnauthorized, false},
		{"CN only", issue(t, ca, testDNS, nil, nil, false), false, http.StatusUnauthorized, false},
		{"untrusted CA", issue(t, foreignCA, "test-client", nil, []string{testURI}, false), false, 0, false},
		{"expired", issue(t, ca, "test-client", nil, []string{testURI}, true), false, 0, false},
		{"missing certificate", nil, false, 0, false},
		{"plaintext and forged headers", nil, true, http.StatusUnauthorized, false},
		{"HTTP auth must be removed", issue(t, ca, "test-client", nil, []string{testURI}, false), false, http.StatusUnauthorized, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serverMap := map[string]any{
				"middlewares": []any{map[string]any{"id": "mtlsauth"}}, "include_metadata": true,
			}
			if !tc.plaintext {
				serverMap["tls"] = tlsMap
			}
			if tc.alsoUseAuth {
				serverMap["auth"] = map[string]any{"authenticator": "mtlsauth"}
			}
			var sc confighttp.ServerConfig
			if err := confmap.NewFromStringMap(serverMap).Unmarshal(&sc); err != nil {
				t.Fatal(err)
			}
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				info := client.FromContext(r.Context())
				if info.Auth == nil || info.Auth.GetAttribute("subject_cn") != "test-client" || !reflect.DeepEqual(info.Metadata.Get("tenant"), []string{"test"}) {
					http.Error(w, "verified identity or client metadata missing", http.StatusInternalServerError)
					return
				}
				if r.Method != http.MethodPost || r.URL.Path != "/v1/logs" {
					http.Error(w, "unexpected request", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte("{}"))
			})
			var server *http.Server
			var err error
			switch sc := any(&sc).(type) {
			case interface {
				ToServer(context.Context, component.Host, component.TelemetrySettings, http.Handler, ...confighttp.ToServerOption) (*http.Server, error)
			}:
				server, err = sc.ToServer(context.Background(), host, settings, handler)
			case interface {
				ToServer(context.Context, map[component.ID]component.Component, component.TelemetrySettings, http.Handler, ...confighttp.ToServerOption) (*http.Server, error)
			}:
				server, err = sc.ToServer(context.Background(), host.GetExtensions(), settings, handler)
			default:
				t.Fatal("unsupported Collector HTTP server API")
			}
			if err != nil {
				t.Fatal(err)
			}
			listener := bufconn.Listen(1024 * 1024)
			t.Cleanup(func() { _ = listener.Close() })
			t.Cleanup(func() { _ = server.Close() })
			var serverListener net.Listener = listener
			scheme := "http"
			if !tc.plaintext {
				serverListener = tls.NewListener(listener, serverTLS)
				scheme = "https"
			}
			go func() { _ = server.Serve(serverListener) }()
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(ca.certPEM)
			clientTLS := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
			if tc.cert != nil {
				clientTLS.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &tc.cert.pair, nil }
			}
			transport := &http.Transport{
				TLSClientConfig: clientTLS,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return listener.DialContext(ctx)
				},
			}
			t.Cleanup(transport.CloseIdleConnections)
			httpClient := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			req, err := http.NewRequest(http.MethodPost, scheme+"://localhost/v1/logs", strings.NewReader(`{"resourceLogs":[]}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Forwarded-Client-Cert", testURI)
			req.Header.Set("Tenant", "test")
			resp, err := httpClient.Do(req)
			if tc.wantStatus == 0 {
				if resp != nil {
					_ = resp.Body.Close()
				}
				if err == nil || errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("expected TLS handshake rejection, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("HTTP status %d, want %d: %s", resp.StatusCode, tc.wantStatus, body)
			}
		})
	}
}
