// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configgrpc"
	"go.opentelemetry.io/collector/config/confighttp"
	"go.opentelemetry.io/collector/config/configtls"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/extension"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/processor"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type resourceLogsServer struct {
	plogotlp.UnimplementedGRPCServer
	next consumer.Logs
}

func (s *resourceLogsServer) Export(ctx context.Context, req plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
	err := s.next.ConsumeLogs(ctx, req.Logs())
	return plogotlp.NewExportResponse(), err
}

func TestConcurrentProtocolsAndResourceIdentity(t *testing.T) {
	if _, ok := reflect.TypeOf(confighttp.ServerConfig{}).FieldByName("Middlewares"); !ok {
		t.Skip("this Collector predates HTTP middleware support")
	}
	for _, mode := range []string{"san_rules", "issuer_only", "issuer_scalar", "fingerprint_scalar", "issuer_fingerprint", "unfiltered"} {
		t.Run(mode, func(t *testing.T) {
			filtered := mode == "san_rules"
			caName := pkix.Name{CommonName: "otc-mtls-ca", Country: []string{"US"}, Organization: []string{"OTC", "Example"}, OrganizationalUnit: []string{"Example Lab"}}
			ca := issueWithSubject(t, nil, caName, nil, nil, false)
			parsedCA, err := x509.ParseCertificate(ca.pair.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			issuerName := parsedCA.Subject.String()
			otherCA := issue(t, nil, "other-ca", nil, nil, false)
			sameNameCA := issueWithSubject(t, nil, caName, nil, nil, false)
			issuerFingerprint := fmt.Sprintf("%x", sha256.Sum256(ca.pair.Certificate[0]))
			serverCert := issue(t, ca, "localhost", []string{"localhost"}, nil, false)
			grpcCert := issue(t, ca, "grpc-client", nil, []string{testURI}, false)
			httpCert := issue(t, ca, "http-client", []string{testDNS}, nil, false)
			if !filtered {
				grpcCert = issue(t, ca, "grpc-client", nil, nil, false)
				httpCert = issue(t, ca, "http-client", nil, nil, false)
			}
			dir := t.TempDir()
			// These CAs are all trusted by TLS; issuer-policy failures must come
			// from the extension, rather than a rejected TLS handshake.
			caBundle := bytes.Join([][]byte{ca.certPEM, otherCA.certPEM, sameNameCA.certPEM}, nil)
			for name, data := range map[string][]byte{"ca.crt": caBundle, "server.crt": serverCert.certPEM, "server.key": serverCert.keyPEM} {
				if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			tlsMap := map[string]any{"cert_file": filepath.Join(dir, "server.crt"), "key_file": filepath.Join(dir, "server.key"), "client_ca_file": filepath.Join(dir, "ca.crt")}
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
			settings := component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: metricnoop.NewMeterProvider(), TracerProvider: tracenoop.NewTracerProvider()}
			host := testHost{}
			factory := factories.Extensions[component.MustNewType("mtlsauth")]
			for _, protocol := range []string{"grpc", "http"} {
				id := component.NewIDWithName(factory.Type(), protocol)
				cfg := factory.CreateDefaultConfig()
				policy := map[string]any{}
				rule := map[string]any{}
				switch mode {
				case "san_rules":
					rule["issuer"] = []any{issuerName}
					rule["protocol"] = []any{protocol}
					if protocol == "grpc" {
						rule["san_uris"] = []any{testURI}
					} else {
						rule["san_dns"] = []any{testDNS}
					}
				case "issuer_only":
					rule["issuer"] = []any{issuerName}
				case "issuer_scalar":
					rule["issuer"] = issuerName
				case "fingerprint_scalar":
					cert := grpcCert
					if protocol == "http" {
						cert = httpCert
					}
					rule["fingerprint_sha256"] = fmt.Sprintf("%x", sha256.Sum256(cert.pair.Certificate[0]))
				case "issuer_fingerprint":
					rule["issuer_fingerprint_sha256"] = []any{issuerFingerprint}
				}
				if len(rule) > 0 {
					policy["allow"] = []any{rule}
				}
				if err := confmap.NewFromStringMap(policy).Unmarshal(cfg); err != nil {
					t.Fatal(err)
				}
				ext, err := factory.Create(context.Background(), extension.Settings{ID: id, TelemetrySettings: settings}, cfg)
				if err != nil {
					t.Fatal(err)
				}
				host[id] = ext
				if err := ext.Start(context.Background(), host); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = ext.Shutdown(context.Background()) })
			}

			var received atomic.Int32
			sink, _ := consumer.NewLogs(func(_ context.Context, data plog.Logs) error {
				if data.ResourceLogs().Len() != 2 || data.LogRecordCount() != 2 {
					return fmt.Errorf("lost received logs")
				}
				for i := 0; i < data.ResourceLogs().Len(); i++ {
					attrs := data.ResourceLogs().At(i).Resource().Attributes()
					service, _ := attrs.Get("service.name")
					protocol := service.Str()
					cert := grpcCert
					if protocol == "http" {
						cert = httpCert
					}
					for key, want := range map[string]string{
						"mtls.subject_cn": cert.cert.Subject.CommonName, "mtls.subject": cert.cert.Subject.String(),
						"mtls.issuer": issuerName, "mtls.serial_number": cert.cert.SerialNumber.Text(16), "mtls.protocol": protocol,
						"mtls.not_after":                 cert.cert.NotAfter.UTC().Truncate(time.Second).Format(time.RFC3339),
						"mtls.issuer_fingerprint_sha256": issuerFingerprint,
					} {
						value, ok := attrs.Get(key)
						if !ok || value.Str() != want {
							return fmt.Errorf("%s: %s = %v, want %s", protocol, key, value.AsRaw(), want)
						}
					}
					fingerprint, _ := attrs.Get("mtls.fingerprint_sha256")
					if len(fingerprint.Str()) != 64 {
						return fmt.Errorf("missing SHA-256 certificate fingerprint")
					}
					uris, _ := attrs.Get("mtls.san_uris")
					dns, _ := attrs.Get("mtls.san_dns")
					if filtered && protocol == "grpc" && !reflect.DeepEqual(uris.AsRaw(), []any{testURI}) {
						return fmt.Errorf("incorrect gRPC URI SANs: %v", uris.AsRaw())
					}
					if filtered && protocol == "http" && !reflect.DeepEqual(dns.AsRaw(), []any{testDNS}) {
						return fmt.Errorf("incorrect HTTP DNS SANs: %v", dns.AsRaw())
					}
					if !filtered && (uris.Slice().Len() != 0 || dns.Slice().Len() != 0) {
						return fmt.Errorf("empty certificate SANs were not preserved")
					}
				}
				received.Add(1)
				return nil
			})
			pf := factories.Processors[component.MustNewType("mtlsresource")]
			if pf == nil {
				t.Fatal("mtlsresource processor missing from distribution")
			}
			resourceProcessor, err := pf.CreateLogs(context.Background(), processor.Settings{ID: component.NewID(pf.Type()), TelemetrySettings: settings}, pf.CreateDefaultConfig(), sink)
			if err != nil {
				t.Fatal(err)
			}
			if err := resourceProcessor.Start(context.Background(), host); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = resourceProcessor.Shutdown(context.Background()) })

			var grpcConfig configgrpc.ServerConfig
			if err := confmap.NewFromStringMap(map[string]any{"middlewares": []any{map[string]any{"id": "mtlsauth/grpc"}}, "tls": tlsMap}).Unmarshal(&grpcConfig); err != nil {
				t.Fatal(err)
			}
			var grpcServer *grpc.Server
			switch sc := any(&grpcConfig).(type) {
			case interface {
				ToServer(context.Context, component.Host, component.TelemetrySettings, ...configgrpc.ToServerOption) (*grpc.Server, error)
			}:
				grpcServer, err = sc.ToServer(context.Background(), host, settings)
			case interface {
				ToServer(context.Context, map[component.ID]component.Component, component.TelemetrySettings, ...configgrpc.ToServerOption) (*grpc.Server, error)
			}:
				grpcServer, err = sc.ToServer(context.Background(), host.GetExtensions(), settings)
			default:
				t.Fatal("unsupported gRPC server API")
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(grpcServer.Stop)
			plogotlp.RegisterGRPCServer(grpcServer, &resourceLogsServer{next: resourceProcessor})
			grpcListener := bufconn.Listen(1024 * 1024)
			t.Cleanup(func() { _ = grpcListener.Close() })
			go func() { _ = grpcServer.Serve(grpcListener) }()

			var httpConfig confighttp.ServerConfig
			if err := confmap.NewFromStringMap(map[string]any{"middlewares": []any{map[string]any{"id": "mtlsauth/http"}}, "tls": tlsMap}).Unmarshal(&httpConfig); err != nil {
				t.Fatal(err)
			}
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				req := plogotlp.NewExportRequest()
				if err := req.UnmarshalJSON(body); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				if err := resourceProcessor.ConsumeLogs(r.Context(), req.Logs()); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				_, _ = w.Write([]byte("{}"))
			})
			var httpServer *http.Server
			switch sc := any(&httpConfig).(type) {
			case interface {
				ToServer(context.Context, component.Host, component.TelemetrySettings, http.Handler, ...confighttp.ToServerOption) (*http.Server, error)
			}:
				httpServer, err = sc.ToServer(context.Background(), host, settings, handler)
			case interface {
				ToServer(context.Context, map[component.ID]component.Component, component.TelemetrySettings, http.Handler, ...confighttp.ToServerOption) (*http.Server, error)
			}:
				httpServer, err = sc.ToServer(context.Background(), host.GetExtensions(), settings, handler)
			default:
				t.Fatal("unsupported HTTP server API")
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = httpServer.Close() })
			httpListener := bufconn.Listen(1024 * 1024)
			t.Cleanup(func() { _ = httpListener.Close() })
			go func() { _ = httpServer.Serve(tls.NewListener(httpListener, serverTLS)) }()

			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(ca.certPEM)
			send := func(protocol string, cert *testCert) error {
				req := plogotlp.NewExportRequest()
				for i := 0; i < 2; i++ {
					resource := req.Logs().ResourceLogs().AppendEmpty()
					resource.Resource().Attributes().PutStr("service.name", protocol)
					resource.Resource().Attributes().PutStr("mtls.subject_cn", "spoofed")
					resource.Resource().Attributes().PutStr("mtls.san_uris", "spoofed")
					resource.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr("received log")
				}
				clientTLS := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
				if cert != nil {
					clientTLS.Certificates = []tls.Certificate{cert.pair}
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if protocol == "grpc" {
					conn, err := grpc.NewClient("passthrough:///localhost", grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return grpcListener.DialContext(ctx) }))
					if err != nil {
						return err
					}
					defer conn.Close()
					_, err = plogotlp.NewGRPCClient(conn).Export(ctx, req)
					return err
				}
				transport := &http.Transport{TLSClientConfig: clientTLS, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return httpListener.DialContext(ctx) }}
				defer transport.CloseIdleConnections()
				body, err := req.MarshalJSON()
				if err != nil {
					return err
				}
				request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://localhost/v1/logs", bytes.NewReader(body))
				if err != nil {
					return err
				}
				request.Header.Set("Content-Type", "application/json")
				response, err := (&http.Client{Transport: transport}).Do(request)
				if err != nil {
					return err
				}
				defer response.Body.Close()
				body, err = io.ReadAll(response.Body)
				if err != nil {
					return err
				}
				if response.StatusCode != http.StatusOK {
					return fmt.Errorf("HTTP %d: %s", response.StatusCode, body)
				}
				return nil
			}
			// These certificates are signed by a trusted CA and satisfy the
			// policy SANs. The extension must reject unsafe identity fields after
			// the TLS handshake, even with no authorization filters configured.
			manyDNS := make([]string, 129)
			for i := range manyDNS {
				manyDNS[i] = testDNS
			}
			for _, bad := range []*testCert{
				issue(t, ca, "private\x00payload", []string{testDNS}, []string{testURI}, false),
				issue(t, ca, string(bytes.Repeat([]byte("x"), 4097)), []string{testDNS}, []string{testURI}, false),
				issue(t, ca, "oversized-SANs", manyDNS, []string{testURI}, false),
			} {
				if err := send("grpc", bad); status.Code(err) != codes.Unauthenticated {
					t.Fatalf("gRPC unsafe identity: %v", err)
				}
				if err := send("http", bad); err == nil || !bytes.Contains([]byte(err.Error()), []byte("HTTP 401")) {
					t.Fatalf("HTTP unsafe identity: %v", err)
				}
			}
			results := make(chan error, 2)
			go func() { results <- send("grpc", grpcCert) }()
			go func() { results <- send("http", httpCert) }()
			for i := 0; i < 2; i++ {
				if err := <-results; err != nil {
					t.Error(err)
				}
			}
			if received.Load() != 2 {
				t.Fatalf("received %d requests, want both protocols", received.Load())
			}
			if filtered {
				if err := send("grpc", httpCert); status.Code(err) != codes.Unauthenticated {
					t.Fatalf("gRPC accepted HTTP-only identity: %v", err)
				}
				if err := send("http", grpcCert); err == nil || !bytes.Contains([]byte(err.Error()), []byte("HTTP 401")) {
					t.Fatalf("HTTP accepted gRPC-only identity: %v", err)
				}
			}
			if mode != "unfiltered" {
				issuers := []*testCert{otherCA}
				if mode == "issuer_fingerprint" {
					issuers = append(issuers, sameNameCA)
				}
				for _, issuer := range issuers {
					cert := issue(t, issuer, "foreign-client", []string{testDNS}, []string{testURI}, false)
					if err := send("grpc", cert); status.Code(err) != codes.Unauthenticated {
						t.Fatalf("gRPC did not reject disallowed issuer %s: %v", issuer.cert.Subject, err)
					}
					if err := send("http", cert); err == nil || !bytes.Contains([]byte(err.Error()), []byte("HTTP 401")) {
						t.Fatalf("HTTP did not reject disallowed issuer %s: %v", issuer.cert.Subject, err)
					}
				}
			}
			if err := send("grpc", nil); status.Code(err) != codes.Unavailable {
				t.Fatalf("gRPC accepted missing certificate: %v", err)
			}
			if err := send("http", nil); err == nil {
				t.Fatal("HTTP accepted missing certificate")
			}
			if received.Load() != 2 {
				t.Fatal("unauthorized data reached the resource processor")
			}
		})
	}
}
