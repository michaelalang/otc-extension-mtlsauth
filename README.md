# mTLS authentication for the OpenTelemetry Collector

`mtlsauth` authorizes OTLP/gRPC and OTLP/HTTP clients using their verified TLS
client certificates. Both protocols support middleware with independent policies.
The Collector's TLS receiver verifies the certificate chain; this extension can
then match any exposed identity field, including issuer, subject, SANs, serial
number and certificate fingerprints.

This is an independent, experimental extension and companion resource processor.
It can be used in custom Collector distributions. It is not currently included
in the official OpenTelemetry Collector Contrib distribution.

## Try it locally

With Git, Go 1.26+, Bash, Make and OpenSSL installed:

```sh
git clone https://github.com/michaelalang/otc-extension-mtlsauth.git
cd otc-extension-mtlsauth
make demo-certs
make build
./dist/otelcol-mtls --config=examples/collector.yaml
```

In another terminal, from the repository root, send an OTLP/HTTP log:

```sh
curl --fail-with-body \
  --cacert tmp/demo-certs/ca.crt \
  --cert tmp/demo-certs/client.crt \
  --key tmp/demo-certs/client.key \
  -H 'Content-Type: application/json' \
  --data-binary @examples/logs.json \
  https://localhost:4318/v1/logs
```

The debug exporter prints the received log with `mtls.*` resource attributes.
The same client certificate can be used by an OTLP/gRPC exporter connecting to
`localhost:4317`. Both listeners are enabled, with independent URI and DNS rules.
The example also enables traces and metrics, each with resource enrichment.

`make demo-certs` generates a local CA, server certificate and client certificate
valid for two days under the ignored `tmp/demo-certs/` directory. It refuses to
overwrite existing files. To regenerate expired demo certificates, remove only
that demo directory and rerun the command. The demo does not change the separate
certificate paths or authorization rules in `config.yaml`.

## Build

The default build targets **Collector 0.166.0** and requires **Go 1.26 or newer**.
The first build needs network access to download the versioned Collector Builder
(OCB) and Go modules.
The script installs OCB under `.tools/` and generates the Collector in `dist/`.
Do not edit the generated files: `builder-config.yaml` is the build manifest.

To build an older Collector with the same extension source:

```sh
COLLECTOR_VERSION=0.120.0 make build
```

The build keeps OCB, the OTLP receiver and the debug exporter at the selected
release. Stable configuration-provider versions use the corresponding `1.x`
release. For a patch release with different provider versions, specify both:
`COLLECTOR_VERSION=... PROVIDER_VERSION=... make build`.

You can also use OCB directly from the project root:

```sh
go run go.opentelemetry.io/collector/cmd/builder@v0.166.0 --config=builder-config.yaml
```

The repository contains two independent Go modules:

| Component | Module path |
| --- | --- |
| `mtlsauth` extension | `github.com/michaelalang/otc-extension-mtlsauth/mtlsauthextension` |
| `mtlsresource` processor | `github.com/michaelalang/otc-extension-mtlsauth/mtlsresourceprocessor` |

The supplied builder manifest resolves both from this checkout using local
`replace` entries, so cloning and building does not depend on published module
tags. Its `v0.0.1` requirements are local build placeholders, not evidence that a
release has been published.

To include the extension in another custom distribution, add its module under
`extensions`. Include the companion module under `processors` to copy certificate
details into resources. Use a published module version, or local replacements as
shown in [builder-config.yaml](builder-config.yaml). The extension must be compiled
into the Collector; an existing stock Collector binary cannot load it dynamically.

## Configure

`config.yaml` contains a complete logs pipeline with OTLP/gRPC on port 44317,
OTLP/HTTP on port 44318, and a debug exporter. Supply these files or change the
paths in the configuration (relative paths are relative to the working directory):

- `tmp/tls.crt`: the Collector's server certificate and intermediates.
- `tmp/tls.key`: its private key.
- `tmp/ca.crt`: the CA certificates trusted to issue client certificates.

Both protocols run at the same time. Each references a separately configured
extension instance, so their authorization rules are independent:

```yaml
extensions:
  mtlsauth/grpc:
    allow:
      - san_uris: ["spiffe://cluster.local/ns/prod/sa/collector-agent"]
  mtlsauth/http:
    allow:
      - san_dns: ["agent-01.internal.local"]

service:
  extensions: [mtlsauth/grpc, mtlsauth/http]
```

Keep `tls.client_ca_file` on both protocols. TLS must terminate at this Collector;
forwarded certificate headers are ignored. The example uses the same CA file,
but each protocol can also have its own trusted client CA.

Use `middlewares` on both protocols (as in `config.yaml`):

```yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:44317
        middlewares:
          - id: mtlsauth/grpc
        tls:
          cert_file: tmp/tls.crt
          key_file: tmp/tls.key
          client_ca_file: tmp/ca.crt
      http:
        endpoint: 0.0.0.0:44318
        middlewares:
          - id: mtlsauth/http
        tls:
          cert_file: tmp/tls.crt
          key_file: tmp/tls.key
          client_ca_file: tmp/ca.crt
```

Remove the old `auth` blocks when switching to middleware. The Collector's
HTTP auth interface receives headers and context, but no TLS connection state.
Using it produces `mtlsauth: missing gRPC peer TLS info`, even with a valid client
certificate. The middleware reads the verified certificate from `http.Request.TLS`.
Leaving the HTTP `auth` block in place still rejects the request before middleware
runs. Rebuild and restart the receiving Collector after upgrading the extension.

Both middleware interfaces require **Collector 0.147+**. The gRPC middleware
handles unary and streaming RPCs. The legacy gRPC `auth.authenticator` interface
remains supported, including the new matching rules. For older Collectors, use
`config-grpc.yaml` and an OTLP/gRPC exporter. The HTTP sender can continue using
its `otlp_http` exporter and HTTPS endpoint with the updated receiver; its TLS
configuration must present a client certificate and key and trust the server CA.

## Authorization rules

`allow` is a list of rules. All fields in one rule must match (**AND**). Any
configured value for a field can match (**OR**); for SAN arrays, matching one
certificate SAN is sufficient. Matching any complete rule authorizes the client
(**OR** between rules). Values are exact, case-sensitive strings, with no
wildcards, regexes, URI prefixes or time ranges. Use the bare auth attribute
names from the table below, such as `issuer`, rather than `mtls.issuer`.

To accept every TLS-verified certificate issued directly by a particular CA:

```yaml
extensions:
  mtlsauth/grpc:
    allow:
      - issuer: ["CN=Example Issuing CA,O=Example"]
```

To require that issuer **and** a particular URI, put both fields in the same rule:

```yaml
extensions:
  mtlsauth/grpc:
    allow:
      - issuer: ["CN=Example Issuing CA,O=Example"]
        san_uris: ["spiffe://cluster.local/ns/prod/sa/collector-agent"]
  mtlsauth/http:
    allow:
      - issuer: ["CN=Example Issuing CA,O=Example"]
        san_dns: ["agent-01.internal.local", "agent-02.internal.local"]
```

Putting `issuer` and `san_uris` in **separate** list entries instead would accept
every client of that issuer **or** any trusted client with that URI. To restrict
one individual certificate, match `fingerprint_sha256`, or combine `issuer` and
`serial_number` in the same rule. Common Name matching is available explicitly
as `subject_cn`; it is never an automatic fallback for a SAN rule.

`issuer` matches the leaf certificate's full issuer distinguished name, using
the exact string exposed in `mtls.issuer`. It refers to the immediate issuing CA,
not every ancestor in the chain. For a specific CA certificate, use
`issuer_fingerprint_sha256` instead: its value is the lowercase SHA-256 hex of
the immediate issuer's DER certificate in the first TLS-verified chain. This
distinguishes trusted CAs that share the same name. The field is unavailable
and cannot match if that verified chain contains no issuer certificate. Pinning
a fingerprint requires updating the policy when that CA certificate changes.

Every field in the attribute table is matchable, including `san_ips`,
`san_emails`, `subject`, `not_before`, `not_after` and `protocol`. Timestamps use
the UTC RFC3339 representation shown below; TLS still enforces certificate
validity independently. An unknown field, empty rule (`allow: [{}]`) or empty
value list is a configuration error. An explicit `subject_cn: [""]` can match
an empty Common Name.

If all policy lists are omitted or empty, **any TLS-verified client certificate
is accepted**, including certificates without SANs. For example:

```yaml
extensions:
  mtlsauth/grpc: {}  # accept any verified client on gRPC
  mtlsauth/http: {}  # accept any verified client on HTTP
```

Missing, expired, or untrusted certificates are still rejected.

Existing `allowed_uris` and `allowed_dns_names` configurations remain supported:
an exact match in either list authorizes the client. Nonempty legacy lists cannot
be combined with nonempty `allow` rules in the same extension instance; migrate
them to rules to combine conditions. Legacy entries must not be blank.


### Literal values and troubleshooting

Each `allow` field accepts either one quoted string or a YAML list of quoted
strings. A scalar is **one exact value**, including commas and whitespace:

```yaml
extensions:
  mtlsauth/grpc:
    allow:
      - issuer: "CN=Example Issuing CA,OU=Example Lab,O=Example,C=US"
        protocol: "grpc"
```

This is equivalent to wrapping each value in `[...]`. Use an actual YAML list
for alternatives; a comma in a scalar is never an alternatives separator.
Always quote values such as serial numbers and timestamps so YAML does not
interpret them as numbers or other types. Write the key once (`issuer: "..."`),
not `issuer: issuer: "..."`.

Earlier builds accidentally used Collector's generic comma-splitting decoder
for scalar rule values. This made a scalar issuer DN fail to match, and could
broaden a scalar Common Name containing commas into unintended alternatives.
Use `issuer: ["the complete mtls.issuer value"]` with those older builds, or
rebuild/restart the receiving Collector with this fix. Lists containing full
strings remain compatible.

For matching, copy the exact value exposed by this extension. `issuer` is a Go
`pkix.Name.String()` representation, which roughly follows RFC 2253. OpenSSL's
default display uses different ordering/spacing; this does not mean the
certificate identity changed. This command provides a comparable display:

```sh
openssl x509 -in /etc/certs/client/tls.crt -noout -issuer -nameopt RFC2253
```

It is not a guarantee of byte-identical formatting for every DN; use `mtls.issuer`
for the exact match, or pin `issuer_fingerprint_sha256` to select the immediate
verified issuing certificate independently of name formatting.

`fingerprint_sha256` identifies the **client leaf certificate**, using SHA-256
of its entire DER encoding, as lowercase hex without separators. Check the
certificate currently presented by the sender with:

```sh
openssl x509 -in /etc/certs/client/tls.crt -outform DER | openssl dgst -sha256
```

Use the hex digest after `=`. This is different from hashing the PEM text, the
public key, or the CA certificate. A replaced/rotated certificate has a different
fingerprint; an existing TLS connection may still present its earlier identity
until it reconnects. `issuer_fingerprint_sha256` instead hashes the immediate
issuer certificate and can authorize its different client certificates.

If a rule still fails, inspect **every field in that same rule**: they are ANDed.
For example, `san_uris` cannot match a certificate whose `mtls.san_uris` is empty,
even when its issuer and fingerprint match. Remove an unwanted condition from
the rule; do not move it to a separate rule unless the resulting OR policy is
intended. Check that the policy is on the extension instance referenced by the
receiving protocol and that the receiver was restarted with the new build/config.

References: [Go DN formatting](https://pkg.go.dev/crypto/x509/pkix#Name.String)
and [OpenSSL x509 options](https://docs.openssl.org/3.6/man1/openssl-x509/).

## Certificate resource attributes

The bundled `mtlsresource` processor copies verified certificate data from the
request context onto **every resource** in a logs, metrics, or traces request.
`config.yaml` enables it on the logs pipeline:

```yaml
processors:
  mtlsresource: {}

service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [mtlsresource]
      exporters: [debug]
```

Add the same processor to metrics/traces pipelines when enabling those signals.
Put it before any batching or other processor that discards request context.
Once copied, the attributes remain part of the telemetry and survive batching
and export. Incoming values at the configured attribute keys are overwritten by
the verified values; if auth data is missing, those keys are removed so a sender
cannot supply a false certificate identity. Other resource attributes are preserved.

The extension exposes these verified certificate attributes through
`client.Info.Auth`. They are also available to other processors that support
`from_context: auth.<attribute>`. The bundled processor preserves SANs as arrays:

| Auth attribute | Default resource attribute | Type / format |
| --- | --- | --- |
| `subject_cn` | `mtls.subject_cn` | string; subject Common Name |
| `subject` | `mtls.subject` | string; subject distinguished name |
| `issuer` | `mtls.issuer` | string; issuer distinguished name |
| `serial_number` | `mtls.serial_number` | lowercase hexadecimal string, no `0x`, colons or leading zero padding |
| `fingerprint_sha256` | `mtls.fingerprint_sha256` | lowercase SHA-256 hex of the leaf DER certificate |
| `issuer_fingerprint_sha256` | `mtls.issuer_fingerprint_sha256` | lowercase SHA-256 hex of the verified immediate issuer's DER certificate; omitted if unavailable |
| `not_before` | `mtls.not_before` | UTC RFC3339 timestamp, e.g. `2026-01-01T00:00:00Z` |
| `not_after` | `mtls.not_after` | UTC RFC3339 timestamp |
| `san_uris` | `mtls.san_uris` | array of URI strings |
| `san_dns` | `mtls.san_dns` | array of DNS names |
| `san_ips` | `mtls.san_ips` | array of IP address strings |
| `san_emails` | `mtls.san_emails` | array of email addresses |
| `protocol` | `mtls.protocol` | `grpc` or `http` |

To select fields or rename resource attributes, supply an explicit mapping. It
replaces the default mapping; source names are auth attribute names from the table:

```yaml
processors:
  mtlsresource:
    attributes:
      client.certificate.subject: subject
      client.certificate.uri_sans: san_uris
      client.certificate.fingerprint: fingerprint_sha256
```

## Security limits

Both protocols reject malformed, binary/non-text DN values and oversized
certificate identities before authorization, including when no filters are set.
Identity snapshots prevent later mutation, and the resource processor bounds
attribute sizes and per-batch enrichment. These safety checks can reject large
certificates or batches that older versions accepted. See [SECURITY.md](SECURITY.md)
for exact limits, rejection behavior, upstream TLS boundaries and vulnerability
scanning instructions.

## Compatibility and checks

The extension module retains a **Collector 0.118.0 / Go 1.22** dependency
baseline. Newer Collector builds select their own newer dependencies through Go
module version selection. It implements the common authentication method set
structurally, so it works with both `extension/auth.Server` and
`extension/extensionauth.Server` without importing either package. Both
middlewares also implement their interfaces structurally, preserving that
dependency baseline. There are no SDK downgrade replacements.

```sh
make test                 # both modules at their minimum dependency baseline
make integration          # build and test both protocols and resource enrichment
make compatibility        # repeat for the six Collector versions below
make fuzz                 # bounded fuzz campaigns for both components
make vulncheck            # scan the built distribution (requires govulncheck)
```

The integration tests use real TLS handshakes over in-memory connections and the
Collector's gRPC and HTTP server configurations. They check allowed URI/DNS certificates,
unlisted SANs, CN-only certificates, untrusted CAs, expired/missing certificates,
plaintext requests, and verified identity propagation. Extension tests also
check every matchable field, rule combinations, context preservation, cancellation
and configuration validation. Concurrent OTLP gRPC/HTTP requests test middleware
on both protocols, independent policies, issuer-only and issuer-fingerprint rules,
empty policies, and certificate attributes on received resources. Real TLS tests
cover unary and streaming gRPC through both auth and middleware. Processor tests cover all three signals, multiple
resources per request, and replacing sender-supplied identity values.

The GitHub Actions workflow runs both modules on Go 1.22, 1.26 and 1.27 and builds
Collector 0.118.0, 0.120.0, 0.147.0, 0.150.0, 0.158.0 and 0.166.0. Middleware
tests run on 0.147+; older versions use the gRPC-only configuration. This is the compatibility matrix, not a
claim that every intermediate release or older version has been tested. Prefer
the latest Collector for deployed systems; older builds are for compatibility.

Upstream references: [Collector 0.166.0 release](https://github.com/open-telemetry/opentelemetry-collector/releases/tag/v0.166.0),
[Collector Builder documentation](https://github.com/open-telemetry/opentelemetry-collector/tree/v0.166.0/cmd/builder).


## Publishing module versions

The modules live in subdirectories, so release tags must include those directory
names. After committing a tested version to this repository, an initial release
can use these tags on the same commit:

```text
mtlsauthextension/v0.1.0
mtlsresourceprocessor/v0.1.0
```

Once those tags have been published, another Collector's builder manifest can use:

```yaml
extensions:
  - gomod: github.com/michaelalang/otc-extension-mtlsauth/mtlsauthextension v0.1.0
processors:
  - gomod: github.com/michaelalang/otc-extension-mtlsauth/mtlsresourceprocessor v0.1.0
```

Those version numbers illustrate the release procedure; check the repository's
tags for versions that actually exist. Local `replace` entries are unnecessary
when using a published version. See Go's [module source organization guide](https://go.dev/doc/modules/managing-source).

Keep private keys, local certificates, generated binaries and contribution
working copies out of commits. `.gitignore` excludes the local `tmp/`, `dist/`,
`.tools/` and Contrib preparation directories. Review the files staged for the
first commit; ignore rules do not remove files already tracked by Git.

## License

Licensed under [Apache-2.0](LICENSE). Each Go module includes a copy of the license.
