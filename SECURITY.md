# Security boundaries and testing

This experimental project authorizes transport-verified client certificates and
copies their identity into telemetry resources. It does not replace the
Collector's TLS implementation or provide a general sandbox for Collector
components. Tests and vulnerability scans reduce risk; they cannot establish
that a Collector can never crash or exhaust resources.

## Certificate handling

Both gRPC interfaces (legacy auth and unary/stream middleware) and HTTP middleware
use the same validation before authorization. Even an empty policy requires a
verified certificate with a safe, bounded identity. Invalid identities produce
gRPC `Unauthenticated` / HTTP 401 without forwarding the request. Error messages
do not contain certificate field values.

Values are never truncated, case-folded or otherwise normalized to make them
match a policy. Text must be valid UTF-8 without Unicode control or format
characters, including NUL, newlines, terminal escapes and bidirectional controls.
Ordinary Unicode names are accepted. Non-text ASN.1 distinguished-name values
are rejected; binary DER, signatures, keys and opaque extensions are not exported
as strings. Nil URI entries, invalid IP lengths, negative/oversized serials and
out-of-range timestamp years are rejected. URI parts are bounded before URL
formatting, and decoded path/userinfo text is checked too. Percent escapes in
query strings remain literal; this component does not interpret them as commands.

Verified identity is snapshotted once per request. It retains no certificate
pointers, and returned SAN lists are independent copies. Matching and resource
enrichment therefore use the same validated values.

| Extension limit | Maximum |
| --- | ---: |
| Leaf DER and directly verified issuer DER, each | 64 KiB |
| Each exposed scalar/array item, including formatted subject and issuer | 4 KiB |
| Combined URI, DNS, IP and email SAN entries | 128 |
| DN entries, including named fields and parsed/extra names, per DN | 128 |
| Components in each DN OID | 32 |
| Unsigned serial number | 32 bytes |
| Exposed identity text budget, including 32 bytes per value/item | 16 KiB |
| Policy rules | 64 |
| Policy alternatives across all rules or legacy lists | 1,024 |
| Total policy value budget, including 32 bytes per alternative | 256 KiB |

Limits are fixed safety bounds, not truncation settings. Large but otherwise
valid certificates/policies can be rejected. Certificate fingerprints still
cover the complete DER bytes within the limit. Subject/issuer text rendering
uses Go's `pkix.Name.String`; representation of uncommon OIDs can differ between
Go versions. Prefer issuer fingerprints when selecting a particular signing key.

## Policy decoding

`allow` scalars are preserved as one exact string, including commas and explicit
empty strings. Alternative identities must use YAML lists. The custom rule
decoder prevents Collector's generic comma-to-list conversion from turning a
single identity such as `admin,reader` into two authorized identities. It rejects
non-string alternatives and applies the same size/text validation to decoded
rules. YAML decoding, every exposed field and this authorization boundary have
regression tests; `FuzzPolicyScalar` exercises scalar decoding.

## Resource enrichment

`mtlsresource` validates all configured identity values before modifying a batch.
It accepts only strings and string arrays (plus absent values), rejecting binary,
nested, invalid-text and oversized values. A panic from another extension's
`AuthData.GetAttribute` callback is converted into a permanent error. Downstream
component panics are not intercepted. A blocking callback from arbitrary Go code
cannot be interrupted safely by this processor; other components remain trusted.

| Processor limit | Maximum |
| --- | ---: |
| Attribute mappings | 32 |
| Destination key / source name | 256 / 64 bytes |
| String or array item | 4 KiB |
| Items per array | 128 |
| Per-resource enrichment budget, including key/value overhead | 32 KiB |
| Resources per incoming batch | 4,096 |
| Existing attributes per resource / per batch | 1,024 / 65,536 |
| Enrichment budget multiplied by resource count | 8 MiB |

The budgets account for string lengths and conservative per-entry allowances;
they are not a measurement of total Collector heap usage. Invalid identities or
oversized batches return Collector permanent errors before mutation/forwarding,
so OTLP senders can stop retrying them. Reduce batch sizes when a limit is hit.
Cancellation is checked before work, while reading identity, and between resource
updates. Cancellation may leave an unforwarded batch partially updated.

Configured identity keys are still overwritten or removed, preventing a sender
from retaining forged certificate attributes. Put this processor before `batch`
or any component that replaces the authenticated request context. Other resource
attributes are not sanitized by this component. The prepared Contrib extension
uses Contrib's resource processor instead of this standalone processor; its
resource-copy limits are governed by that component.

## Deployment and dependencies

Use a current Collector and a supported, patched Go toolchain. The Go 1.22 /
Collector 0.118 module baseline and historical CI builds test API compatibility;
they are **not security-supported production configurations**. Old transport
versions have published advisories, including [GO-2026-6443 for gRPC's xDS
routing](https://pkg.go.dev/vuln/GO-2026-6443). Newer distribution builds select
newer dependencies through Go module version selection. Run a fresh scan of the
actual distribution before deploying or releasing it.

TLS certificate parsing and chain verification happen **before** this extension.
The limits above cannot prevent an attack in those upstream paths. Configure
receiver TLS/client CA verification, request/connection size limits, timeouts,
concurrency controls and the Collector memory limiter for your deployment.
Certificate revocation checks and trust-store updates remain deployment concerns.
See [Go's security releases](https://go.dev/doc/devel/release) and
[govulncheck's analysis scope](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck).

## Reproducible checks

```sh
make test
make integration
FUZZTIME=60s make fuzz
# Also run go test -race ./... in each component module.
go install golang.org/x/vuln/cmd/govulncheck@v1.10.0
make vulncheck
```

`make vulncheck` scans source in the generated distribution's dependency graph
and the compiled binary. Run `make build` after source/dependency changes so the
two scans describe the same artifact. A database/network failure is a failed
check, not a clean result. The security workflow runs on pushes, pull requests
and weekly, with static checks, fuzzing, real TLS integration tests and both
vulnerability scans. Ordinary tests always run fuzz seed corpora, including
malformed UTF-8, NUL/control characters, oversized fields and binary data.

Security regressions must include a deterministic test. Extend the fuzz corpus
when fixing parser/identity boundary failures. Report suspected vulnerabilities
privately to the repository maintainer; use GitHub private vulnerability reporting
if enabled. Do not put private keys, live credentials or sensitive certificates
in public issues or test fixtures.
