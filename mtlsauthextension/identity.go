// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits apply before formatting, hashing or copying certificate data. They
// bound work after TLS verification; they cannot limit the TLS handshake itself.
const (
	maxCertificateBytes = 64 * 1024
	maxFieldBytes       = 4096
	maxIdentityBytes    = 16 * 1024
	maxSANs             = 128
	maxNameEntries      = 128
	maxOIDParts         = 32
	maxSerialBytes      = 32
	maxPolicyRules      = 64
	maxPolicyValues     = 1024
	maxPolicyBytes      = 256 * 1024
)

// Never include untrusted certificate contents in errors returned to clients.
var errInvalidIdentity = errors.New("mtlsauth: certificate identity is malformed or exceeds safety limits")

// safeText preserves exact matching: reject unsafe text, never normalize or
// truncate it. Binary DER signatures/keys are not text and are not exposed.
func safeText(s string, limit int) bool {
	if len(s) > limit || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func safeName(n pkix.Name) bool {
	count, size := 0, 0
	add := func(s string) bool {
		count++
		if count > maxNameEntries || !safeText(s, maxFieldBytes) {
			return false
		}
		size += len(s)
		return size <= maxIdentityBytes
	}
	if !add(n.CommonName) || !add(n.SerialNumber) {
		return false
	}
	for _, list := range [][]string{n.Country, n.Organization, n.OrganizationalUnit, n.Locality, n.Province, n.StreetAddress, n.PostalCode} {
		if len(list) > maxNameEntries-count {
			return false
		}
		for _, s := range list {
			if !add(s) {
				return false
			}
		}
	}
	for _, list := range [][]pkix.AttributeTypeAndValue{n.Names, n.ExtraNames} {
		if len(list) > maxNameEntries-count {
			return false
		}
		for _, entry := range list {
			// Only text DN values are exported. In particular, never dispatch fmt or
			// ASN.1 reflection to arbitrary interface values supplied by another component.
			value, ok := entry.Value.(string)
			if !ok || !add(value) || len(entry.Type) < 2 || len(entry.Type) > maxOIDParts {
				return false
			}
			if entry.Type[0] < 0 || entry.Type[0] > 2 || entry.Type[1] < 0 || (entry.Type[0] < 2 && entry.Type[1] > 39) {
				return false
			}
			for _, part := range entry.Type {
				if part < 0 {
					return false
				}
			}
		}
	}
	return true
}

func safeURI(u *url.URL) bool {
	if u == nil {
		return false
	}
	size := 0
	parts := []string{u.Scheme, u.Opaque, u.Host, u.Path, u.RawPath, u.RawQuery, u.Fragment, u.RawFragment}
	if u.User != nil {
		password, _ := u.User.Password()
		parts = append(parts, u.User.Username(), password)
	}
	for _, part := range parts {
		if !safeText(part, maxFieldBytes) {
			return false
		}
		size += len(part)
		if size > maxFieldBytes {
			return false
		}
	}
	return true
}

// Build an immutable snapshot once per request. No certificate pointer, mutable
// SAN slice or lazy formatter escapes into the telemetry pipeline.
func newCertAuthData(cert, issuer *x509.Certificate, protocol string) (*certAuthData, error) {
	if cert == nil || len(cert.Raw) > maxCertificateBytes || (issuer != nil && len(issuer.Raw) > maxCertificateBytes) {
		return nil, errInvalidIdentity
	}
	if protocol != "grpc" && protocol != "http" {
		return nil, errInvalidIdentity
	}
	if !safeName(cert.Subject) || !safeName(cert.Issuer) {
		return nil, errInvalidIdentity
	}
	remaining := maxSANs
	for _, count := range []int{len(cert.URIs), len(cert.DNSNames), len(cert.IPAddresses), len(cert.EmailAddresses)} {
		if count > remaining {
			return nil, errInvalidIdentity
		}
		remaining -= count
	}
	if cert.SerialNumber != nil && (cert.SerialNumber.Sign() < 0 || cert.SerialNumber.BitLen() > maxSerialBytes*8) {
		return nil, errInvalidIdentity
	}
	for _, date := range []time.Time{cert.NotBefore, cert.NotAfter} {
		if year := date.UTC().Year(); year < 0 || year > 9999 {
			return nil, errInvalidIdentity
		}
	}
	attributes := make(map[string]any, len(certificateAttributeNames))
	size := 0
	add := func(key, value string) bool {
		if !safeText(value, maxFieldBytes) {
			return false
		}
		size += len(value) + 32
		if size > maxIdentityBytes {
			return false
		}
		attributes[key] = value
		return true
	}
	serial := ""
	if cert.SerialNumber != nil {
		serial = cert.SerialNumber.Text(16)
	}
	for key, value := range map[string]string{
		"protocol": protocol, "subject": cert.Subject.String(), "subject_cn": cert.Subject.CommonName,
		"issuer": cert.Issuer.String(), "serial_number": serial, "fingerprint_sha256": certificateFingerprint(cert),
		"not_before": cert.NotBefore.UTC().Format(time.RFC3339), "not_after": cert.NotAfter.UTC().Format(time.RFC3339),
	} {
		if !add(key, value) {
			return nil, errInvalidIdentity
		}
	}
	if issuer != nil && len(issuer.Raw) != 0 {
		if !add("issuer_fingerprint_sha256", certificateFingerprint(issuer)) {
			return nil, errInvalidIdentity
		}
	}
	uris := make([]string, len(cert.URIs))
	for i, u := range cert.URIs {
		if !safeURI(u) {
			return nil, errInvalidIdentity
		}
		uris[i] = u.String()
	}
	ips := make([]string, len(cert.IPAddresses))
	for i, ip := range cert.IPAddresses {
		if len(ip) != 4 && len(ip) != 16 {
			return nil, errInvalidIdentity
		}
		ips[i] = ip.String()
	}
	for key, list := range map[string][]string{"san_uris": uris, "san_ips": ips, "san_dns": cert.DNSNames, "san_emails": cert.EmailAddresses} {
		for _, value := range list {
			if !safeText(value, maxFieldBytes) {
				return nil, errInvalidIdentity
			}
			size += len(value) + 32
			if size > maxIdentityBytes {
				return nil, errInvalidIdentity
			}
		}
		attributes[key] = slices.Clone(list)
	}
	return &certAuthData{attributes: attributes}, nil
}

func certificateFingerprint(cert *x509.Certificate) string {
	if len(cert.Raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}
