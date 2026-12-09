// Copyright The mtlsauth Authors
// SPDX-License-Identifier: Apache-2.0

package mtlsauthextension

import (
	"crypto/x509/pkix"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/confmap"
	"gopkg.in/yaml.v3"
)

func decodePolicyYAML(input string) (*Config, error) {
	var raw map[string]any
	if err := yaml.Unmarshal([]byte(input), &raw); err != nil {
		return nil, err
	}
	cfg := &Config{}
	if err := confmap.NewFromStringMap(raw).Unmarshal(cfg); err != nil {
		return nil, err
	}
	return cfg, cfg.Validate()
}

func TestYAMLMatchEveryExposedField(t *testing.T) {
	identity := policyIdentity()
	identity.cert.Subject.CommonName = "agent,blue"
	identity.cert.Issuer = pkix.Name{Country: []string{"US"}, Organization: []string{"OTC", "Example"}, OrganizationalUnit: []string{"Example Lab"}, CommonName: "otc-mtls-ca"}
	const issuer = "CN=otc-mtls-ca,OU=Example Lab,O=OTC+O=Example,C=US"
	if got := identity.GetAttribute("issuer"); got != issuer {
		t.Fatalf("issuer representation = %v", got)
	}
	for _, field := range identity.GetAttributeNames() {
		var want string
		switch value := identity.GetAttribute(field).(type) {
		case string:
			want = value
		case []string:
			want = value[len(value)-1]
		default:
			t.Fatalf("unexpected type for %s", field)
		}
		for _, list := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/list=%t", field, list), func(t *testing.T) {
				value := fmt.Sprintf("%q", want)
				if list {
					value = "[" + value + "]"
				}
				cfg, err := decodePolicyYAML("allow:\n  - " + field + ": " + value + "\n")
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(cfg.Allow[0][field], []string{want}) {
					t.Fatalf("scalar/list lost exact value: %#v", cfg.Allow)
				}
				if _, err := createAuth(t, cfg).Authenticate(policyContext(identity), nil); err != nil {
					t.Fatalf("decoded %s did not match: %v", field, err)
				}
			})
		}
	}
}

func TestScalarPolicyDoesNotBroadenAuthorization(t *testing.T) {
	for _, value := range []string{"admin,reader", "agent, blue", "agent\\,blue", "", " agent "} {
		t.Run(fmt.Sprintf("%q", value), func(t *testing.T) {
			cfg, err := decodePolicyYAML(fmt.Sprintf("allow:\n  - subject_cn: %q\n", value))
			if err != nil {
				t.Fatal(err)
			}
			auth := createAuth(t, cfg)
			if _, err := auth.Authenticate(verifiedContext(certificate(nil, nil, value)), nil); err != nil {
				t.Fatal(err)
			}
			for _, wrong := range []string{"admin", "reader", "agent", "blue", "unrelated"} {
				if _, err := auth.Authenticate(verifiedContext(certificate(nil, nil, wrong)), nil); err == nil {
					t.Fatalf("scalar %q authorized %q", value, wrong)
				}
			}
		})
	}
	cfg, err := decodePolicyYAML("allow:\n  - subject_cn: [\"admin,reader\", \"operator\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"admin,reader", "operator"} {
		if _, err := createAuth(t, cfg).Authenticate(verifiedContext(certificate(nil, nil, value)), nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInvalidPolicyYAML(t *testing.T) {
	for name, input := range map[string]string{
		"duplicate issuer syntax": "allow:\n  - issuer: issuer: \"CN=CA\"",
		"unknown top level":       "allow_issuer: CN=CA",
		"resource prefix":         "allow:\n  - mtls.issuer: CN=CA",
		"null":                    "allow:\n  - issuer: null",
		"number":                  "allow:\n  - serial_number: 1234",
		"boolean":                 "allow:\n  - subject_cn: true",
		"mixed array":             "allow:\n  - subject_cn: [agent, 42]",
		"nested":                  "allow:\n  - issuer: {issuer: CN=CA}",
		"empty alternatives":      "allow:\n  - issuer: []",
		"empty rule":              "allow: [{}]",
		"invalid rule type":       "allow: [agent]",
		"scalar rule list":        "allow: {issuer: CN=CA}",
		"conflicting legacy":      "allowed_uris: [spiffe://test/agent]\nallow:\n  - issuer: CN=CA",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodePolicyYAML(input); err == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
}

func TestRuleDecodeLimitsAndAtomicity(t *testing.T) {
	tooManyFields := map[string]any{}
	for i := 0; i <= len(certificateAttributeNames); i++ {
		tooManyFields[fmt.Sprint(i)] = "value"
	}
	for name, raw := range map[string]map[string]any{
		"field count":         tooManyFields,
		"field size":          {strings.Repeat("x", 65): "value"},
		"scalar size":         {"subject_cn": strings.Repeat("x", maxFieldBytes+1)},
		"scalar binary":       {"subject_cn": "private\x00payload"},
		"typed array count":   {"subject_cn": make([]string, maxPolicyValues+1)},
		"untyped array count": {"subject_cn": make([]any, maxPolicyValues+1)},
		"aggregate values":    {"subject_cn": make([]string, maxPolicyValues), "issuer": "CN=CA"},
		"invalid typed array": {"subject_cn": []string{"safe", "private\xffpayload"}},
	} {
		t.Run(name, func(t *testing.T) {
			rule := MatchRule{"subject_cn": {"original"}}
			if err := rule.Unmarshal(confmap.NewFromStringMap(raw)); err == nil {
				t.Fatal("unsafe rule decoded")
			}
			if !reflect.DeepEqual(rule, MatchRule{"subject_cn": {"original"}}) {
				t.Fatal("failed decode modified the rule")
			}
		})
	}
	for _, values := range []any{[]string{"admin,reader", "operator"}, []any{"admin,reader", "operator"}} {
		rule := MatchRule{"issuer": {"old"}}
		if err := rule.Unmarshal(confmap.NewFromStringMap(map[string]any{"subject_cn": values})); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(rule, MatchRule{"subject_cn": {"admin,reader", "operator"}}) {
			t.Fatalf("decode merged or split values: %#v", rule)
		}
	}
}

func FuzzPolicyScalar(f *testing.F) {
	for _, value := range []string{"CN=CA,O=Example", "admin,reader", "", "日本", "\x00\xff", strings.Repeat("x", maxFieldBytes+1)} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if len(value) > maxCertificateBytes {
			t.Skip()
		}
		cfg := &Config{}
		err := confmap.NewFromStringMap(map[string]any{"allow": []any{map[string]any{"subject_cn": value}}}).Unmarshal(cfg)
		if err != nil {
			return
		}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		if len(cfg.Allow) != 1 || !reflect.DeepEqual(cfg.Allow[0]["subject_cn"], []string{value}) {
			t.Fatal("decoding changed the authorization value")
		}
		if _, err := createAuth(t, cfg).Authenticate(verifiedContext(certificate(nil, nil, value)), nil); err == nil && !safeText(value, maxFieldBytes) {
			t.Fatal("unsafe identity authorized")
		}
	})
}
