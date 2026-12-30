package audit

import (
	"testing"

	"github.com/Star-Trails/sing-redact/internal/jsonx"
)

func TestScanFindsResidualSecretsWithoutValues(t *testing.T) {
	root, err := jsonx.Parse([]byte(`{
		"authorization":"Bearer remaining-secret",
		"url":"https://alice:secret@example.com/?token=abc",
		"material":"-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----",
		"jwt":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.signature",
		"opaque":"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
	}`))
	if err != nil {
		t.Fatal(err)
	}
	findings := Scan(root, "share")
	categories := make(map[string]bool)
	for _, finding := range findings {
		categories[finding.Category] = true
		if finding.Path == "" {
			t.Fatal("audit finding lacks JSON path")
		}
	}
	for _, expected := range []string{"AUTHORIZATION_REMAINS", "URL_CREDENTIAL_REMAINS", "PRIVATE_KEY_REMAINS", "JWT_REMAINS", "SUSPICIOUS_HIGH_ENTROPY"} {
		if !categories[expected] {
			t.Errorf("missing audit category %s: %#v", expected, findings)
		}
	}
}

func TestScanEmbeddedSecrets(t *testing.T) {
	root, err := jsonx.Parse([]byte(`{"extra_args":["https://test.invalid/%ZZ?token=mock", "https://test.invalid/?accessToken=mock", "https://test.invalid/#access_token=mock", "user-abc-----BEGIN ENCRYPTED PRIVATE KEY-----"],"predefined":{"secret-test.invalid":"10.1.2.3"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if findings := Scan(root, "share"); len(findings) != 4 {
		t.Fatalf("unexpected findings: %v", findings)
	}
}

func TestScanProtocolCredentials(t *testing.T) {
	root, err := jsonx.Parse([]byte(`{"outbounds":[{"type":"hysteria","auth":"VEVTVA==","auth_str":"mock","obfs":"mock"}],"endpoints":[{"type":"openvpn-client","auth":"SHA256"},{"form_entries":[{"value":"mock"}]}],"headers":{"X-Signature":"mock"},"url":"https://test.invalid/?sig=user-123"}`))
	if err != nil {
		t.Fatal(err)
	}
	if findings := Scan(root, "share"); len(findings) != 6 {
		t.Fatalf("unexpected findings: %v", findings)
	}
}

func TestScanBetaCredentials(t *testing.T) {
	root, err := jsonx.Parse([]byte(`{"endpoints":[{"type":"netbird","setup_key":"user-123"},{"type":"ikev2-server","key":["raw"]}],"key":"public"}`))
	if err != nil {
		t.Fatal(err)
	}
	if findings := Scan(root, "share"); len(findings) != 2 {
		t.Fatalf("unexpected findings: %v", findings)
	}
}

func TestScanAcceptsToolPlaceholders(t *testing.T) {
	root, err := jsonx.Parse([]byte(`{"password":"<REDACTED:PASSWORD>","token":"<REDACTED:TOKEN>","server":"redacted.example","uuid":"00000000-0000-4000-8000-000000000000"}`))
	if err != nil {
		t.Fatal(err)
	}
	if findings := Scan(root, "share"); len(findings) != 0 {
		t.Fatalf("placeholders produced findings: %#v", findings)
	}
}

func TestScanAllowsExpectedPublicMaterialOutsideStrict(t *testing.T) {
	root, err := jsonx.Parse([]byte(`{
		"outbounds": [{
			"tls": {
				"reality": {"public_key": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"},
				"ech": {"config": ["ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"]}
			}
		}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if findings := Scan(root, "share"); len(findings) != 0 {
		t.Fatalf("share audit rejected expected public material: %#v", findings)
	}
	if findings := Scan(root, "credentials"); len(findings) != 0 {
		t.Fatalf("credentials audit rejected expected public material: %#v", findings)
	}
	if findings := Scan(root, "strict"); len(findings) != 2 {
		t.Fatalf("strict audit findings = %#v, want two fingerprints", findings)
	}
}

func TestScanAllowsDERPVerifyClientKeyPublicMaterial(t *testing.T) {
	const publicKey = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	root, err := jsonx.Parse([]byte(`{"services":[{"type":"derp","verify_client_key":["` + publicKey + `"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"credentials", "share"} {
		if findings := Scan(root, mode); len(findings) != 0 {
			t.Fatalf("%s audit rejected verify_client_key: %#v", mode, findings)
		}
	}
	strictFindings := Scan(root, "strict")
	if len(strictFindings) != 1 || strictFindings[0].Category != "SUSPICIOUS_HIGH_ENTROPY" {
		t.Fatalf("strict unredacted findings = %#v, want one SUSPICIOUS_HIGH_ENTROPY", strictFindings)
	}
	redacted, err := jsonx.Parse([]byte(`{"services":[{"type":"derp","verify_client_key":["<REDACTED:FINGERPRINT>"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if findings := Scan(redacted, "strict"); len(findings) != 0 {
		t.Fatalf("strict audit rejected redacted verify_client_key: %#v", findings)
	}
}
