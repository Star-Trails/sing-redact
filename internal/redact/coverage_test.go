package redact

import (
	"strings"
	"testing"

	"github.com/Star-Trails/sing-redact/internal/audit"
)

func TestNestedAndEmbeddedCredentials(t *testing.T) {
	input := `{
		"services":[{"type":"derp","verify_client_url":["https://first.invalid/?accessToken=mock-a",{
			"url":"https://second.invalid/?clientSecret=mock-b#access_token=mock-c",
			"headers":{"Authorization":"mock-d","X-Auth":"mock-e","Custom":["Basic mock-f"]},
			"tls":{"server_name":"sni.invalid","client_key":["mock-g"]}}]}],
		"extra_args":["--arg","https://mock-user:mock-pass@proxy.invalid/","eyJmock.payload.sig","-----BEGIN ENCRYPTED PRIVATE KEY-----\nmock-data","Bearer mock-h"],
		"url":"https://bad.invalid/%ZZ?token=mock-i",
		"callback_url":"https://callback.invalid/#/login?access_token=mock-j"
	}`
	for _, mode := range []Mode{ModeCredentials, ModeShare, ModeStrict} {
		root, out := sanitize(t, input, mode)
		if strings.Contains(out, "mock") || strings.Contains(out, "bad.invalid") || !strings.Contains(out, "--arg") {
			t.Errorf("%s leaked a value or lost array entries: %s", mode, out)
		}
		for _, host := range []string{"first.invalid", "second.invalid", "sni.invalid"} {
			if strings.Contains(out, host) != (mode == ModeCredentials) {
				t.Errorf("%s mishandled %s", mode, host)
			}
		}
		if findings := audit.Scan(root, string(mode)); len(findings) != 0 {
			t.Errorf("%s residual findings: %v", mode, findings)
		}
		if _, again := sanitize(t, out, mode); again != out {
			t.Errorf("%s changed on second pass", mode)
		}
	}
}

func TestPrivateEndpointsAndIdentities(t *testing.T) {
	input := `{
		"inbounds":[{"type":"trojan","fallback":{"server":"mock-a.invalid"},"fallback_for_alpn":{"h2":{"server":"mock-b.invalid"}}},
		{"type":"shadowsocks","destinations":[{"name":"mock-c","server":"mock-d.invalid"}]},
		{"type":"hysteria2","masquerade":"file:///mock-path"},{"type":"hysteria2","masquerade":{"type":"proxy","url":"https://mock-e.invalid/"}},
		{"type":"tun","platform":{"http_proxy":{"server":"mock-f.invalid"}}}],
		"outbounds":[{"type":"snell","obfs_host":"mock-g.invalid"},{"type":"bridge","interface":"mock-h","bridge_name":"mock-i"},
		{"type":"hysteria2","realm":{"stun_servers":"stun://mock-j.invalid"}},{"type":"tailcat","derp_servers":"https://mock-k.invalid"}],
		"tls":{"server_name":"mock-l.invalid","reality":{"enabled":false},"acme":{"domain":["mock-m.invalid"],"dns01_challenge":{"resolvers":["mock-n.invalid"]}}},
		"services":[{"type":"derp","home":"https://mock-o.invalid","mesh_with":[{"server":"mock-p.invalid","host":"mock-q.invalid"}]},
		{"type":"usbip-client","server":"mock-r.invalid","devices":[{"serial":"mock-s"}]},{"type":"api","dashboard":{"path":"/mock-t"}}],
		"endpoints":[{"type":"openconnect","server":"https://mock-u.invalid/path"},{"type":"openvpn-server","remote":"mock-v.invalid","tls":{"client_name":"mock-w"},
		"push":{"routes":["10.23.1.0/24"],"dns_servers":[{"sni":"mock-x.invalid","addresses":["10.23.2.1"],"resolve_domains":["mock-y.invalid"]}]}},
		{"type":"openvpn-client","route_gateway":"10.23.3.1","routes":["10.23.4.0/24"]}],
		"route":{"rules":[{"network_interface_address":{"wifi":["10.23.5.0/24"]},"source_ip_cidr":"100.64.12.34/32","server":"dns-tag"}]},
		"dns":{"servers":[{"type":"dhcp","interface":"mock-z"},{"type":"hosts","predefined":{"secret-test.invalid":"100.64.12.34"}}]},
		"network_namespaces":[{"pid_file":"/mock-pid"}],"experimental":{"clash_api":{"cache_file":"/mock-cache"},"v2ray_api":{"stats":{"users":["mock-name"]}}}
	}`
	for _, mode := range []Mode{ModeCredentials, ModeShare, ModeStrict} {
		_, out := sanitize(t, input, mode)
		for _, literal := range []string{"mock-", "10.23.", "100.64.12.34"} {
			if strings.Contains(out, literal) != (mode == ModeCredentials) {
				t.Errorf("%s unexpected %s: %s", mode, literal, out)
			}
		}
		if !strings.Contains(out, "dns-tag") || !strings.Contains(out, `"wifi"`) || strings.Contains(out, "<REDACTED:SECRET>") {
			t.Errorf("%s changed graph or map semantics: %s", mode, out)
		}
	}
}

func TestStrictDNSRecordsAndLegacyTUN(t *testing.T) {
	input := `{"dns":{"rules":[{"answer":["mock.invalid. IN A 10.1.2.3"],"response_ns":"mock.invalid. IN NS ns.invalid."}]},"inbounds":[{"type":"tun","inet4_address":"10.1.2.3/24","inet6_route_address":["fdab::/48"]}]}`
	for _, mode := range []Mode{ModeShare, ModeStrict} {
		_, out := sanitize(t, input, mode)
		for _, literal := range []string{"mock.invalid", "10.1.2.3", "fdab::"} {
			if strings.Contains(out, literal) != (mode == ModeShare) {
				t.Errorf("%s mishandled %s", mode, literal)
			}
		}
	}
}
