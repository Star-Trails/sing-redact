package app

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/Star-Trails/sing-redact/internal/audit"
	"github.com/Star-Trails/sing-redact/internal/jsonx"
	"github.com/Star-Trails/sing-redact/internal/redact"
)

// buildSyntheticConfig deterministically generates a realistic synthetic sing-box
// configuration with no private data, optionally formatted as JSONC with # comments.
func buildSyntheticConfig(outbounds, rules, hosts int, withComments bool) []byte {
	var b strings.Builder
	b.Grow((outbounds*320 + rules*220 + hosts*48) + 4096)
	b.WriteString("{\n")
	if withComments {
		b.WriteString("  // Synthetic sing-box configuration for benchmarking\n")
		b.WriteString("  # Hash comment /home/synthetic/sing-box.json\n")
	}
	b.WriteString(`  "$schema": "https://sing-box.sagernet.org/schema.json",` + "\n")
	b.WriteString(`  "log": {"level": "info", "output": "/var/log/sing-box/synthetic.log"},` + "\n")

	// DNS section
	b.WriteString(`  "dns": {` + "\n")
	b.WriteString(`    "servers": [` + "\n")
	b.WriteString(`      {"type": "https", "tag": "dns-remote", "server": "dns.synthetic.invalid", "server_port": 443, "path": "/dns-query", "headers": {"Authorization": "Bearer synthetic-dns-token", "Host": "dns.synthetic.invalid"}},` + "\n")
	b.WriteString(`      {"type": "hosts", "tag": "dns-hosts", "path": "/etc/sing-box/hosts", "predefined": {` + "\n")
	for i := range hosts {
		comma := ","
		if i == hosts-1 && !withComments {
			comma = ""
		}
		fmt.Fprintf(&b, "        \"host-%d.lan.invalid\": [\"192.168.%d.%d\"]%s\n", i, (i/250)+1, (i%250)+1, comma)
	}
	b.WriteString("      }}\n")
	b.WriteString("    ],\n")
	b.WriteString(`    "rules": [` + "\n")
	for i := range min(rules, 64) {
		comma := ","
		if i == min(rules, 64)-1 {
			comma = ""
		}
		fmt.Fprintf(&b, "      {\"domain\": [\"dns-%d.synthetic.invalid\"], \"wifi_ssid\": [\"CorpWiFi-%d\"], \"action\": \"route\", \"server\": \"dns-remote\"}%s\n", i, i%4, comma)
	}
	b.WriteString("    ]\n")
	b.WriteString("  },\n")

	// Inbounds section
	b.WriteString(`  "inbounds": [` + "\n")
	b.WriteString(`    {"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"], "dns_address": ["172.19.0.2"], "auto_route": true, "strict_route": true},` + "\n")
	b.WriteString(`    {"type": "vless", "tag": "vless-in", "listen_port": 8443, "users": [{"name": "alice-in", "uuid": "bf000d23-0752-40b4-affe-68f7707a9661"}], "tls": {"enabled": true, "key": ["-----BEGIN PRIVATE KEY-----", "SYNTHETIC_KEY", "-----END PRIVATE KEY-----"], "key_path": "/etc/sing-box/server.key", "reality": {"enabled": true, "private_key": "SYNTHETIC_REALITY_PRIV", "public_key": "SYNTHETIC_REALITY_PUB", "short_id": ["12345678", "abcdef12"], "handshake": {"server": "origin.synthetic.invalid", "server_port": 443}}}}` + "\n")
	b.WriteString("  ],\n")

	// Outbounds section
	b.WriteString(`  "outbounds": [` + "\n")
	for i := range outbounds {
		if withComments && i%16 == 0 {
			fmt.Fprintf(&b, "    /* outbound batch %d */\n", i)
		}
		switch i % 4 {
		case 0:
			fmt.Fprintf(&b, `    {"type": "vless", "tag": "vless-%d", "server": "node-%d.synthetic.invalid", "server_port": 443, "uuid": "c15942d8-ba5e-49d3-b9b2-%012d", "tls": {"enabled": true, "server_name": "cdn.example.org", "reality": {"enabled": true, "public_key": "REALITY_PUB_%04d", "short_id": "deadbeef"}}, "transport": {"type": "ws", "path": "/ws-%d", "headers": {"X-API-Key": "ws-secret-%d", "User-Agent": "sing-box"}}}`, i, i, i, i, i, i)
		case 1:
			fmt.Fprintf(&b, `    {"type": "trojan", "tag": "trojan-%d", "server": "tr-%d.synthetic.invalid", "server_port": 8443, "password": "trojan-pass-%d", "tls": {"enabled": true, "server_name": "sni-%d.synthetic.invalid"}}`, i, i, i, i)
		case 2:
			fmt.Fprintf(&b, `    {"type": "hysteria2", "tag": "hy2-%d", "server": "hy2-%d.synthetic.invalid", "server_port": 443, "password": "hy2-pass-%d", "obfs": {"type": "salamander", "password": "obfs-pass-%d"}, "tls": {"enabled": true, "server_name": "hy2-sni-%d.synthetic.invalid"}}`, i, i, i, i, i)
		default:
			fmt.Fprintf(&b, `    {"type": "shadowsocks", "tag": "ss-%d", "server": "198.18.%d.%d", "server_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "ss-pass-%d", "plugin_opts": "host=ss-%d.synthetic.invalid"}`, i, (i/250)+1, (i%250)+1, i, i)
		}
		b.WriteString(",\n")
	}
	b.WriteString(`    {"type": "direct", "tag": "direct"}` + "\n")
	b.WriteString("  ],\n")

	// Endpoints section
	b.WriteString(`  "endpoints": [` + "\n")
	b.WriteString(`    {"type": "wireguard", "tag": "wg-0", "address": ["10.10.0.2/32", "fd00:10::2/128"], "private_key": "WG_PRIV_SYNTHETIC", "peers": [{"address": "wg.synthetic.invalid", "port": 51820, "public_key": "WG_PUB_SYNTHETIC", "pre_shared_key": "WG_PSK_SYNTHETIC", "allowed_ips": ["10.0.0.0/8"], "reserved": [1, 2, 3]}]},` + "\n")
	b.WriteString(`    {"type": "tailscale", "tag": "ts-0", "state_directory": "/var/lib/tailscale", "auth_key": "tskey-auth-synthetic-1234567890", "control_url": "https://control.synthetic.invalid/?token=ts-tok", "hostname": "router-01", "exit_node": "exit.synthetic.invalid"}` + "\n")
	b.WriteString("  ],\n")

	// Route section
	b.WriteString(`  "route": {` + "\n")
	b.WriteString(`    "final": "direct",` + "\n")
	b.WriteString(`    "default_interface": "eth0",` + "\n")
	b.WriteString(`    "rules": [` + "\n")
	for i := range rules {
		comma := ","
		if i == rules-1 {
			comma = ""
		}
		fmt.Fprintf(&b, `      {"domain": ["app-%d.synthetic.invalid", "svc-%d.corp.invalid"], "source_ip_cidr": ["10.20.%d.0/24"], "ip_cidr": ["172.20.%d.0/24"], "process_name": ["app-%d.exe"], "process_path": ["/usr/local/bin/app-%d"], "source_mac_address": ["aa:bb:cc:dd:%02x:%02x"], "outbound": "vless-%d"}%s`+"\n", i, i, i%256, i%256, i%32, i%32, (i>>8)&0xff, i&0xff, i%max(outbounds, 1), comma)
	}
	b.WriteString("    ],\n")
	b.WriteString(`    "rule_set": [` + "\n")
	b.WriteString(`      {"type": "local", "tag": "local-rs", "path": "/etc/sing-box/rules/local.srs"},` + "\n")
	b.WriteString(`      {"type": "remote", "tag": "remote-rs", "url": "https://alice:secret@rules.synthetic.invalid/geo.srs?token=rs-tok"}` + "\n")
	b.WriteString("    ]\n")
	b.WriteString("  },\n")

	b.WriteString(`  "experimental": {"cache_file": {"enabled": true, "path": "/var/cache/sing-box/cache.db"}, "clash_api": {"external_controller": "127.0.0.1:9090", "secret": "clash-api-secret"}}` + "\n")
	b.WriteString("}\n")
	return []byte(b.String())
}

func BenchmarkEndToEndPipeline(b *testing.B) {
	fixtureData, err := os.ReadFile("../../testdata/all-sensitive.json")
	if err != nil {
		b.Fatal(err)
	}
	datasets := []struct {
		name string
		data []byte
	}{
		{"FixtureJSONC_15KB", fixtureData},
		{"SyntheticMedJSON", buildSyntheticConfig(80, 200, 64, false)},
		{"SyntheticMedJSONC", buildSyntheticConfig(80, 200, 64, true)},
		{"SyntheticLargeJSON", buildSyntheticConfig(400, 1200, 256, false)},
	}

	engine, err := redact.NewEngine()
	if err != nil {
		b.Fatal(err)
	}

	for _, ds := range datasets {
		for _, mode := range []redact.Mode{redact.ModeShare, redact.ModeStrict} {
			name := fmt.Sprintf("%s/%s", ds.name, mode)
			b.Run(name, func(b *testing.B) {
				b.SetBytes(int64(len(ds.data)))
				b.ReportAllocs()
				for b.Loop() {
					root, err := jsonx.Parse(ds.data)
					if err != nil {
						b.Fatal(err)
					}
					ops, err := engine.Plan(root, mode)
					if err != nil {
						b.Fatal(err)
					}
					if _, err := redact.Apply(root, ops); err != nil {
						b.Fatal(err)
					}
					out, err := root.MarshalIndent()
					if err != nil {
						b.Fatal(err)
					}
					_ = audit.Scan(root, string(mode))
					if len(out) == 0 {
						b.Fatal("empty output")
					}
				}
			})
		}
	}
}

func BenchmarkCLIEndToEnd(b *testing.B) {
	med := buildSyntheticConfig(80, 200, 64, false)
	large := buildSyntheticConfig(400, 1200, 256, false)
	cases := []struct {
		name string
		data []byte
		mode string
	}{
		{"SyntheticMedJSON/share", med, "share"},
		{"SyntheticMedJSON/strict", med, "strict"},
		{"SyntheticLargeJSON/share", large, "share"},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(len(tc.data)))
			b.ReportAllocs()
			args := []string{"--stdin", "--stdout", "--mode", tc.mode}
			for b.Loop() {
				app := App{
					Stdin:  bytes.NewReader(tc.data),
					Stdout: io.Discard,
					Stderr: io.Discard,
				}
				if code := app.Run(args); code != 0 {
					b.Fatalf("CLI exited with code %d", code)
				}
			}
		})
	}
}
