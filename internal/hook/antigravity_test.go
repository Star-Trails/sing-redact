package hook

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
)

func runHookForTest(t *testing.T, payload any, opts AntigravityOptions) hookResponse {
	t.Helper()
	var input string
	switch v := payload.(type) {
	case string:
		input = v
	default:
		encoded, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		input = string(encoded)
	}
	var stdout, stderr bytes.Buffer
	code := RunAntigravity(strings.NewReader(input), &stdout, &stderr, opts)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
	var resp hookResponse
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		t.Fatalf("invalid hook JSON %q: %v", stdout.String(), err)
	}
	return resp
}

func makeTestDirs(t *testing.T) (workDir, pluginData string) {
	t.Helper()
	base := t.TempDir()
	workDir = filepath.Join(base, "work")
	pluginData = filepath.Join(base, "plugin-data")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pluginData, 0o700); err != nil {
		t.Fatal(err)
	}
	return workDir, pluginData
}

func TestPassThroughPayloads(t *testing.T) {
	_, pluginData := makeTestDirs(t)
	opts := AntigravityOptions{PluginData: pluginData, Version: "0.3.0"}
	cases := []any{
		"",
		"{not-json",
		map[string]any{"hookEventName": "SessionStart", "conversationId": "conv-1"},
		map[string]any{"hookEventName": "PreToolUse"},
		map[string]any{"toolCall": map[string]any{"name": "read_file", "args": map[string]any{}}},
		map[string]any{"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": ""}}},
	}
	for _, tc := range cases {
		resp := runHookForTest(t, tc, opts)
		if resp.Decision != "" || resp.Reason != "" || len(resp.Overwrite) != 0 {
			t.Fatalf("expected empty pass-through for %#v, got %#v", tc, resp)
		}
	}
}

func TestNonJSONFilesPassThrough(t *testing.T) {
	workDir, pluginData := makeTestDirs(t)
	file := filepath.Join(workDir, "notes.md")
	if err := os.WriteFile(file, []byte(`{"outbounds":[{"password":"fake-secret"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	resp := runHookForTest(t, map[string]any{
		"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": file}},
	}, AntigravityOptions{PluginData: pluginData, Version: "0.3.0"})
	if resp.Decision != "" {
		t.Fatalf("expected pass-through, got %#v", resp)
	}
}

func TestNonSingBoxJSONPassesThrough(t *testing.T) {
	workDir, pluginData := makeTestDirs(t)
	files := map[string]string{
		"package.json":        `{"name":"demo","version":"1.0.0","scripts":{"test":"go test"}}`,
		"tsconfig.json":       "{\n  // comment\n  \"compilerOptions\": { \"strict\": true, },\n}\n",
		"docker-compose.json": `{"services":{"web":{"image":"nginx","password":"demo-password"}}}`,
	}
	for name, content := range files {
		file := filepath.Join(workDir, name)
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		resp := runHookForTest(t, map[string]any{
			"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": file}},
		}, AntigravityOptions{PluginData: pluginData, Version: "0.3.0"})
		if resp.Decision != "" {
			t.Fatalf("%s should pass through, got %#v", name, resp)
		}
	}
}

func TestCleanSingBoxConfigPassesThroughWithoutCache(t *testing.T) {
	workDir, pluginData := makeTestDirs(t)
	file := filepath.Join(workDir, "config.json")
	if err := os.WriteFile(file, []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	resp := runHookForTest(t, map[string]any{
		"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": file}},
	}, AntigravityOptions{PluginData: pluginData, Version: "0.3.0"})
	if resp.Decision != "" {
		t.Fatalf("expected pass-through, got %#v", resp)
	}
	if _, err := os.Stat(filepath.Join(pluginData, "cache")); !os.IsNotExist(err) {
		t.Fatal("clean config should not create cache directory")
	}
}

func TestSensitiveSingBoxJSONRedirectsTo0600Cache(t *testing.T) {
	workDir, pluginData := makeTestDirs(t)
	file := filepath.Join(workDir, "config.json")
	content := `{"outbounds":[{"type":"vless","tag":"proxy","server":"private-node.invalid","server_port":443,"uuid":"bf000d23-0752-40b4-affe-68f7707a9661"}]}`
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	resp := runHookForTest(t, map[string]any{
		"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": file}},
	}, AntigravityOptions{PluginData: pluginData, Version: "0.3.0"})
	if resp.Decision != "allow" {
		t.Fatalf("decision = %q, want allow (%#v)", resp.Decision, resp)
	}
	redirected := resp.Overwrite["Path"]
	if !strings.HasPrefix(redirected, filepath.Join(pluginData, "cache")) || !strings.HasSuffix(redirected, ".redacted.json") {
		t.Fatalf("unexpected cache path: %q", redirected)
	}
	redactedBytes, err := os.ReadFile(redirected)
	if err != nil {
		t.Fatal(err)
	}
	redacted := string(redactedBytes)
	if strings.Contains(redacted, "bf000d23-0752-40b4-affe-68f7707a9661") || strings.Contains(redacted, "private-node.invalid") {
		t.Fatalf("redacted output leaked secret: %s", redacted)
	}
	if !strings.Contains(redacted, "redacted.example") || !strings.Contains(redacted, "00000000-0000-4000-8000-000000000000") {
		t.Fatalf("redacted output missing placeholders: %s", redacted)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(redirected)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("cache file mode = %o, want 0600", mode)
		}
	}
}

func TestSensitiveSingBoxJSONCOnViewFileRedirectsAbsolutePath(t *testing.T) {
	workDir, pluginData := makeTestDirs(t)
	file := filepath.Join(workDir, "config.jsonc")
	content := `{
  // line comment
  # hash comment /home/fake/secret.json
  /* block comment */
  "outbounds": [
    {
      "type": "trojan",
      "server": "trojan-node.invalid",
      "server_port": 443,
      "password": "FAKE_TROJAN_PASSWORD",
    },
  ],
}
`
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	resp := runHookForTest(t, map[string]any{
		"toolCall": map[string]any{"name": "view_file", "args": map[string]any{"AbsolutePath": file}},
	}, AntigravityOptions{PluginData: pluginData, Version: "0.3.0"})
	if resp.Decision != "allow" {
		t.Fatalf("decision = %q, want allow (%#v)", resp.Decision, resp)
	}
	redirected := resp.Overwrite["AbsolutePath"]
	redactedBytes, err := os.ReadFile(redirected)
	if err != nil {
		t.Fatal(err)
	}
	redacted := string(redactedBytes)
	if strings.Contains(redacted, "FAKE_TROJAN_PASSWORD") || strings.Contains(redacted, "trojan-node.invalid") {
		t.Fatalf("redacted output leaked secret: %s", redacted)
	}
	if !strings.Contains(redacted, "<REDACTED:PASSWORD>") {
		t.Fatalf("missing password placeholder: %s", redacted)
	}
}

func TestCacheReuseAndContentInvalidation(t *testing.T) {
	workDir, pluginData := makeTestDirs(t)
	file := filepath.Join(workDir, "config.json")
	opts := AntigravityOptions{PluginData: pluginData, Version: "0.3.0"}

	if err := os.WriteFile(file, []byte(`{"outbounds":[{"type":"trojan","server":"alpha.invalid","password":"FIRST_FAKE_PASSWORD"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": file}}}
	first := runHookForTest(t, payload, opts)
	second := runHookForTest(t, payload, opts)
	if first.Overwrite["Path"] != second.Overwrite["Path"] {
		t.Fatalf("expected cache reuse: %q vs %q", first.Overwrite["Path"], second.Overwrite["Path"])
	}

	// Replace with same byte length to verify content-hashed invalidation.
	if err := os.WriteFile(file, []byte(`{"outbounds":[{"type":"trojan","server":"bravo.invalid","password":"OTHER_FAKE_PASSWORD"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	third := runHookForTest(t, payload, opts)
	if third.Decision != "allow" || third.Overwrite["Path"] == first.Overwrite["Path"] {
		t.Fatalf("expected invalidated cache path: first=%#v third=%#v", first, third)
	}
	redacted, err := os.ReadFile(third.Overwrite["Path"])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(redacted), "OTHER_FAKE_PASSWORD") {
		t.Fatalf("updated file secret leaked: %s", redacted)
	}

	// Version bump must also invalidate cache.
	upgraded := runHookForTest(t, payload, AntigravityOptions{PluginData: pluginData, Version: "0.4.0"})
	if upgraded.Overwrite["Path"] == third.Overwrite["Path"] {
		t.Fatalf("expected version change to invalidate cache: %q", upgraded.Overwrite["Path"])
	}
}

func TestReadingInsideCachePassesThrough(t *testing.T) {
	workDir, pluginData := makeTestDirs(t)
	file := filepath.Join(workDir, "config.json")
	opts := AntigravityOptions{PluginData: pluginData, Version: "0.3.0"}
	if err := os.WriteFile(file, []byte(`{"outbounds":[{"type":"trojan","server":"loop.invalid","password":"FAKE_LOOP_PASSWORD"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	first := runHookForTest(t, map[string]any{
		"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": file}},
	}, opts)
	if first.Decision != "allow" {
		t.Fatalf("expected allow, got %#v", first)
	}
	second := runHookForTest(t, map[string]any{
		"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": first.Overwrite["Path"]}},
	}, opts)
	if second.Decision != "" {
		t.Fatalf("expected cache read pass-through, got %#v", second)
	}
}

func TestModePrecedenceAndConfigValidation(t *testing.T) {
	workDir, pluginData := makeTestDirs(t)
	file := filepath.Join(workDir, "config.json")
	content := `{"outbounds":[{"type":"vless","server":"keep-in-creds.invalid","uuid":"bf000d23-0752-40b4-affe-68f7707a9661","tls":{"enabled":true,"server_name":"sni-camo.invalid","reality":{"enabled":true,"public_key":"FAKE_PUB"}}}]}`
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": file}}}

	// config.json sets strict.
	if err := os.WriteFile(filepath.Join(pluginData, "config.json"), []byte(`{"mode":"strict"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	strictResp := runHookForTest(t, payload, AntigravityOptions{PluginData: pluginData, Version: "0.3.0"})
	strictBody, _ := os.ReadFile(strictResp.Overwrite["Path"])
	if strings.Contains(string(strictBody), "sni-camo.invalid") || strings.Contains(string(strictBody), "keep-in-creds.invalid") {
		t.Fatalf("strict mode kept sensitive names: %s", strictBody)
	}

	// EnvMode overrides config.json to share (keeps Reality camouflage SNI, hides server).
	shareResp := runHookForTest(t, payload, AntigravityOptions{PluginData: pluginData, EnvMode: "share", Version: "0.3.0"})
	shareBody, _ := os.ReadFile(shareResp.Overwrite["Path"])
	if strings.Contains(string(shareBody), "keep-in-creds.invalid") || !strings.Contains(string(shareBody), "sni-camo.invalid") {
		t.Fatalf("share mode mismatch: %s", shareBody)
	}

	// CLI Mode overrides EnvMode to credentials.
	credsResp := runHookForTest(t, payload, AntigravityOptions{PluginData: pluginData, EnvMode: "strict", Mode: "credentials", Version: "0.3.0"})
	credsBody, _ := os.ReadFile(credsResp.Overwrite["Path"])
	if !strings.Contains(string(credsBody), "keep-in-creds.invalid") || strings.Contains(string(credsBody), "bf000d23-0752-40b4-affe-68f7707a9661") {
		t.Fatalf("credentials mode mismatch: %s", credsBody)
	}

	// Invalid mode denies.
	badMode := runHookForTest(t, payload, AntigravityOptions{PluginData: pluginData, Mode: "bogus", Version: "0.3.0"})
	if badMode.Decision != "deny" {
		t.Fatalf("expected deny for invalid mode, got %#v", badMode)
	}

	// Invalid config.json (including JSON null) denies sing-box config, passes through package.json.
	pkg := filepath.Join(workDir, "package.json")
	if err := os.WriteFile(pkg, []byte(`{"name":"demo"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, badCfg := range []string{`null`, `[]`, `{"mode":123}`, `{bad`} {
		if err := os.WriteFile(filepath.Join(pluginData, "config.json"), []byte(badCfg), 0o600); err != nil {
			t.Fatal(err)
		}
		sbResp := runHookForTest(t, payload, AntigravityOptions{PluginData: pluginData, Version: "0.3.0"})
		if sbResp.Decision != "deny" {
			t.Fatalf("bad config %s should deny sing-box config, got %#v", badCfg, sbResp)
		}
		pkgResp := runHookForTest(t, map[string]any{
			"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": pkg}},
		}, AntigravityOptions{PluginData: pluginData, Version: "0.3.0"})
		if pkgResp.Decision != "" {
			t.Fatalf("bad config %s should still allow package.json, got %#v", badCfg, pkgResp)
		}
	}
}

func TestResidualAuditFindingDenies(t *testing.T) {
	workDir, pluginData := makeTestDirs(t)
	file := filepath.Join(workDir, "config.json")
	content := `{"outbounds":[{"type":"direct","tag":"direct"}],"custom_unknown_blob":"aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9fG"}`
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	resp := runHookForTest(t, map[string]any{
		"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": file}},
	}, AntigravityOptions{PluginData: pluginData, Version: "0.3.0"})
	if resp.Decision != "deny" || !strings.Contains(resp.Reason, "exit 3") {
		t.Fatalf("expected residual audit deny, got %#v", resp)
	}
}

func TestMalformedSingBoxDeniesAndMalformedOtherPasses(t *testing.T) {
	workDir, pluginData := makeTestDirs(t)
	badSb := filepath.Join(workDir, "broken.jsonc")
	badOther := filepath.Join(workDir, "other.json")
	if err := os.WriteFile(badSb, []byte(`{ "outbounds": [ { "type": "trojan", "password": "FAKE_BROKEN_PASSWORD" `), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badOther, []byte(`{ "hello": `), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := AntigravityOptions{PluginData: pluginData, Version: "0.3.0"}
	sbResp := runHookForTest(t, map[string]any{
		"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": badSb}},
	}, opts)
	if sbResp.Decision != "deny" {
		t.Fatalf("expected deny for malformed sing-box config, got %#v", sbResp)
	}
	otherResp := runHookForTest(t, map[string]any{
		"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": badOther}},
	}, opts)
	if otherResp.Decision != "" {
		t.Fatalf("expected pass-through for malformed non-sing-box JSON, got %#v", otherResp)
	}
}

func TestRelativePathResolvesAgainstCwd(t *testing.T) {
	workDir, pluginData := makeTestDirs(t)
	file := filepath.Join(workDir, "config.json")
	if err := os.WriteFile(file, []byte(`{"outbounds":[{"type":"trojan","server":"rel.invalid","password":"FAKE_REL_PASSWORD"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	resp := runHookForTest(t, map[string]any{
		"cwd":      workDir,
		"toolCall": map[string]any{"name": "read_file", "args": map[string]any{"Path": "config.json"}},
	}, AntigravityOptions{PluginData: pluginData, Version: "0.3.0"})
	if resp.Decision != "allow" || !strings.HasSuffix(resp.Overwrite["Path"], ".redacted.json") {
		t.Fatalf("unexpected response: %#v", resp)
	}
	body, err := os.ReadFile(resp.Overwrite["Path"])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "FAKE_REL_PASSWORD") {
		t.Fatalf("relative path output leaked password: %s", body)
	}
}

func TestPruneCacheKeepsAtMostMaxFiles(t *testing.T) {
	_, pluginData := makeTestDirs(t)
	cacheDir := filepath.Join(pluginData, "cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	baseTime := time.Now().Add(-2 * time.Hour)
	for i := 0; i < maxCacheFiles+5; i++ {
		p := filepath.Join(cacheDir, fmt.Sprintf("cfg-%02d.redacted.json", i))
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := baseTime.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	pruneCache(cacheDir, maxCacheFiles)
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != maxCacheFiles {
		t.Fatalf("cache entries = %d, want %d", len(entries), maxCacheFiles)
	}
	for i := 0; i < 5; i++ {
		if _, err := os.Stat(filepath.Join(cacheDir, fmt.Sprintf("cfg-%02d.redacted.json", i))); !os.IsNotExist(err) {
			t.Fatalf("expected oldest entry cfg-%02d.redacted.json to be pruned", i)
		}
	}
}
