package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Star-Trails/sing-redact/internal/jsonx"
)

func TestCredentialCoverage(t *testing.T) {
	inputs := []string{
		`{"outbounds":[{"type":"hysteria","auth":[84,69,83,84]}]}`,
		`{"outbounds":[{"type":"hysteria","auth_str":"fake-auth","obfs":"fake-obfs"}]}`,
		`{"inbounds":[{"type":"hysteria","users":[{"auth":"VEVTVA=="},{"auth_str":"fake-auth"}]}]}`,
		`{"endpoints":[{"type":"openconnect","form_entries":[{"name":"password","value":"fake-answer"}]}]}`,
		`{"headers":{"X-Signature":["fake-sig"]},"extra_headers":{"x-amz-signature":"fake-sig"}}`,
		`{"url":"https://test.invalid/file?sig=fake-sig&X-Amz-Signature=fake-sig&Signature=fake-sig"}`,
		`{"inbounds":[{"type":"socks","users":[{"username":"fake-account"}]}]}`,
	}
	for _, mode := range []string{"credentials", "share", "strict"} {
		for _, input := range inputs {
			var out, log bytes.Buffer
			a := App{Stdin: strings.NewReader(input), Stdout: &out, Stderr: &log}
			if code := a.Run([]string{"--stdin", "--check", "--mode", mode}); code != 1 {
				t.Errorf("%s check returned %d for %s", mode, code, input)
			}
			out.Reset()
			a.Stdin = strings.NewReader(input)
			if code := a.Run([]string{"--stdin", "--stdout", "--mode", mode}); code != 0 || strings.Contains(out.String(), "fake-") || strings.Contains(out.String(), "VEVTVA==") {
				t.Errorf("%s returned %d: %s %s", mode, code, &out, &log)
			}
		}
	}
}

func TestReportHidesMapKeys(t *testing.T) {
	input := `{"predefined":{"fake-host.invalid":["10.1.1.2"],"fake-other.invalid":["10.1.1.3"]},"interface_address":{"fake-if":["10.1.1.1"]},"handshake_for_server_name":{"fake-sni.invalid":{"server":"origin.invalid"}}}`
	var out, log bytes.Buffer
	a := App{Stdin: strings.NewReader(input), Stdout: &out, Stderr: &log}
	if code := a.Run([]string{"--stdin", "--stdout", "--mode", "strict", "--report"}); code != 0 || strings.Contains(log.String()+out.String(), "fake-") || strings.Count(log.String(), "predefined") != 2 {
		t.Fatalf("unexpected output: %d %s %s", code, &out, &log)
	}
}

func TestStdoutContainsOnlySanitizedJSON(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	application := &App{
		Stdin:  strings.NewReader(`{"outbounds":[{"type":"trojan","server":"node.example","server_port":443,"password":"REAL_PASSWORD"}]}`),
		Stdout: &stdout,
		Stderr: &stderr,
	}
	if code := application.Run([]string{"--stdin", "--stdout", "--report"}); code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "REAL_PASSWORD") || strings.Contains(stdout.String(), "Redacted") {
		t.Fatalf("stdout mixed logs or secret: %s", stdout.String())
	}
	if !strings.Contains(stdout.String(), "<REDACTED:PASSWORD>") {
		t.Fatalf("stdout lacks replacement: %s", stdout.String())
	}
	if _, err := jsonx.Parse(stdout.Bytes()); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
	if !strings.Contains(stderr.String(), "Redacted 2 values") {
		t.Fatalf("report not written to stderr: %s", stderr.String())
	}
}

func TestDefaultOutputAndExplicitOverwrite(t *testing.T) {
	directory := t.TempDir()
	inputPath := filepath.Join(directory, "home-router.json")
	if err := os.WriteFile(inputPath, []byte(`{"api_token":"SECRET_TOKEN"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	targetPath := filepath.Join(directory, "home-router.redacted.json")
	var firstStderr bytes.Buffer
	first := &App{Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &firstStderr}
	if code := first.Run([]string{inputPath}); code != 0 {
		t.Fatalf("first exit code = %d, stderr = %s", code, firstStderr.String())
	}
	content, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("default output missing: %v", err)
	}
	if strings.Contains(string(content), "SECRET_TOKEN") {
		t.Fatal("default output leaked token")
	}
	originalTarget := append([]byte(nil), content...)

	var secondStderr bytes.Buffer
	second := &App{Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &secondStderr}
	if code := second.Run([]string{inputPath}); code != 2 {
		t.Fatalf("overwrite exit code = %d, stderr = %s", code, secondStderr.String())
	}
	content, err = os.ReadFile(targetPath)
	if err != nil || !bytes.Equal(content, originalTarget) {
		t.Fatal("failed overwrite changed existing target")
	}

	var thirdStderr bytes.Buffer
	third := &App{Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &thirdStderr}
	if code := third.Run([]string{inputPath, "--force"}); code != 0 {
		t.Fatalf("forced overwrite exit code = %d, stderr = %s", code, thirdStderr.String())
	}
}

func TestCheckCountsCredentialsOnce(t *testing.T) {
	var out bytes.Buffer
	a := App{Stdin: strings.NewReader(`{"password":"mock","private_key":"mock"}`), Stdout: &out, Stderr: &bytes.Buffer{}}
	if code := a.Run([]string{"--stdin", "--check"}); code != 1 || !strings.HasPrefix(strings.Join(strings.Fields(out.String()), " "), "Credentials: 1 Private keys: 1 ") {
		t.Fatalf("unexpected check result: %d %s", code, &out)
	}
}

func TestCheckExitCodesAndNoOutputFile(t *testing.T) {
	directory := t.TempDir()
	inputPath := filepath.Join(directory, "config.json")
	if err := os.WriteFile(inputPath, []byte(`{"password":"SECRET"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	application := &App{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	if code := application.Run([]string{inputPath, "--check"}); code != 1 {
		t.Fatalf("check exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Credentials:") {
		t.Fatalf("check summary = %s", stdout.String())
	}
	if _, err := os.Stat(filepath.Join(directory, "config.redacted.json")); !os.IsNotExist(err) {
		t.Fatal("--check created an output file")
	}

	stdout.Reset()
	cleanPath := filepath.Join(directory, "clean.json")
	if err := os.WriteFile(cleanPath, []byte(`{"type":"direct","server_port":443}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := application.Run([]string{cleanPath, "--check"}); code != 0 {
		t.Fatalf("clean check exit code = %d, stdout = %s", code, stdout.String())
	}
}

func TestVersionReportsExactPolicySnapshot(t *testing.T) {
	var stdout bytes.Buffer
	application := &App{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &bytes.Buffer{}}
	if code := application.Run([]string{"--version"}); code != 0 {
		t.Fatalf("version exit code = %d", code)
	}
	for _, expected := range []string{"sing-redact 0.3.0", "sing-box 1.15.0-beta.7", PolicyCommit[:12], PolicySchemaDate} {
		if !strings.Contains(stdout.String(), expected) {
			t.Fatalf("version output lacks %q: %s", expected, stdout.String())
		}
	}
}

func TestShareModeAllowsExpectedHighEntropyPublicMaterial(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	application := &App{
		Stdin: strings.NewReader(`{
			"outbounds": [{
				"type": "vless",
				"tls": {
					"reality": {"public_key": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"},
					"ech": {"config": ["ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"]}
				}
			}]
		}`),
		Stdout: &stdout,
		Stderr: &stderr,
	}
	if code := application.Run([]string{"--stdin", "--stdout", "--mode", "share"}); code != 0 {
		t.Fatalf("share mode exit code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "<REDACTED:FINGERPRINT>") {
		t.Fatalf("share mode did not redact reality public_key: %s", stdout.String())
	}
	if strings.Contains(stderr.String(), "SUSPICIOUS_HIGH_ENTROPY") {
		t.Fatalf("share mode reported expected public material: %s", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	application.Stdin = strings.NewReader(`{
		"endpoints": [{
			"type": "wireguard",
			"peers": [{"public_key": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"}]
		}]
	}`)
	if code := application.Run([]string{"--stdin", "--stdout", "--mode", "share"}); code != 0 {
		t.Fatalf("wireguard share exit code = %d, stderr = %s", code, stderr.String())
	}
	if strings.Contains(stderr.String(), "SUSPICIOUS_HIGH_ENTROPY") {
		t.Fatalf("wireguard share reported public key: %s", stderr.String())
	}
}

func TestDERPVerifyClientKeyAllowed(t *testing.T) {
	const publicKey = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	input := `{"services":[{"type":"derp","verify_client_key":["` + publicKey + `"]}]}`
	for _, mode := range []string{"credentials", "share", "strict"} {
		var stdout, stderr bytes.Buffer
		application := &App{
			Stdin:  strings.NewReader(input),
			Stdout: &stdout,
			Stderr: &stderr,
		}
		if code := application.Run([]string{"--stdin", "--stdout", "--mode", mode}); code != 0 {
			t.Fatalf("%s exit code = %d, stderr = %s", mode, code, stderr.String())
		}
		if strings.Contains(stderr.String(), "CREDENTIAL_REMAINS") || strings.Contains(stderr.String(), "SUSPICIOUS_HIGH_ENTROPY") {
			t.Fatalf("%s unexpected audit stderr: %s", mode, stderr.String())
		}
		if mode == "strict" {
			if strings.Contains(stdout.String(), publicKey) || !strings.Contains(stdout.String(), "<REDACTED:FINGERPRINT>") {
				t.Fatalf("strict did not redact verify_client_key: %s", stdout.String())
			}
		} else {
			if !strings.Contains(stdout.String(), publicKey) {
				t.Fatalf("%s did not retain verify_client_key: %s", mode, stdout.String())
			}
		}
	}
}

func TestHookAntigravityRouting(t *testing.T) {
	var stdout, stderr bytes.Buffer
	helpApp := &App{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	if code := helpApp.Run([]string{"hook", "--help"}); code != 0 || !strings.Contains(stdout.String(), "hook antigravity") {
		t.Fatalf("hook --help: code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	badApp := &App{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	if code := badApp.Run([]string{"hook", "unknown"}); code != 2 {
		t.Fatalf("hook unknown: code=%d, want 2", code)
	}

	stdout.Reset()
	stderr.Reset()
	missingApp := &App{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	if code := missingApp.Run([]string{"hook"}); code != 2 {
		t.Fatalf("hook (no target): code=%d, want 2", code)
	}

	dir := t.TempDir()
	pluginData := filepath.Join(dir, "plugin-data")
	t.Setenv("PLUGIN_DATA", pluginData)
	t.Setenv("SING_REDACT_MODE", "")
	cfgPath := filepath.Join(dir, "config.json")
	cfg := `{"outbounds":[{"type":"vless","server":"keep-in-creds.invalid","uuid":"bf000d23-0752-40b4-affe-68f7707a9661","tls":{"enabled":true,"server_name":"sni-camo.invalid","reality":{"enabled":true,"public_key":"FAKE_PUB"}}}]}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := `{"toolCall":{"name":"read_file","args":{"Path":"` + filepath.ToSlash(cfgPath) + `"}}}`

	stdout.Reset()
	stderr.Reset()
	defaultApp := &App{Stdin: strings.NewReader(payload), Stdout: &stdout, Stderr: &stderr}
	if code := defaultApp.Run([]string{"hook", "antigravity"}); code != 0 || !strings.Contains(stdout.String(), `"overwrite"`) {
		t.Fatalf("hook antigravity: code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	strictApp := &App{Stdin: strings.NewReader(payload), Stdout: &stdout, Stderr: &stderr}
	if code := strictApp.Run([]string{"hook", "antigravity", "--mode", "strict"}); code != 0 || !strings.Contains(stdout.String(), `"overwrite"`) {
		t.Fatalf("hook antigravity --mode strict: code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	entries, err := os.ReadDir(filepath.Join(pluginData, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected separate cache entries for share and strict, got %d", len(entries))
	}
}
