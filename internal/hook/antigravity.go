package hook

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/regexp"
	"github.com/Star-Trails/sing-redact/internal/audit"
	"github.com/Star-Trails/sing-redact/internal/jsonx"
	"github.com/Star-Trails/sing-redact/internal/output"
	"github.com/Star-Trails/sing-redact/internal/redact"
	"github.com/Star-Trails/sing-redact/internal/report"
)

const (
	maxPayloadSize = 4 << 20
	maxInputSize   = 64 << 20
	maxCacheFiles  = 50
)

var (
	pathKeys = []string{"Path", "AbsolutePath", "path", "absolutePath", "filePath", "file_path"}

	malformedStrongRe = regexp.MustCompile(`"(outbounds|inbounds|certificate_providers)"\s*:|(?i)"\$schema"\s*:\s*"[^"]*sing-box[^"]*"`)
	malformedSecretRe = regexp.MustCompile(`(?i)"(password|private_key|uuid|auth_key|setup_key|pre_shared_key|client_key|api_token|secret|token|cookie|auth_str)"\s*:`)
	endpointTypeRe    = regexp.MustCompile(`(?i)^(wireguard|tailscale|openconnect|openvpn|netbird|ikev2|sstp)`)
)

// AntigravityOptions configures the Antigravity lifecycle hook handler.
type AntigravityOptions struct {
	Mode       string // optional CLI --mode override
	PluginData string // defaults to os.Getenv("PLUGIN_DATA")
	EnvMode    string // defaults to os.Getenv("SING_REDACT_MODE")
	Version    string // included in cache key to invalidate on upgrades
}

type antigravityPayload struct {
	HookEventName string `json:"hookEventName"`
	Cwd           string `json:"cwd"`
	ToolCall      *struct {
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"toolCall"`
}

type hookResponse struct {
	Decision  string            `json:"decision,omitempty"`
	Reason    string            `json:"reason,omitempty"`
	Overwrite map[string]string `json:"overwrite,omitempty"`
}

// RunAntigravity handles Antigravity SessionStart and PreToolUse JSON payloads
// on stdin and writes a strict hook response on stdout. It returns 0 on errors
// after emitting a deny decision because user hooks fail open on non-zero exit.
func RunAntigravity(stdin io.Reader, stdout, _ io.Writer, opts AntigravityOptions) (exitCode int) {
	defer func() {
		if recover() != nil {
			emitDeny(stdout, "sing-redact hook encountered an internal error; blocked read to avoid exposing secrets.")
			exitCode = 0
		}
	}()

	if stdin == nil {
		emitPass(stdout)
		return 0
	}
	rawPayload, err := io.ReadAll(io.LimitReader(stdin, maxPayloadSize+1))
	if err != nil || len(rawPayload) > maxPayloadSize || len(rawPayload) == 0 {
		emitPass(stdout)
		return 0
	}

	var payload antigravityPayload
	if err = json.Unmarshal(rawPayload, &payload); err != nil {
		emitPass(stdout)
		return 0
	}
	if payload.ToolCall == nil || payload.ToolCall.Args == nil {
		emitPass(stdout)
		return 0
	}

	pathKey, rawPath := extractPath(payload.ToolCall.Args)
	if pathKey == "" {
		emitPass(stdout)
		return 0
	}

	resolvedPath := resolveTargetPath(rawPath, payload.Cwd)
	ext := strings.ToLower(filepath.Ext(resolvedPath))
	if ext != ".json" && ext != ".jsonc" {
		emitPass(stdout)
		return 0
	}

	info, err := os.Stat(resolvedPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxInputSize {
		emitPass(stdout)
		return 0
	}

	realPath, err := canonicalPath(resolvedPath)
	if err != nil {
		emitPass(stdout)
		return 0
	}

	cacheDir := resolveCacheDir(opts.PluginData)
	if isInsideDir(realPath, cacheDir) {
		emitPass(stdout)
		return 0
	}

	rawBytes, err := readLimitedFile(realPath, maxInputSize)
	if err != nil {
		emitPass(stdout)
		return 0
	}

	root, err := jsonx.Parse(rawBytes)
	if err != nil {
		if looksLikeMalformedSensitiveSingBox(rawBytes) {
			emitDeny(stdout, "This file looks like a sing-box configuration with sensitive fields, but has JSON syntax errors so sing-redact could not redact it. Fix the syntax or run sing-redact manually before reading.")
			return 0
		}
		emitPass(stdout)
		return 0
	}

	if !isSingBoxConfig(root) {
		emitPass(stdout)
		return 0
	}

	cfgMode, err := loadConfigMode(opts.PluginData)
	if err != nil {
		emitDeny(stdout, "sing-redact plugin config.json is invalid; blocked read to avoid exposing secrets.")
		return 0
	}

	modeStr := firstNonEmpty(opts.Mode, opts.EnvMode, cfgMode, string(redact.ModeShare))
	mode, err := redact.ParseMode(strings.ToLower(strings.TrimSpace(modeStr)))
	if err != nil {
		emitDeny(stdout, fmt.Sprintf("Invalid sing-redact mode %q; expected credentials, share, or strict.", strings.TrimSpace(modeStr)))
		return 0
	}

	cachePath := buildCachePath(cacheDir, realPath, mode, opts.Version, rawBytes)
	if cachedInfo, statErr := os.Stat(cachePath); statErr == nil && cachedInfo.Mode().IsRegular() {
		emitAllowOverwrite(stdout, pathKey, cachePath)
		return 0
	}

	engine, err := redact.NewEngine()
	if err != nil {
		emitDeny(stdout, "Failed to initialize sing-redact engine; blocked read to avoid exposing secrets.")
		return 0
	}
	operations, err := engine.Plan(root, mode)
	if err != nil {
		emitDeny(stdout, "Failed to analyze sing-box configuration; blocked read to avoid exposing secrets.")
		return 0
	}
	redactions, err := redact.Apply(root, operations)
	if err != nil {
		emitDeny(stdout, "Failed to redact sing-box configuration; blocked read to avoid exposing secrets.")
		return 0
	}

	auditFindings := report.Dedupe(audit.Scan(root, string(mode)))
	if len(auditFindings) > 0 {
		emitDeny(stdout, "sing-redact blocked reading this sing-box configuration because its residual audit found suspicious data (exit 3). Run sing-redact --check locally to inspect.")
		return 0
	}

	if len(redactions) == 0 {
		emitPass(stdout)
		return 0
	}

	sanitized, err := root.MarshalIndent()
	if err != nil {
		emitDeny(stdout, "Failed to serialize redacted sing-box configuration; blocked read to avoid exposing secrets.")
		return 0
	}

	if err = os.MkdirAll(cacheDir, 0o700); err != nil {
		emitDeny(stdout, "Failed to create sing-redact cache directory; blocked read to avoid exposing secrets.")
		return 0
	}
	if err = output.WriteAtomic(cachePath, sanitized, true); err != nil {
		emitDeny(stdout, "Failed to write redacted sing-box configuration; blocked read to avoid exposing secrets.")
		return 0
	}
	pruneCache(cacheDir, maxCacheFiles)

	emitAllowOverwrite(stdout, pathKey, cachePath)
	return 0
}

func emitPass(w io.Writer) {
	_, _ = io.WriteString(w, "{}\n")
}

func emitDeny(w io.Writer, reason string) {
	emitJSON(w, hookResponse{Decision: "deny", Reason: reason})
}

func emitAllowOverwrite(w io.Writer, key, value string) {
	emitJSON(w, hookResponse{
		Decision:  "allow",
		Overwrite: map[string]string{key: value},
	})
}

func emitJSON(w io.Writer, resp hookResponse) {
	data, err := json.Marshal(resp)
	if err != nil {
		_, _ = io.WriteString(w, `{"decision":"deny","reason":"sing-redact failed to encode hook response."}`+"\n")
		return
	}
	_, _ = w.Write(data)
	_, _ = io.WriteString(w, "\n")
}

func extractPath(args map[string]any) (string, string) {
	for _, key := range pathKeys {
		raw, ok := args[key]
		if !ok {
			continue
		}
		if s, isStr := raw.(string); isStr && s != "" {
			return key, s
		}
	}
	return "", ""
}

func resolveTargetPath(rawPath, cwd string) string {
	if filepath.IsAbs(rawPath) {
		return filepath.Clean(rawPath)
	}
	baseDir := cwd
	if baseDir == "" {
		baseDir, _ = os.Getwd()
	}
	joined := filepath.Join(baseDir, rawPath)
	if abs, err := filepath.Abs(joined); err == nil {
		return abs
	}
	return filepath.Clean(joined)
}

func canonicalPath(p string) (string, error) {
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(resolved)
	if err != nil {
		return "", err
	}
	return abs, nil
}

func resolveCacheDir(pluginData string) string {
	if pluginData != "" {
		return filepath.Join(pluginData, "cache")
	}
	return filepath.Join(os.TempDir(), "sing-redact-agy", "cache")
}

func isInsideDir(targetPath, dirPath string) bool {
	base, err := filepath.Abs(dirPath)
	if err != nil {
		base = filepath.Clean(dirPath)
	}
	if resolved, evalErr := filepath.EvalSymlinks(base); evalErr == nil {
		if abs, absErr := filepath.Abs(resolved); absErr == nil {
			base = abs
		} else {
			base = resolved
		}
	}
	target := filepath.Clean(targetPath)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		base = strings.ToLower(base)
		target = strings.ToLower(target)
	}
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}

func readLimitedFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("file exceeds size limit")
	}
	return data, nil
}

func objectField(obj *jsonx.Value, key string) (*jsonx.Value, bool) {
	for i := range obj.Obj {
		if obj.Obj[i].Key == key {
			return obj.Obj[i].Value, true
		}
	}
	return nil, false
}

func isSingBoxConfig(root *jsonx.Value) bool {
	if root == nil || root.Kind != jsonx.Object {
		return false
	}
	if schema, ok := objectField(root, "$schema"); ok && schema.Kind == jsonx.String {
		if strings.Contains(strings.ToLower(schema.Str), "sing-box") {
			return true
		}
	}
	for _, key := range []string{"outbounds", "inbounds", "certificate_providers", "network_namespaces"} {
		if v, ok := objectField(root, key); ok && v.Kind == jsonx.Array {
			return true
		}
	}
	if endpoints, ok := objectField(root, "endpoints"); ok && endpoints.Kind == jsonx.Array {
		for _, entry := range endpoints.Arr {
			if entry == nil || entry.Kind != jsonx.Object {
				continue
			}
			if typ, hasType := objectField(entry, "type"); hasType && typ.Kind == jsonx.String && endpointTypeRe.MatchString(typ.Str) {
				return true
			}
		}
	}
	if experimental, ok := objectField(root, "experimental"); ok && experimental.Kind == jsonx.Object {
		for _, key := range []string{"clash_api", "v2ray_api", "cache_file"} {
			if _, exists := objectField(experimental, key); exists {
				return true
			}
		}
	}

	sections := 0
	for _, key := range []string{"log", "dns", "ntp", "route", "experimental", "certificate"} {
		if v, ok := objectField(root, key); ok && v.Kind == jsonx.Object {
			sections++
		}
	}
	for _, key := range []string{"endpoints", "services"} {
		if v, ok := objectField(root, key); ok && v.Kind == jsonx.Array {
			sections++
		}
	}
	return sections >= 2
}

func looksLikeMalformedSensitiveSingBox(rawBytes []byte) bool {
	text := string(rawBytes)
	return malformedStrongRe.MatchString(text) && malformedSecretRe.MatchString(text)
}

func loadConfigMode(pluginData string) (string, error) {
	if pluginData == "" {
		return "", nil
	}
	data, err := os.ReadFile(filepath.Join(pluginData, "config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var raw map[string]any
	if err = json.Unmarshal(data, &raw); err != nil || raw == nil {
		return "", errors.New("config.json must be a JSON object")
	}
	val, exists := raw["mode"]
	if !exists {
		return "", nil
	}
	mode, ok := val.(string)
	if !ok {
		return "", errors.New("config.json mode must be a string")
	}
	return mode, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func buildCachePath(cacheDir, realPath string, mode redact.Mode, version string, rawBytes []byte) string {
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(realPath))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write([]byte(mode))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write([]byte(version))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(rawBytes)
	digest := hex.EncodeToString(hasher.Sum(nil))[:16]
	return filepath.Join(cacheDir, safeBasename(realPath)+"."+digest+".redacted.json")
}

func safeBasename(filePath string) string {
	base := filepath.Base(filePath)
	lower := strings.ToLower(base)
	switch {
	case strings.HasSuffix(lower, ".jsonc"):
		base = base[:len(base)-len(".jsonc")]
	case strings.HasSuffix(lower, ".json"):
		base = base[:len(base)-len(".json")]
	}
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(base); i++ {
		ch := base[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
			b.WriteByte(ch)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	sanitized := strings.Trim(b.String(), "-")
	if len(sanitized) > 48 {
		sanitized = sanitized[:48]
	}
	if sanitized == "" {
		return "config"
	}
	return sanitized
}

type cacheEntry struct {
	path    string
	modTime time.Time
}

func pruneCache(cacheDir string, maxFiles int) {
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return
	}
	cached := make([]cacheEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".redacted.json") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		cached = append(cached, cacheEntry{
			path:    filepath.Join(cacheDir, entry.Name()),
			modTime: info.ModTime(),
		})
	}
	if len(cached) <= maxFiles {
		return
	}
	sort.Slice(cached, func(i, j int) bool {
		return cached[i].modTime.Before(cached[j].modTime)
	})
	removeCount := len(cached) - maxFiles
	for i := 0; i < removeCount; i++ {
		_ = os.Remove(cached[i].path)
	}
}
