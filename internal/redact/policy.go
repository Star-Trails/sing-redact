package redact

import (
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/MoeForge/moego/regexp"
)

type decision struct {
	action   string
	category string
}

var (
	placeholderKeyRe  = regexp.MustCompile(`^(redacted\.example|[a-z]+-[0-9]+(?:-[0-9]+)*(?:\.[a-z0-9-]+)*\.redacted\.example|redacted@example\.com|user-[0-9]+|redacted-process(?:-[0-9]+)?|com\.example\.redacted(?:[0-9]+)?|interface-[0-9]+(?:-[0-9]+)*|02:00:00:00:00:[0-9a-fA-F]{2}|192\.0\.2\.[0-9]+(?:/24)?|2001:db8::[0-9a-fA-F]*(?:/32)?)$`)
	sensitiveHeaderRe = regexp.MustCompile(`(?i)(authorization|credential|password|passwd|secret|token|api[-_]?key|cookie|signature|(^|[-_])sig($|[-_]))`)
	passwordKeyRe     = regexp.MustCompile(`(^|_)(password|passwd|passphrase)(_|$)`)
	genericSecretRe   = regexp.MustCompile(`(^|_)(secret|credential|token|cookie|api_key|auth_key|access_key_secret|security_token|zone_token|pin)(_|$)`)
	privateKeyPEMRe   = regexp.MustCompile(`-----BEGIN ([A-Z0-9]+ )?PRIVATE KEY-----`)
	authSchemeRe      = regexp.MustCompile(`(?i)^\s*(bearer|basic)\s+\S`)
	obviousJWTRe      = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

type objectContext struct {
	node       ojson.Result
	typeLoaded bool
	parentType string
}

func (c *objectContext) getType() string {
	if !c.typeLoaded {
		c.typeLoaded = true
		if t := c.node.Get("type"); t.Type == ojson.String {
			c.parentType = t.Str
		}
	}
	return c.parentType
}

func scanOJSON(mode Mode, node ojson.Result, path *[]any, container string, ops *[]Operation) {
	switch node.Type {
	case ojson.JSON:
		if node.IsObject() {
			parent := objectContext{node: node}
			keyAction, hasKeyAction := keyDecision(mode, container)
			node.ForEach(func(key, val ojson.Result) bool {
				keyStr := key.Str
				if hasKeyAction && !isPlaceholderKey(keyStr) {
					*ops = append(*ops, Operation{
						Kind:     "key",
						Path:     clonePath(*path, keyStr),
						Action:   keyAction.action,
						Category: keyAction.category,
					})
				}
				if valueAction, ok := fieldDecision(mode, *path, container, keyStr, val, &parent); ok {
					*ops = append(*ops, Operation{
						Kind:     "value",
						Path:     clonePath(*path, keyStr),
						Action:   valueAction.action,
						Category: valueAction.category,
					})
				} else {
					*path = append(*path, keyStr)
					scanOJSON(mode, val, path, keyStr, ops)
					*path = (*path)[:len(*path)-1]
				}
				return true
			})
			return
		}
		if node.IsArray() {
			idx := 0
			node.ForEach(func(_, elem ojson.Result) bool {
				*path = append(*path, idx)
				scanOJSON(mode, elem, path, container, ops)
				*path = (*path)[:len(*path)-1]
				idx++
				return true
			})
		}
	case ojson.String:
		var d decision
		var ok bool
		if len(*path) > 0 {
			if _, isIndex := (*path)[len(*path)-1].(int); isIndex {
				d, ok = contentDecision(node)
			}
		}
		if !ok {
			if mode != ModeCredentials && container == "derp_servers" {
				d, ok = decision{action: "ENDPOINT", category: "ENDPOINT"}, true
			} else if strings.Contains(node.Str, "://") || isURLKey(container) {
				d, ok = urlDecision(mode, container, ""), true
			}
		}
		if ok {
			*ops = append(*ops, Operation{
				Kind:     "value",
				Path:     clonePath(*path),
				Action:   d.action,
				Category: d.category,
			})
		}
	}
}

func clonePath(path []any, extra ...any) []any {
	out := make([]any, len(path)+len(extra))
	copy(out, path)
	copy(out[len(path):], extra)
	return out
}

func rootSection(path []any) string {
	if len(path) == 0 {
		return ""
	}
	s, _ := path[0].(string)
	return s
}

func pathHas(path []any, target string) bool {
	for _, seg := range path {
		if s, ok := seg.(string); ok && s == target {
			return true
		}
	}
	return false
}

func normalizeKey(key string) string {
	needsChange := false
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c >= 'A' && c <= 'Z') || c == '-' {
			needsChange = true
			break
		}
	}
	if !needsChange {
		return key
	}
	var b strings.Builder
	b.Grow(len(key))
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c >= 'A' && c <= 'Z' {
			b.WriteByte(c + ('a' - 'A'))
		} else if c == '-' {
			b.WriteByte('_')
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func leafish(value ojson.Result) bool {
	return !value.IsObject()
}

func isPlaceholderKey(value string) bool {
	if strings.HasPrefix(value, "<REDACTED:") ||
		value == "00000000-0000-4000-8000-000000000000" ||
		value == "0000000000000000" {
		return true
	}
	return placeholderKeyRe.MatchString(value)
}

func isSensitiveHeader(key string) bool {
	return strings.EqualFold(key, "x-auth") || sensitiveHeaderRe.MatchString(key)
}

func headerDecision(mode Mode, container, key string) (decision, bool) {
	if !strings.EqualFold(container, "headers") && !strings.EqualFold(container, "extra_headers") {
		return decision{}, false
	}
	if strings.EqualFold(key, "authorization") || strings.EqualFold(key, "proxy-authorization") {
		return decision{action: "AUTHORIZATION", category: "AUTHORIZATION"}, true
	}
	if strings.EqualFold(key, "cookie") || strings.EqualFold(key, "set-cookie") {
		return decision{action: "COOKIE", category: "COOKIE"}, true
	}
	if isSensitiveHeader(key) {
		return decision{action: "SECRET", category: "CREDENTIAL"}, true
	}
	if mode != ModeCredentials && strings.EqualFold(key, "host") {
		return decision{action: "ENDPOINT", category: "ENDPOINT"}, true
	}
	return decision{}, false
}

func isSecretAllowlisted(key string) bool {
	switch key {
	case "public_key", "certificate_public_key_sha256", "client_certificate_public_key_sha256",
		"key_type", "key_direction", "host_key_algorithms", "verify_client_key", "server_port", "server_ports",
		"listen_port", "port", "relay_server_port":
		return true
	}
	return false
}

func isPasswordKey(key string) bool {
	switch key {
	case "client_key_password", "mca_key_password", "private_key_passphrase":
		return true
	}
	return passwordKeyRe.MatchString(key)
}

func isPrivateKeyKey(key string) bool {
	switch key {
	case "private_key", "client_key", "mca_key", "origin_ca_key", "account_key":
		return true
	}
	return false
}

func isPSKKey(key string) bool {
	switch key {
	case "pre_shared_key", "static_key", "mesh_psk", "psk":
		return true
	}
	return false
}

func isSecretMaterialPath(key string) bool {
	switch key {
	case "private_key_path", "client_key_path", "mca_key_path", "key_path",
		"static_key_path", "secret_path", "credential_path", "mesh_psk_file":
		return true
	}
	return false
}

func isGenericSecretKey(key string) bool {
	if isSecretAllowlisted(key) {
		return false
	}
	return genericSecretRe.MatchString(key)
}

func isURLKey(key string) bool {
	return key == "url" || strings.HasSuffix(key, "_url")
}

func isEndpointServer(path []any, parent *objectContext) bool {
	root := rootSection(path)
	if root == "inbounds" {
		for _, seg := range path {
			if s, ok := seg.(string); ok {
				switch s {
				case "fallback", "fallback_for_alpn", "destinations", "http_proxy":
					return true
				}
			}
		}
	}
	if root == "services" && (len(path) == 2 || pathHas(path, "mesh_with")) {
		return true
	}
	if root == "outbounds" && len(path) == 2 {
		return true
	}
	if root == "endpoints" && len(path) == 2 {
		return true
	}
	if root == "endpoints" && pathHas(path, "servers") {
		return true
	}
	if root == "dns" && len(path) >= 2 {
		if s, ok := path[1].(string); ok && s == "servers" {
			return true
		}
	}
	if root == "ntp" {
		return true
	}
	if pathHas(path, "handshake") || pathHas(path, "handshake_for_server_name") {
		return true
	}
	if (root == "outbounds" || root == "endpoints") && parent.node.IsObject() && parent.node.Get("server_port").Exists() {
		return true
	}
	return false
}

func isRealityContext(path []any, parent *objectContext) bool {
	var r ojson.Result
	if pathHas(path, "reality") {
		r = parent.node
	} else {
		r = parent.node.Get("reality")
	}
	if !r.IsObject() {
		return false
	}
	enabled := r.Get("enabled")
	if enabled.Type == ojson.True {
		return true
	}
	if !enabled.Exists() || enabled.Type == ojson.Null {
		pub := r.Get("public_key")
		if pub.Exists() && pub.Type != ojson.Null {
			return true
		}
		priv := r.Get("private_key")
		if priv.Exists() && priv.Type != ojson.Null {
			return true
		}
	}
	return false
}

func isAuthUsername(path []any, key string) bool {
	root := rootSection(path)
	if key == "username" && (root == "outbounds" || root == "endpoints" || pathHas(path, "users")) {
		return true
	}
	if key == "user" && root == "outbounds" {
		return true
	}
	if key == "username" && pathHas(path, "dns01_challenge") {
		return true
	}
	if key == "device_id" && pathHas(path, "token") {
		return true
	}
	return key == "access_key_id" || key == "key_id"
}

func isLocalPath(path []any, key string, parent *objectContext) bool {
	if key == "dashboard" && rootSection(path) == "services" && parent.getType() == "api" {
		return true
	}
	if key == "pid_file" || (key == "cache_file" && pathHas(path, "clash_api")) {
		return true
	}
	if key == "output" && rootSection(path) == "log" {
		return true
	}
	if strings.HasSuffix(key, "_path") || strings.HasSuffix(key, "_directory") || strings.HasSuffix(key, "_directory_path") {
		return true
	}
	switch key {
	case "data_directory", "state_directory", "taildrop_directory", "directory",
		"external_ui", "dhcp_lease_files", "executable_path", "usages_path":
		return true
	}
	if key == "path" {
		if pathHas(path, "cache_file") || pathHas(path, "dashboard") ||
			pathHas(path, "rule_set") || pathHas(path, "rule_sets") ||
			rootSection(path) == "network_namespaces" {
			return true
		}
		if rootSection(path) == "dns" && (parent.getType() == "hosts" || pathHas(path, "hosts")) {
			return true
		}
		if parent.getType() == "local" {
			return true
		}
	}
	return false
}

func isShareIdentity(path []any, key string) bool {
	switch key {
	case "username", "user", "auth_user", "email", "hostname", "local_hostname", "source_hostname",
		"device_id", "device_unique_id", "subdomain", "system_interface_name", "interface_name",
		"bind_interface", "default_interface", "include_interface", "exclude_interface",
		"include_uid", "exclude_uid", "include_android_user", "interface", "bridge_name", "client_name", "auth_group":
		return true
	case "serial":
		return pathHas(path, "devices")
	case "users":
		return pathHas(path, "stats")
	case "name":
		return pathHas(path, "users") || pathHas(path, "destinations")
	}
	return false
}

func isWifiOrMAC(key string) bool {
	switch key {
	case "wifi_ssid", "wifi_bssid", "source_mac_address", "include_mac_address", "exclude_mac_address":
		return true
	}
	return false
}

func isShareNetwork(path []any, key string, parent *objectContext) bool {
	if parent.getType() == "tun" {
		return false
	}
	switch key {
	case "allowed_ips", "advertise_routes", "relay_server_static_endpoints", "peer_address", "peer_address_ipv6",
		"inet4_bind_address", "inet6_bind_address", "interface_address", "network_interface_address",
		"default_interface_address", "route_address", "route_exclude_address", "dns_address", "loopback_address":
		return true
	case "address":
		root := rootSection(path)
		return root == "endpoints" || root == "inbounds" || pathHas(path, "peers")
	}
	return false
}

func isStrictDomain(key string) bool {
	switch key {
	case "domain", "domain_suffix", "domain_keyword", "server_name", "default_server_name", "query_server_name",
		"neighbor_domain", "override_domain", "search_domains", "resolve_domains", "bypass_domain", "match_domain":
		return true
	}
	return false
}

func isStrictNetwork(key string) bool {
	switch key {
	case "source_ip_cidr", "ip_cidr", "query_client_subnet", "client_subnet", "interface_address",
		"network_interface_address", "default_interface_address", "address", "addresses", "allowed_ips",
		"route_address", "route_exclude_address", "peer_address", "peer_address_ipv6", "dns_address",
		"relay_server_static_endpoints", "stun_servers", "loopback_address", "inet4_address", "inet6_address",
		"inet4_route_address", "inet6_route_address", "inet4_route_exclude_address", "inet6_route_exclude_address":
		return true
	}
	return false
}

func isStrictProcess(key string) bool {
	switch key {
	case "process_name", "process_path", "process_path_regex":
		return true
	}
	return false
}

func isStrictPackage(key string) bool {
	switch key {
	case "package_name", "package_name_regex", "include_package", "exclude_package":
		return true
	}
	return false
}

func isStrictFingerprint(key string) bool {
	switch key {
	case "public_key", "certificate_public_key_sha256", "client_certificate_public_key_sha256",
		"peer_fingerprint", "fingerprint", "host_key", "reserved", "certificate_sha256", "client_certificate_sha256",
		"server_public_key", "server_disco_key", "verify_client_key":
		return true
	}
	return false
}

func isCertificateContent(key string) bool {
	switch key {
	case "certificate", "certificates", "client_certificate", "mca_certificate", "certificate_authority":
		return true
	}
	return false
}

func contentDecision(value ojson.Result) (decision, bool) {
	if value.Type != ojson.String {
		return decision{}, false
	}
	s := value.Str
	if strings.Contains(s, "PRIVATE KEY-----") && privateKeyPEMRe.MatchString(s) {
		return decision{action: "PRIVATE_KEY", category: "PRIVATE_KEY"}, true
	}
	if authSchemePrefix(s) && authSchemeRe.MatchString(s) {
		return decision{action: "AUTHORIZATION", category: "AUTHORIZATION"}, true
	}
	if strings.HasPrefix(s, "eyJ") && obviousJWTRe.MatchString(s) {
		return decision{action: "TOKEN", category: "CREDENTIAL"}, true
	}
	return decision{}, false
}

func authSchemePrefix(s string) bool {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' || s[i] == '\f' || s[i] == '\v') {
		i++
	}
	if i >= len(s) {
		return false
	}
	c := s[i]
	return c == 'b' || c == 'B'
}

func urlDecision(mode Mode, key, container string) decision {
	if mode == ModeStrict {
		return decision{action: "URL_STRICT", category: "URL"}
	}
	if mode == ModeShare {
		switch key {
		case "server_url", "control_url", "management_url", "derp_map_url", "verify_client_url":
			return decision{action: "URL_ENDPOINT", category: "ENDPOINT"}
		}
		if container == "masquerade" || container == "verify_client_url" {
			return decision{action: "URL_ENDPOINT", category: "ENDPOINT"}
		}
	}
	return decision{action: "URL_SANITIZE", category: "URL"}
}

func keyDecision(mode Mode, container string) (decision, bool) {
	if mode == ModeCredentials {
		return decision{}, false
	}
	if mode == ModeStrict && container == "handshake_for_server_name" {
		return decision{action: "KEY_SNI", category: "FINGERPRINT"}, true
	}
	if mode == ModeStrict && container == "predefined" {
		return decision{action: "KEY_HOST", category: "FINGERPRINT"}, true
	}
	if container == "interface_address" {
		return decision{action: "KEY_INTERFACE", category: "IDENTITY"}, true
	}
	return decision{}, false
}

func fieldDecision(mode Mode, path []any, container, key0 string, value ojson.Result, parent *objectContext) (decision, bool) {
	key := normalizeKey(key0)
	if d, ok := headerDecision(mode, container, key0); ok {
		return d, true
	}
	if d, ok := contentDecision(value); ok {
		return d, true
	}
	if container == "predefined" {
		if mode == ModeStrict {
			return decision{action: "NETWORK", category: "FINGERPRINT"}, true
		}
		if mode == ModeShare {
			return decision{action: "PRIVATE_NETWORK", category: "LOCAL_NETWORK"}, true
		}
		return decision{}, false
	}
	switch container {
	case "interface_address", "network_interface_address", "dns_server_address", "dns_search_domain":
		if mode == ModeCredentials {
			return decision{}, false
		}
		if container == "dns_search_domain" {
			return decision{action: "DOMAIN", category: "IDENTITY"}, true
		}
		return decision{action: "NETWORK", category: "LOCAL_NETWORK"}, true
	}

	isLeaf := leafish(value)
	root := rootSection(path)

	if key == "auth_str" ||
		(key == "auth" && (parent.getType() == "hysteria" || container == "users")) ||
		(key == "obfs" && parent.getType() == "hysteria" && isLeaf) ||
		(key == "value" && (container == "form_entries" || container == "forms")) {
		return decision{action: "SECRET", category: "CREDENTIAL"}, true
	}
	if key == "key" && parent.getType() == "ikev2-server" {
		return decision{action: "PRIVATE_KEY", category: "PRIVATE_KEY"}, true
	}
	if key == "setup_key" && isLeaf {
		return decision{action: "CREDENTIAL", category: "CREDENTIAL"}, true
	}
	if key == "identity" && root == "endpoints" {
		return decision{action: "IDENTITY", category: "IDENTITY"}, true
	}
	if key == "uuid" && isLeaf {
		return decision{action: "UUID", category: "CREDENTIAL"}, true
	}
	if key == "short_id" && isLeaf {
		return decision{action: "SHORT_ID", category: "CREDENTIAL"}, true
	}
	if isPasswordKey(key) && isLeaf {
		return decision{action: "PASSWORD", category: "CREDENTIAL"}, true
	}
	if isSecretMaterialPath(key) && isLeaf {
		return decision{action: "PATH", category: "PATH"}, true
	}
	if isPrivateKeyKey(key) && isLeaf {
		return decision{action: "PRIVATE_KEY", category: "PRIVATE_KEY"}, true
	}
	if isPSKKey(key) && isLeaf {
		return decision{action: "PSK", category: "PRIVATE_KEY"}, true
	}
	if key == "key" && isLeaf && (pathHas(path, "tls") || pathHas(path, "ech") || pathHas(path, "external_account")) {
		return decision{action: "KEY", category: "PRIVATE_KEY"}, true
	}
	if key == "userkey" && isLeaf {
		return decision{action: "CREDENTIAL", category: "CREDENTIAL"}, true
	}
	if isLeaf {
		switch key {
		case "access_key_id", "access_key_secret", "security_token", "api_token",
			"zone_token", "auth_key", "mac_key", "submission_key":
			return decision{action: "CREDENTIAL", category: "CREDENTIAL"}, true
		}
	}
	if isGenericSecretKey(key) && isLeaf {
		if strings.Contains(key, "cookie") {
			return decision{action: "COOKIE", category: "COOKIE"}, true
		}
		if strings.Contains(key, "token") {
			return decision{action: "TOKEN", category: "CREDENTIAL"}, true
		}
		return decision{action: "SECRET", category: "CREDENTIAL"}, true
	}
	if isAuthUsername(path, key) && isLeaf {
		return decision{action: "IDENTITY", category: "IDENTITY"}, true
	}
	if isURLKey(key) && value.Type == ojson.String {
		return urlDecision(mode, key, container), true
	}
	if mode == ModeCredentials {
		return decision{}, false
	}
	if !isLeaf {
		return decision{}, false
	}
	if key == "masquerade" || (key == "home" && parent.getType() == "derp") {
		return decision{action: "ENDPOINT", category: "ENDPOINT"}, true
	}
	if key == "obfs_host" ||
		(key == "host" && container == "mesh_with") ||
		(key == "remote" && parent.getType() == "openvpn-server") ||
		(key == "resolvers" && pathHas(path, "dns01_challenge")) {
		return decision{action: "ENDPOINT", category: "ENDPOINT"}, true
	}
	if root == "endpoints" {
		switch key {
		case "routes", "route_gateway", "addresses":
			return decision{action: "NETWORK", category: "LOCAL_NETWORK"}, true
		}
	}
	if container == "dns_servers" && (key == "sni" || key == "resolve_domains") {
		return decision{action: "DOMAIN", category: "ENDPOINT"}, true
	}
	if mode == ModeStrict && root == "dns" {
		switch key {
		case "answer", "ns", "extra", "response_answer", "response_ns", "response_extra":
			return decision{action: "FINGERPRINT", category: "FINGERPRINT"}, true
		}
	}
	if mode == ModeStrict {
		switch key {
		case "listen", "external_controller", "access_control_allow_origin":
			return decision{action: "ENDPOINT", category: "ENDPOINT"}, true
		case "plugin_opts":
			return decision{action: "FINGERPRINT", category: "FINGERPRINT"}, true
		}
	}
	if (key == "derp_servers" && value.Type == ojson.String) || (container == "derp_servers" && key == "server") {
		return decision{action: "ENDPOINT", category: "ENDPOINT"}, true
	}
	if key == "name" && root == "endpoints" && len(path) == 2 {
		return decision{action: "IDENTITY", category: "IDENTITY"}, true
	}
	if key == "override_address" || (key == "host" && (parent.getType() == "sstp-client" || container == "transport")) {
		return decision{action: "ENDPOINT", category: "ENDPOINT"}, true
	}
	if (key == "dns" && root == "endpoints") || key == "wins" || key == "allowed_routes" {
		return decision{action: "NETWORK", category: "LOCAL_NETWORK"}, true
	}
	if root == "endpoints" {
		switch key {
		case "extra_dns_labels", "split_dns_domains", "search_domains":
			return decision{action: "DOMAIN", category: "IDENTITY"}, true
		}
	}
	if key == "local_id" || key == "remote_id" {
		return decision{action: "IDENTITY", category: "IDENTITY"}, true
	}
	if key == "gateway_mac_address" {
		return decision{action: "MAC", category: "IDENTITY"}, true
	}
	if key == "server" && isEndpointServer(path, parent) {
		return decision{action: "ENDPOINT", category: "ENDPOINT"}, true
	}
	switch key {
	case "exit_node", "relay_server_static_endpoints", "stun_servers":
		return decision{action: "ENDPOINT", category: "ENDPOINT"}, true
	case "include_uid_range", "exclude_uid_range":
		return decision{action: "UID_RANGE", category: "IDENTITY"}, true
	}
	if isShareIdentity(path, key) {
		return decision{action: "IDENTITY", category: "IDENTITY"}, true
	}
	if isLocalPath(path, key, parent) {
		return decision{action: "PATH", category: "PATH"}, true
	}
	if isWifiOrMAC(key) {
		if strings.Contains(key, "bssid") || strings.Contains(key, "mac") {
			return decision{action: "MAC", category: "IDENTITY"}, true
		}
		return decision{action: "WIFI", category: "IDENTITY"}, true
	}
	if key == "process_path" || key == "process_path_regex" {
		return decision{action: "PATH", category: "PATH"}, true
	}
	if key == "source_ip_cidr" {
		if mode == ModeStrict {
			return decision{action: "NETWORK", category: "FINGERPRINT"}, true
		}
		return decision{action: "PRIVATE_NETWORK", category: "LOCAL_NETWORK"}, true
	}
	if isShareNetwork(path, key, parent) {
		return decision{action: "NETWORK", category: "LOCAL_NETWORK"}, true
	}
	if key == "server_name" || key == "default_server_name" || key == "query_server_name" {
		if isRealityContext(path, parent) {
			if mode == ModeStrict {
				return decision{action: "DOMAIN", category: "FINGERPRINT"}, true
			}
			return decision{}, false
		}
		return decision{action: "DOMAIN", category: "ENDPOINT"}, true
	}
	if key == "domain" && (pathHas(path, "certificate_providers") || pathHas(path, "certificate_provider") || pathHas(path, "acme")) {
		return decision{action: "DOMAIN", category: "IDENTITY"}, true
	}
	if key == "reserved" {
		return decision{action: "FINGERPRINT", category: "FINGERPRINT"}, true
	}
	if key == "config" && pathHas(path, "ech") {
		return decision{action: "FINGERPRINT", category: "FINGERPRINT"}, true
	}
	if key == "public_key" && pathHas(path, "reality") {
		return decision{action: "FINGERPRINT", category: "FINGERPRINT"}, true
	}
	if mode == ModeStrict {
		if key == "domain_regex" {
			return decision{action: "DOMAIN_REGEX", category: "FINGERPRINT"}, true
		}
		if isStrictDomain(key) {
			return decision{action: "DOMAIN", category: "FINGERPRINT"}, true
		}
		if isStrictNetwork(key) {
			return decision{action: "NETWORK", category: "FINGERPRINT"}, true
		}
		if isStrictProcess(key) {
			return decision{action: "PROCESS", category: "FINGERPRINT"}, true
		}
		if isStrictPackage(key) {
			return decision{action: "PACKAGE", category: "FINGERPRINT"}, true
		}
		if key == "user_id" || key == "user" {
			return decision{action: "IDENTITY", category: "IDENTITY"}, true
		}
		if isStrictFingerprint(key) {
			return decision{action: "FINGERPRINT", category: "FINGERPRINT"}, true
		}
		if isCertificateContent(key) {
			return decision{action: "CERTIFICATE", category: "FINGERPRINT"}, true
		}
	}
	if mode == ModeShare && (key == "client_certificate" || key == "mca_certificate") {
		return decision{action: "CERTIFICATE", category: "IDENTITY"}, true
	}
	return decision{}, false
}
