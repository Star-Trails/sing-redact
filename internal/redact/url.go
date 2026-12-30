package redact

import (
	"net/url"
	"strings"

	"github.com/Star-Trails/sing-redact/internal/credential"
)

func sanitizeURL(raw string, replaceEndpoint bool) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" {
		if replaceEndpoint || strings.Contains(raw, "://") {
			return "https://redacted.example/"
		}
		return raw
	}
	changed := false
	if credential.SensitiveFragment(parsed.Fragment) {
		parsed.Fragment, parsed.RawFragment = "", ""
		changed = true
	}
	if parsed.User != nil {
		parsed.User = nil
		changed = true
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return "https://redacted.example/"
	}
	for key := range query {
		if credential.SensitiveQueryKey(key) {
			query.Set(key, "<REDACTED:SECRET>")
			changed = true
		}
	}
	if changed {
		parsed.RawQuery = query.Encode()
	}
	if replaceEndpoint && !isPublicDocumentationURL(parsed) {
		return "https://redacted.example/"
	}
	if !changed {
		return raw
	}
	return parsed.String()
}

func isPublicDocumentationURL(parsed *url.URL) bool {
	host := strings.ToLower(parsed.Hostname())
	return host == "sing-box.sagernet.org" && parsed.User == nil
}
