package credential

import (
	"strings"

	"github.com/MoeForge/moego/regexp"
)

var queryKey = regexp.MustCompile(`(?i)(^|[_-])(password|passwd|passphrase|secret|credential|token|cookie|api[_-]?key|auth|authorization|access[_-]?key|sig|signature)([_-]|$)`)
var camelKey = regexp.MustCompile(`(?i)(token|secret|password|signature|credential|authorization)$`)

func SensitiveQueryKey(key string) bool {
	return queryKey.MatchString(key) || camelKey.MatchString(key)
}

// A fragment can contain an OAuth response or a route followed by a query.
func SensitiveFragment(fragment string) bool {
	for _, part := range strings.FieldsFunc(fragment, func(r rune) bool { return r == '?' || r == '&' || r == ';' }) {
		if key, _, ok := strings.Cut(part, "="); ok && SensitiveQueryKey(key) {
			return true
		}
	}
	return false
}
