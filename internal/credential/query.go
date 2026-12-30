package credential

import "github.com/MoeForge/moego/regexp"

var queryKey = regexp.MustCompile(`(?i)(^|[_-])(password|passwd|passphrase|secret|credential|token|cookie|api[_-]?key|auth|authorization|access[_-]?key|sig|signature)([_-]|$)`)

func SensitiveQueryKey(key string) bool {
	return queryKey.MatchString(key)
}
