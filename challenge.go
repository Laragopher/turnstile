package turnstile

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// The error codes Cloudflare returns in error-codes.
var (
	frontendErrors = []string{"missing-input-secret", "invalid-input-secret", "missing-input-response", "invalid-input-response", "timeout-or-duplicate"}
	backendErrors  = []string{"bad-request"}
)

// serverError is the error code of a failure inside Cloudflare.
const serverError = "internal-error"

// Challenge is the result of verifying a token with Cloudflare.
type Challenge struct {
	// Successful reports whether the token is valid.
	Successful bool
	// Hostname is the host where the challenge was solved.
	Hostname string
	// Action is the action name the widget was rendered with.
	Action string
	// CustomerData is the cdata the widget was rendered with.
	CustomerData string
	// Metadata is the metadata of the widget, such as the ephemeral id.
	Metadata map[string]any
	// Errors are the error codes Cloudflare returned, in its order.
	Errors []string
	// SolvedAt is when the challenge was solved.
	SolvedAt time.Time
}

// IsFrontendError reports whether the challenge failed because the token or the
// secret key was missing or invalid, or the token was expired or already used.
func (c *Challenge) IsFrontendError() bool {
	return c.HasError(frontendErrors...)
}

// IsBackendError reports whether the challenge failed because the request was
// bad.
func (c *Challenge) IsBackendError() bool {
	return c.HasError(backendErrors...)
}

// IsServerError reports whether the challenge failed inside Cloudflare.
func (c *Challenge) IsServerError() bool {
	return c.HasError(serverError)
}

// HasError reports whether any of the given error codes was returned. It is
// false when no code is given.
func (c *Challenge) HasError(codes ...string) bool {
	return slices.ContainsFunc(c.Errors, func(code string) bool { return slices.Contains(codes, code) })
}

// MetadataValue returns the metadata at path, a key or keys joined by dots such
// as "a.b" or "list.0", and whether it exists.
func (c *Challenge) MetadataValue(path string) (any, bool) {
	var value any = c.Metadata
	for _, key := range strings.Split(path, ".") {
		switch node := value.(type) {
		case map[string]any:
			next, ok := node[key]
			if !ok {
				return nil, false
			}
			value = next
		case []any:
			index, err := strconv.Atoi(key)
			if err != nil || index < 0 || index >= len(node) {
				return nil, false
			}
			value = node[index]
		default:
			return nil, false
		}
	}

	return value, true
}

// IsAction reports whether the action is exactly action.
func (c *Challenge) IsAction(action string) bool {
	return c.Action == action
}

// IsCustomerData reports whether the customer data matches any pattern, where
// "*" matches any sequence of characters.
func (c *Challenge) IsCustomerData(patterns ...string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool { return matches(pattern, c.CustomerData) })
}

// matches reports whether text matches pattern, where "*" matches any sequence
// of characters, including none, and every other character matches itself.
func matches(pattern, text string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == text
	}

	// The text starts with the first part, ends with the last one, and holds
	// the parts between them in order, without overlapping.
	if !strings.HasPrefix(text, parts[0]) {
		return false
	}
	text = text[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		index := strings.Index(text, part)
		if index < 0 {
			return false
		}
		text = text[index+len(part):]
	}

	return strings.HasSuffix(text, parts[len(parts)-1])
}

// clone returns a copy that shares nothing with c.
func (c *Challenge) clone() *Challenge {
	copied := *c
	copied.Errors = slices.Clone(c.Errors)
	copied.Metadata = cloneMap(c.Metadata)

	return &copied
}

// cloneMap returns a deep copy of the maps and lists of a decoded JSON value.
func cloneMap(value map[string]any) map[string]any {
	if value == nil {
		return nil
	}
	copied := make(map[string]any, len(value))
	for key, item := range value {
		copied[key] = cloneValue(item)
	}

	return copied
}

// cloneValue copies the maps and lists inside a decoded JSON value.
func cloneValue(value any) any {
	switch node := value.(type) {
	case map[string]any:
		return cloneMap(node)
	case []any:
		copied := make([]any, len(node))
		for i, item := range node {
			copied[i] = cloneValue(item)
		}

		return copied
	}

	return value
}
