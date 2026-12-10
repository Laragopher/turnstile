package turnstile

import (
	"errors"
	"strings"
)

// ErrInvalidChallenge is matched by [*InvalidChallengeError] with errors.Is.
var ErrInvalidChallenge = errors.New("turnstile: the challenge is invalid")

// InvalidChallengeError is returned by [Verify] when Cloudflare reports a
// backend or server error, such as an expired or already used token. A token
// that is simply wrong is not an error: [Challenge.Successful] is false.
type InvalidChallengeError struct {
	// Challenge is the challenge Cloudflare answered.
	Challenge *Challenge
}

// Error returns the message with the error codes.
func (e *InvalidChallengeError) Error() string {
	return ErrInvalidChallenge.Error() + ": " + strings.Join(e.Challenge.Errors, ", ")
}

// Is reports whether target is [ErrInvalidChallenge].
func (e *InvalidChallengeError) Is(target error) bool {
	return target == ErrInvalidChallenge
}
