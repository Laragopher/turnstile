package turnstile

import (
	"errors"
	"strings"
)

// ErrInvalidChallenge is matched by [*InvalidChallengeError] with errors.Is.
var ErrInvalidChallenge = errors.New("turnstile: the challenge is invalid")

// Error is implemented by every error type of this package, so an application
// can filter them with [errors.As]:
//
//	var tsErr turnstile.Error
//	if errors.As(err, &tsErr) { ... }
//
// Errors of the framework that [Verify] wraps, such as a failed HTTP call, do
// not implement it.
type Error interface {
	error
	turnstileError()
}

// InvalidChallengeError is returned by [Verify] when Cloudflare reports a
// backend or server error, such as a bad request. A token that is simply
// wrong, expired or already used is not an error: [Challenge.Successful] is
// false. It implements [Error].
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

// turnstileError marks the type as an [Error].
func (*InvalidChallengeError) turnstileError() {}
