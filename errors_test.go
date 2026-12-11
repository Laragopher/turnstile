package turnstile_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/laragopher/turnstile"
)

func TestInvalidChallengeErrorMatchesTheSentinelAndKeepsTheChallenge(t *testing.T) {
	challenge := &turnstile.Challenge{Errors: []string{"bad-request", "internal-error"}}
	var err error = &turnstile.InvalidChallengeError{Challenge: challenge}

	if !errors.Is(err, turnstile.ErrInvalidChallenge) || errors.Is(err, errors.New("other")) {
		t.Fatal("errors.Is does not match only ErrInvalidChallenge")
	}
	if got, want := err.Error(), "turnstile: the challenge is invalid: bad-request, internal-error"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}

	var invalid *turnstile.InvalidChallengeError
	if !errors.As(err, &invalid) || invalid.Challenge != challenge {
		t.Fatal("errors.As does not return the same challenge")
	}
}

func TestInvalidChallengeErrorImplementsError(t *testing.T) {
	err := fmt.Errorf("wrapped: %w", &turnstile.InvalidChallengeError{Challenge: &turnstile.Challenge{}})

	var tsErr turnstile.Error
	if !errors.As(err, &tsErr) {
		t.Fatal("errors.As does not find a turnstile.Error")
	}
	if errors.As(errors.New("other"), &tsErr) {
		t.Fatal("a foreign error is a turnstile.Error")
	}
}
