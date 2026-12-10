package turnstile_test

import (
	"testing"

	"github.com/laragopher/turnstile"
)

func TestChallengeErrorFamilies(t *testing.T) {
	tests := map[string]struct {
		code     string
		frontend bool
		backend  bool
		server   bool
	}{
		"missing secret":   {"missing-input-secret", true, false, false},
		"invalid secret":   {"invalid-input-secret", true, false, false},
		"missing response": {"missing-input-response", true, false, false},
		"invalid response": {"invalid-input-response", true, false, false},
		"bad request":      {"bad-request", false, true, false},
		"duplicate (B2)":   {"timeout-or-duplicate", false, true, false},
		"internal error":   {"internal-error", false, false, true},
		"misspelled (PHP)": {"timeout-or-duplicated", false, false, false},
		"unknown":          {"something-else", false, false, false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			challenge := &turnstile.Challenge{Errors: []string{test.code}}
			if challenge.IsFrontendError() != test.frontend || challenge.IsBackendError() != test.backend || challenge.IsServerError() != test.server {
				t.Fatalf("%s: frontend=%v backend=%v server=%v", test.code, challenge.IsFrontendError(), challenge.IsBackendError(), challenge.IsServerError())
			}
		})
	}
}

func TestChallengeWithoutErrorsHasNoErrorFamily(t *testing.T) {
	challenge := &turnstile.Challenge{}
	if challenge.IsFrontendError() || challenge.IsBackendError() || challenge.IsServerError() {
		t.Fatal("an empty challenge reports an error family")
	}
}

func TestChallengeHasError(t *testing.T) {
	challenge := &turnstile.Challenge{Errors: []string{"bad-request", "internal-error"}}

	if !challenge.HasError("internal-error") || !challenge.HasError("nope", "bad-request") {
		t.Error("HasError misses a present code")
	}
	if challenge.HasError("nope") || challenge.HasError() {
		t.Error("HasError finds an absent code, or any code when none is given")
	}
}

func TestChallengeMetadataValueUsesDotPaths(t *testing.T) {
	challenge := &turnstile.Challenge{Metadata: map[string]any{
		"ephemeral_id": "x",
		"nested":       map[string]any{"deep": 1.0, "list": []any{"a", "b"}},
	}}

	for path, want := range map[string]any{"ephemeral_id": "x", "nested.deep": 1.0, "nested.list.1": "b"} {
		if got, ok := challenge.MetadataValue(path); !ok || got != want {
			t.Errorf("MetadataValue(%q) = %v, %v; want %v", path, got, ok, want)
		}
	}
	for _, path := range []string{"missing", "nested.missing", "nested.list.2", "nested.list.x", "nested.list.-1", "ephemeral_id.deeper"} {
		if got, ok := challenge.MetadataValue(path); ok {
			t.Errorf("MetadataValue(%q) = %v, want it missing", path, got)
		}
	}
	if _, ok := (&turnstile.Challenge{}).MetadataValue("a"); ok {
		t.Error("an empty challenge has metadata")
	}
}

func TestChallengeIsAction(t *testing.T) {
	challenge := &turnstile.Challenge{Action: "login"}
	if !challenge.IsAction("login") || challenge.IsAction("Login") || challenge.IsAction("") {
		t.Fatal("IsAction is not an exact match")
	}
}

func TestChallengeIsCustomerDataMatchesWildcards(t *testing.T) {
	challenge := &turnstile.Challenge{CustomerData: "order-1234-paid"}

	for _, pattern := range []string{"order-1234-paid", "order-*", "*-paid", "*1234*", "order-*-paid", "*", "o*r*d*"} {
		if !challenge.IsCustomerData(pattern) {
			t.Errorf("pattern %q does not match", pattern)
		}
	}
	for _, pattern := range []string{"order", "order-1234", "*-1235-*", "paid*", "order-1234-paid-*", "order-*-paid-*", ""} {
		if challenge.IsCustomerData(pattern) {
			t.Errorf("pattern %q matches", pattern)
		}
	}
	if !challenge.IsCustomerData("nope", "order-*") || challenge.IsCustomerData() {
		t.Error("IsCustomerData does not match any of several patterns, or matches none")
	}
	if !(&turnstile.Challenge{}).IsCustomerData("") || !(&turnstile.Challenge{}).IsCustomerData("*") {
		t.Error("empty customer data does not match an empty or star pattern")
	}
	if (&turnstile.Challenge{CustomerData: "a"}).IsCustomerData("a*a") {
		t.Error("the prefix and the suffix overlap")
	}
}
