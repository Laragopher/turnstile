package turnstile_test

import (
	"errors"
	"net/url"
	"slices"
	"testing"

	"go.laravel.com/httpclienttest"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"

	"github.com/laragopher/metatesting"
	"github.com/laragopher/turnstile"
)

const invalid = "The value field must be a valid Turnstile challenge."

func TestRulePassesWhenTurnstileIsDisabled(t *testing.T) {
	client := newApp(t, map[string]string{"TURNSTILE_ENV": "false"})

	for _, value := range []any{"", nil, "token", 123} {
		if got := metatesting.Check(t, client.Context(), turnstile.Valid(nil), value); len(got) != 0 {
			t.Errorf("value %v failed with %v", value, got)
		}
	}
}

func TestRulePassesWithAValidToken(t *testing.T) {
	client := newApp(t, nil)

	if got := metatesting.Check(t, client.Context(), turnstile.Valid(nil), "token"); len(got) != 0 {
		t.Fatalf("failed with %v", got)
	}
}

func TestRuleFailsWhenTheTokenIsEmptyOrNotAString(t *testing.T) {
	// The rule is implicit, so a missing value fails instead of being skipped.
	for _, value := range []any{"", nil, 123, 1.5, true, []any{"token"}, map[string]any{"a": "b"}} {
		client := newApp(t, nil)
		passing(client)

		got := metatesting.Check(t, client.Context(), turnstile.Valid(nil), value)
		if !slices.Equal(got, []string{invalid}) {
			t.Errorf("value %v gave %v", value, got)
		}
	}
}

func TestRuleDoesNotCallCloudflareWithoutAToken(t *testing.T) {
	client := newApp(t, realEnv)
	fake := siteverify(client, cloudflare(true))

	metatesting.Check(t, client.Context(), turnstile.Valid(nil), "")
	fake.AssertNothingSent()
}

func TestRuleFailsWhenTheChallengeFails(t *testing.T) {
	client := newApp(t, nil)
	fakeChallenge(client, turnstile.Challenge{Successful: false, Errors: []string{"invalid-input-response"}})

	if got := metatesting.Check(t, client.Context(), turnstile.Valid(nil), "token"); !slices.Equal(got, []string{invalid}) {
		t.Fatalf("got %v", got)
	}
}

func TestRuleAcceptFailedPassesAFailedChallengeButNotAnEmptyToken(t *testing.T) {
	client := newApp(t, nil)
	fakeChallenge(client, turnstile.Challenge{Successful: false})
	accepting := turnstile.Valid(nil).AcceptFailed()

	if got := metatesting.Check(t, client.Context(), accepting, "token"); len(got) != 0 {
		t.Errorf("a failed challenge gave %v", got)
	}
	if got := metatesting.Check(t, client.Context(), accepting, ""); !slices.Equal(got, []string{invalid}) {
		t.Errorf("an empty token gave %v", got)
	}
}

func TestRuleSkipAuthenticatedPassesAnAuthenticatedUser(t *testing.T) {
	client := newApp(t, nil)
	acting := client.ActingAs(&user{ID: "1"})
	skipping := turnstile.Valid(nil).SkipAuthenticated()

	if got := metatesting.Check(t, acting.Context(), skipping, ""); len(got) != 0 {
		t.Errorf("an authenticated user gave %v", got)
	}
	// A guest still faces the challenge, and so does a user when the rule does
	// not ask to skip them.
	if got := metatesting.Check(t, client.Context(), skipping, ""); !slices.Equal(got, []string{invalid}) {
		t.Errorf("a guest gave %v", got)
	}
	if got := metatesting.Check(t, acting.Context(), turnstile.Valid(nil), ""); !slices.Equal(got, []string{invalid}) {
		t.Errorf("an authenticated user without the option gave %v", got)
	}
}

func TestRuleMessageOverridesTheDefault(t *testing.T) {
	client := newApp(t, nil)

	got := metatesting.Check(t, client.Context(), turnstile.Valid(nil).Message("Prove you are human, :attribute."), "")
	if !slices.Equal(got, []string{"Prove you are human, value."}) {
		t.Fatalf("got %v", got)
	}
}

func TestRuleReturnsTheVerifyErrorAndStopsValidation(t *testing.T) {
	client := newApp(t, nil)
	fakeChallenge(client, turnstile.Challenge{Errors: []string{"internal-error"}})

	var form struct {
		Value any `json:"value"`
	}
	form.Value = "token"
	_, err := validation.Validate(client.Context(), &form, rule.Field(&form.Value, turnstile.Valid(nil)))

	if !errors.Is(err, turnstile.ErrInvalidChallenge) {
		t.Fatalf("err = %v", err)
	}
}

func TestRuleFailsValidationForADuplicateOrExpiredToken(t *testing.T) {
	client := newApp(t, nil)
	fakeChallenge(client, turnstile.Challenge{Errors: []string{"timeout-or-duplicate"}})

	got := metatesting.Check(t, client.Context(), turnstile.Valid(nil), "token")
	if !slices.Equal(got, []string{invalid}) {
		t.Fatalf("got %v, want a validation failure", got)
	}
}

func TestFormRuleKeepsTheChallengeAndSendsTheIP(t *testing.T) {
	client := newApp(t, realEnv)
	fake := siteverify(client, cloudflare(true))

	client.WithIP("203.0.113.9").Post("/form", tokenForm("token")).AssertOK().AssertSee("passed with challenge example.com")

	fake.AssertSent(func(r *httpclienttest.Request) bool {
		return r.Data()["remoteip"] == "203.0.113.9" && r.Data()["response"] == "token"
	})
}

func TestFormRuleFailsWithTheValidationMessage(t *testing.T) {
	client := newApp(t, nil)
	passing(client)

	client.PostJSON("/form", map[string]any{}).AssertUnprocessable().
		AssertInvalidMessage("cf-turnstile-response", "The cf-turnstile-response field must be a valid Turnstile challenge.")
	client.PostJSON("/form", map[string]any{"cf-turnstile-response": "token"}).AssertOK().AssertSee("passed with challenge localhost")
}

func TestFormRuleVariantsUseTheRequest(t *testing.T) {
	client := newApp(t, nil)
	acting := client.ActingAs(&user{ID: "1"})

	acting.Post("/form?mode=skip", url.Values{}).AssertOK().AssertSee("passed without challenge")
	acting.Post("/form", url.Values{}).AssertInvalid("cf-turnstile-response")

	fakeChallenge(client, turnstile.Challenge{Successful: false})
	client.Post("/form?mode=accept", tokenForm("token")).AssertOK().AssertSee("passed with failed challenge")
}
