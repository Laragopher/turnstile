package turnstile_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"go.laravel.com/httpclienttest"
	"go.laravel.com/web"

	"github.com/laragopher/turnstile"
)

const invalidKey = "The cf-turnstile-response field must be a valid Turnstile challenge."

func TestMiddlewarePassesWhenTurnstileIsDisabled(t *testing.T) {
	client := newApp(t, map[string]string{"TURNSTILE_ENV": "false"})

	client.Post("/check", url.Values{}).AssertOK().AssertSee("passed")
}

func TestMiddlewarePassesWhenTheChallengeIsSuccessful(t *testing.T) {
	client := newApp(t, nil)

	client.Post("/check", tokenForm("token")).AssertOK().AssertSee("passed with challenge localhost")
}

func TestMiddlewareReadsTheTokenFromJSON(t *testing.T) {
	client := newApp(t, nil)

	client.PostJSON("/check", map[string]any{"cf-turnstile-response": "token"}).AssertOK().AssertSee("passed with challenge")
}

func TestMiddlewareFailsWithAValidationErrorWhenTheTokenIsMissing(t *testing.T) {
	client := newApp(t, nil)
	passing(client)

	client.From("/login").Post("/check", url.Values{}).AssertRedirectBackWithErrors("cf-turnstile-response").
		AssertInvalidMessage("cf-turnstile-response", invalidKey)
	client.PostJSON("/check", map[string]any{}).AssertUnprocessable().AssertInvalidMessage("cf-turnstile-response", invalidKey)
}

func TestMiddlewareFailsWhenTheTokenIsNotANonEmptyString(t *testing.T) {
	for name, value := range map[string]any{"empty": "", "number": 123, "float": 1.5, "bool": true, "list": []any{"token"}, "object": map[string]any{"a": 1}, "null": nil} {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, nil)
			passing(client)

			client.PostJSON("/check", map[string]any{"cf-turnstile-response": value}).AssertUnprocessable().AssertInvalid("cf-turnstile-response")
		})
	}
}

func TestMiddlewareFailsWhenTheChallengeFails(t *testing.T) {
	client := newApp(t, nil)
	fakeChallenge(client, turnstile.Challenge{Successful: false, Errors: []string{"invalid-input-response"}})

	client.PostJSON("/check", map[string]any{"cf-turnstile-response": "token"}).AssertUnprocessable().AssertInvalid("cf-turnstile-response")
}

func TestMiddlewareStoresTheFailedChallengeToo(t *testing.T) {
	client := newApp(t, nil)
	fakeChallenge(client, turnstile.Challenge{Successful: false})

	client.Post("/check/accept", tokenForm("token")).AssertOK().AssertSee("passed with failed challenge")
}

func TestMiddlewareUsesACustomInputKey(t *testing.T) {
	client := newApp(t, nil)

	client.Post("/check/key", url.Values{"token": {"token"}}).AssertOK().AssertSee("passed with challenge")
	client.PostJSON("/check/key", map[string]any{"cf-turnstile-response": "token"}).AssertUnprocessable().
		AssertInvalidMessage("token", "The token field must be a valid Turnstile challenge.")
}

func TestConfiguredKeyIsTheDefaultInput(t *testing.T) {
	client := newApp(t, nil, func(c *turnstile.Config) { c.Key = "captcha" })

	client.Post("/check", url.Values{"captcha": {"token"}}).AssertOK().AssertSee("passed with challenge")
}

func TestMiddlewareSendsTheVisitorIP(t *testing.T) {
	client := newApp(t, realEnv)
	fake := siteverify(client, cloudflare(true))

	client.WithIP("198.51.100.7").Post("/check", tokenForm("token")).AssertOK()

	fake.AssertSent(func(r *httpclienttest.Request) bool { return r.Data()["remoteip"] == "198.51.100.7" })
}

func TestMiddlewareChallengesAnAuthenticatedUserByDefault(t *testing.T) {
	// B4: an authenticated user never bypasses a plain middleware.
	client := newApp(t, nil)
	passing(client)

	client.ActingAs(&user{ID: "1"}).PostJSON("/check", map[string]any{}).AssertUnprocessable().AssertInvalid("cf-turnstile-response")
}

func TestMiddlewareSkipAuthenticatedPassesAnAuthenticatedUser(t *testing.T) {
	client := newApp(t, nil)

	client.ActingAs(&user{ID: "1"}).Post("/check/skip", url.Values{}).AssertOK().AssertSee("passed without challenge")
	client.PostJSON("/check/skip", map[string]any{}).AssertUnprocessable()
	client.Post("/check/skip", tokenForm("token")).AssertOK().AssertSee("passed with challenge")
}

func TestMiddlewareActionMustMatch(t *testing.T) {
	client := newApp(t, nil)

	fakeChallenge(client, turnstile.Challenge{Successful: true, Action: "login"})
	client.Post("/check/action", tokenForm("token")).AssertOK()

	fakeChallenge(client, turnstile.Challenge{Successful: true, Action: "register"})
	client.PostJSON("/check/action", map[string]any{"cf-turnstile-response": "token"}).AssertUnprocessable()
}

func TestMiddlewareAcceptFailedLetsAFailedRequestThrough(t *testing.T) {
	client := newApp(t, nil)

	fakeChallenge(client, turnstile.Challenge{Successful: false})
	client.Post("/check/accept", tokenForm("token")).AssertOK().AssertSee("passed with failed challenge")

	client.Post("/check/accept", url.Values{}).AssertOK().AssertSee("passed without challenge")
}

func TestMiddlewareRendersABackendErrorAsAServerError(t *testing.T) {
	client := newApp(t, realEnv)
	siteverify(client, cloudflare(false, "bad-request"))

	res := client.Post("/check", tokenForm("token")).AssertStatus(http.StatusInternalServerError)
	res.AssertError(turnstile.ErrInvalidChallenge)
}

func TestMiddlewareFailsValidationForADuplicateOrExpiredToken(t *testing.T) {
	client := newApp(t, realEnv)
	siteverify(client, cloudflare(false, "timeout-or-duplicate"))

	client.PostJSON("/check", map[string]any{"cf-turnstile-response": "token"}).AssertUnprocessable().
		AssertInvalidMessage("cf-turnstile-response", invalidKey)
}

func TestMiddlewareRejectsAMalformedBody(t *testing.T) {
	client := newApp(t, nil)

	client.PostBody("/check", "application/json", []byte("{")).AssertClientError()
}

func TestChallengeOfIsEmptyWithoutAMiddleware(t *testing.T) {
	r := web.NewRequest(httptest.NewRequest(http.MethodGet, "/", nil))

	if challenge, ok := turnstile.ChallengeOf(r); ok || challenge != nil {
		t.Fatalf("ChallengeOf = %v, %v", challenge, ok)
	}
}

func TestChallengeOfIsEmptyUntilAChallengeIsVerified(t *testing.T) {
	client := newApp(t, nil)

	// The form route has the Capture middleware, and an authenticated user
	// skips the rule, so no challenge is verified.
	client.ActingAs(&user{ID: "1"}).Post("/form?mode=skip", url.Values{}).AssertOK().AssertSee("passed without challenge")
}

func TestMiddlewareReusesTheStoreOfCapture(t *testing.T) {
	client := newApp(t, nil)

	client.Post("/check/captured", tokenForm("token")).AssertOK().AssertSee("passed with challenge localhost")
}
