package turnstile_test

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"go.laravel.com/httpclient"
	"go.laravel.com/httpclienttest"

	"github.com/laragopher/turnstile"
)

const siteverifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

// cloudflare answers like Cloudflare does: success and the error-codes field.
func cloudflare(success bool, codes ...string) httpclienttest.Response {
	return httpclienttest.JSON(map[string]any{
		"success": success, "error-codes": codes, "challenge_ts": "2022-02-28T15:14:30.096Z",
		"hostname": "example.com", "action": "login", "cdata": "order-1", "metadata": map[string]any{"ephemeral_id": "x"},
	})
}

func TestVerifyPostsTheSecretAndTheToken(t *testing.T) {
	client := newApp(t, realEnv)
	fake := siteverify(client, cloudflare(true))

	if _, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "token"}); err != nil {
		t.Fatal(err)
	}
	fake.AssertSent(func(r *httpclienttest.Request) bool {
		body := r.Data()

		return r.Method == http.MethodPost && r.URL == siteverifyURL && r.HasHeader("Accept", "application/json") &&
			len(body) == 2 && body["secret"] == "1x0000000000000000000000000000000AA" && body["response"] == "token"
	})
}

func TestVerifyPostsTheIPAndTheIdempotencyKey(t *testing.T) {
	client := newApp(t, realEnv)
	fake := siteverify(client, cloudflare(true))

	_, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "token", IP: "10.0.0.1", IdempotencyKey: "key-1"})
	if err != nil {
		t.Fatal(err)
	}
	fake.AssertSent(func(r *httpclienttest.Request) bool {
		body := r.Data()

		return len(body) == 4 && body["remoteip"] == "10.0.0.1" && body["idempotency_key"] == "key-1"
	})
}

func TestVerifyUsesTheTestSecretOutsideProduction(t *testing.T) {
	for _, environment := range []string{"local", "staging", "other"} {
		client := newApp(t, map[string]string{"TURNSTILE_ENV": environment})
		fake := siteverify(client, cloudflare(true))

		if _, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"}); err != nil {
			t.Fatal(err)
		}
		fake.AssertSent(func(r *httpclienttest.Request) bool { return r.Data()["secret"] == string(turnstile.SecretKeyPassing) })
	}
}

func TestVerifyUsesTheRealSecretInProduction(t *testing.T) {
	client := newApp(t, map[string]string{"TURNSTILE_ENV": "production", "TURNSTILE_SITE_KEY": "site", "TURNSTILE_SECRET_KEY": "real-secret"})
	fake := siteverify(client, cloudflare(true))

	if _, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"}); err != nil {
		t.Fatal(err)
	}
	fake.AssertSent(func(r *httpclienttest.Request) bool { return r.Data()["secret"] == "real-secret" })
}

func TestVerifyUsesTheConfiguredEndpoint(t *testing.T) {
	client := newApp(t, realEnv, func(c *turnstile.Config) { c.Endpoint = "https://proxy.test/verify" })
	fake := httpclienttest.New(client).PreventStrayRequests().Respond("proxy.test/verify", cloudflare(true))

	if _, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"}); err != nil {
		t.Fatal(err)
	}
	fake.AssertSentCount(1)
}

func TestVerifyFillsTheChallengeFromTheAnswer(t *testing.T) {
	client := newApp(t, realEnv)
	siteverify(client, cloudflare(false, "invalid-input-response"))

	challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"})
	if err != nil {
		t.Fatal(err)
	}

	if challenge.Successful || challenge.Hostname != "example.com" || challenge.Action != "login" || challenge.CustomerData != "order-1" {
		t.Errorf("challenge = %+v", challenge)
	}
	// B1: the answer field is error-codes, not errors.
	if len(challenge.Errors) != 1 || challenge.Errors[0] != "invalid-input-response" || !challenge.IsFrontendError() {
		t.Errorf("Errors = %v", challenge.Errors)
	}
	if got, ok := challenge.MetadataValue("ephemeral_id"); !ok || got != "x" {
		t.Errorf("metadata = %v", challenge.Metadata)
	}
	if want := time.Date(2022, 2, 28, 15, 14, 30, 96000000, time.UTC); !challenge.SolvedAt.Equal(want) {
		t.Errorf("SolvedAt = %v, want %v", challenge.SolvedAt, want)
	}
}

func TestVerifyFillsTheDefaultsOfASparseAnswer(t *testing.T) {
	client := newApp(t, realEnv)
	client.Freeze()
	siteverify(client, httpclienttest.JSON(map[string]any{"success": true}))

	challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"})
	if err != nil {
		t.Fatal(err)
	}

	if !challenge.Successful || challenge.Hostname != "localhost" || challenge.Action != "" || challenge.CustomerData != "" || len(challenge.Errors) != 0 {
		t.Errorf("challenge = %+v", challenge)
	}
	if !challenge.SolvedAt.Equal(client.Now()) {
		t.Errorf("SolvedAt = %v, want the current time %v", challenge.SolvedAt, client.Now())
	}
}

func TestVerifyReturnsAnInvalidChallengeErrorForBackendAndServerErrors(t *testing.T) {
	for _, code := range []string{"internal-error", "bad-request", "timeout-or-duplicate"} {
		t.Run(code, func(t *testing.T) {
			client := newApp(t, realEnv)
			siteverify(client, cloudflare(false, code))

			challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"})

			var invalid *turnstile.InvalidChallengeError
			if challenge != nil || !errors.Is(err, turnstile.ErrInvalidChallenge) || !errors.As(err, &invalid) {
				t.Fatalf("challenge = %v, err = %v", challenge, err)
			}
			if !invalid.Challenge.HasError(code) {
				t.Fatalf("the error holds the challenge %+v", invalid.Challenge)
			}
		})
	}
}

func TestVerifyReturnsFrontendErrorsAsAFailedChallenge(t *testing.T) {
	for _, code := range []string{"missing-input-secret", "invalid-input-secret", "missing-input-response", "invalid-input-response"} {
		client := newApp(t, realEnv)
		siteverify(client, cloudflare(false, code))

		challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"})
		if err != nil || challenge.Successful || !challenge.IsFrontendError() {
			t.Fatalf("%s: challenge = %+v, err = %v", code, challenge, err)
		}
	}
}

func TestVerifyWrapsHTTPFailures(t *testing.T) {
	t.Run("status error", func(t *testing.T) {
		client := newApp(t, realEnv)
		siteverify(client, httpclienttest.Status(500))

		_, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"})

		var status *httpclient.StatusError
		if !errors.As(err, &status) || status.Response.Status != 500 || errors.Is(err, turnstile.ErrInvalidChallenge) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("connection error", func(t *testing.T) {
		client := newApp(t, realEnv)
		siteverify(client, httpclienttest.FailedConnection())

		_, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"})

		var connection *httpclient.ConnectionError
		if !errors.As(err, &connection) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("answer that is not JSON", func(t *testing.T) {
		client := newApp(t, realEnv)
		siteverify(client, httpclienttest.Text("<html>"))

		_, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"})

		var decode *httpclient.DecodeError
		if !errors.As(err, &decode) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestTestingEnvironmentFakesWithoutCallingCloudflare(t *testing.T) {
	client := newApp(t, nil)
	fake := httpclienttest.New(client).PreventStrayRequests()
	client.Freeze()

	challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"})
	if err != nil {
		t.Fatal(err)
	}

	if !challenge.Successful || challenge.Hostname != "localhost" || !challenge.SolvedAt.Equal(client.Now().Add(-time.Second)) {
		t.Errorf("challenge = %+v", challenge)
	}
	fake.AssertNothingSent()
}

func TestFakedHostnameIsTheHostOfTheApplicationURL(t *testing.T) {
	client := newApp(t, map[string]string{"APP_URL": "https://shop.example.com:8443/app"})

	challenge, err := turnstile.Verify(client.Context(), turnstile.Request{})
	if err != nil || challenge.Hostname != "shop.example.com" {
		t.Fatalf("challenge = %+v, err = %v", challenge, err)
	}
}

func TestTheSecondFakedAnswerIsADuplicateError(t *testing.T) {
	client := newApp(t, nil)

	if challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"}); err != nil || !challenge.Successful {
		t.Fatalf("first call: %+v, %v", challenge, err)
	}

	challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"})
	var invalid *turnstile.InvalidChallengeError
	if challenge != nil || !errors.As(err, &invalid) || invalid.Challenge.Successful || len(invalid.Challenge.Errors) != 1 || invalid.Challenge.Errors[0] != "timeout-or-duplicate" {
		t.Fatalf("second call: %+v, %v", challenge, err)
	}
}

func TestFakeAnswersWithTheGivenChallenge(t *testing.T) {
	client := newApp(t, nil)
	turnstile.Fake(client.Context(), turnstile.Challenge{
		Action: "test_action", Errors: []string{"test_error"}, Metadata: map[string]any{"foo": "bar"},
		CustomerData: "test_cdata", Hostname: "whois", SolvedAt: time.Unix(100, 0),
	})

	challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"})
	if err != nil {
		t.Fatal(err)
	}

	if challenge.Successful || challenge.Action != "test_action" || challenge.CustomerData != "test_cdata" || challenge.Hostname != "whois" ||
		len(challenge.Errors) != 1 || challenge.Errors[0] != "test_error" || !challenge.SolvedAt.Equal(time.Unix(100, 0)) {
		t.Fatalf("challenge = %+v", challenge)
	}
	if got, _ := challenge.MetadataValue("foo"); got != "bar" {
		t.Fatalf("metadata = %v", challenge.Metadata)
	}
}

func TestFakeStartsTheSequenceOver(t *testing.T) {
	client := newApp(t, nil)
	for range 3 {
		passing(client)
		if challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"}); err != nil || !challenge.Successful {
			t.Fatalf("challenge = %+v, err = %v", challenge, err)
		}
	}
}

func TestFakeDoesNotShareStateWithTheChallengeItReturns(t *testing.T) {
	client := newApp(t, nil)
	given := turnstile.Challenge{Successful: true, Metadata: map[string]any{"a": map[string]any{"b": 1}, "list": []any{1}}, Errors: []string{}}
	turnstile.Fake(client.Context(), given)
	given.Metadata["a"].(map[string]any)["b"] = 2

	challenge, _ := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"})
	if got, _ := challenge.MetadataValue("a.b"); got != 1 {
		t.Fatalf("the fake shares its metadata with the caller: %v", got)
	}
}

func TestFakeWorksInAnyEnvironment(t *testing.T) {
	client := newApp(t, realEnv)
	fake := httpclienttest.New(client).PreventStrayRequests()
	passing(client)

	if challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"}); err != nil || !challenge.Successful {
		t.Fatalf("challenge = %+v, err = %v", challenge, err)
	}
	fake.AssertNothingSent()
}

func TestDisabledTurnstileFakes(t *testing.T) {
	client := newApp(t, map[string]string{"TURNSTILE_ENV": "false", "APP_ENV": "production"})
	fake := httpclienttest.New(client).PreventStrayRequests()

	if challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"}); err != nil || !challenge.Successful {
		t.Fatalf("challenge = %+v, err = %v", challenge, err)
	}
	fake.AssertNothingSent()
}

func TestOtherEnvironmentsAreNotFaked(t *testing.T) {
	// B9: only "testing" and a disabled Turnstile fake; no other name does.
	for _, environment := range []string{"local", "staging", "not-production-nor-testing", "production"} {
		client := newApp(t, map[string]string{"TURNSTILE_ENV": environment, "TURNSTILE_SITE_KEY": "k", "TURNSTILE_SECRET_KEY": "s"})
		fake := siteverify(client, cloudflare(true))

		if _, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"}); err != nil {
			t.Fatal(err)
		}
		fake.AssertSentCount(1)
	}
}

func TestSettingAnEmptyEnvironmentFollowsTheApplication(t *testing.T) {
	// B9: an empty TURNSTILE_ENV is "not set", never a disabled Turnstile.
	client := newApp(t, map[string]string{"TURNSTILE_ENV": ""})
	if !turnstile.IsEnabled(client.Context()) {
		t.Fatal("an empty TURNSTILE_ENV disables Turnstile")
	}
}

func TestFakeIsSafeForParallelVerifications(t *testing.T) {
	client := newApp(t, nil)

	results := make(chan bool, 8)
	for range 8 {
		go func() {
			challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"})
			results <- err == nil && challenge.Successful
		}()
	}

	var passed int
	for range 8 {
		if <-results {
			passed++
		}
	}
	if passed != 1 {
		t.Fatalf("%d verifications passed, want exactly the first one", passed)
	}
}
