package turnstile_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/laraveltest"

	"github.com/laragopher/metatesting"
	"github.com/laragopher/turnstile"
)

// emulatorEnv turns the emulator on outside the testing environment.
var emulatorEnv = map[string]string{"TURNSTILE_ENV": "staging", "TURNSTILE_EMULATOR": "true"}

// issue returns an emulated token with the outcome.
func issue(t testing.TB, client *laraveltest.Client, outcome turnstile.EmulatorOutcome) string {
	t.Helper()
	token, err := turnstile.EmulatorToken(client.Context(), outcome, "login", "data", "example.test")
	if err != nil {
		t.Fatal(err)
	}

	return token
}

// verifyToken verifies a token and fails the test on an error.
func verifyToken(t testing.TB, client *laraveltest.Client, token string) *turnstile.Challenge {
	t.Helper()
	challenge, err := turnstile.Verify(client.Context(), turnstile.Request{Token: token})
	if err != nil {
		t.Fatal(err)
	}

	return challenge
}

// assertFailed checks that the challenge failed with exactly the code.
func assertFailed(t testing.TB, challenge *turnstile.Challenge, code string) {
	t.Helper()
	if challenge.Successful || !slices.Equal(challenge.Errors, []string{code}) {
		t.Fatalf("challenge = %+v, want only the error %s", challenge, code)
	}
}

func TestEmulatorVerifiesAPassingToken(t *testing.T) {
	client := newApp(t, emulatorEnv)

	for _, outcome := range []turnstile.EmulatorOutcome{turnstile.EmulatorPass, turnstile.EmulatorInteractive} {
		got := verifyToken(t, client, issue(t, client, outcome))
		if !got.Successful || got.Hostname != "example.test" || got.Action != "login" || got.CustomerData != "data" || len(got.Errors) != 0 || got.SolvedAt.IsZero() {
			t.Errorf("%s: challenge = %+v", outcome, got)
		}
		if emulated, _ := got.MetadataValue("emulated"); emulated != true {
			t.Errorf("%s: metadata = %v", outcome, got.Metadata)
		}
	}
}

func TestEmulatorFailsATokenByOutcome(t *testing.T) {
	client := newApp(t, emulatorEnv)

	assertFailed(t, verifyToken(t, client, issue(t, client, turnstile.EmulatorFail)), "invalid-input-response")
	assertFailed(t, verifyToken(t, client, issue(t, client, turnstile.EmulatorSpent)), "timeout-or-duplicate")
	assertFailed(t, verifyToken(t, client, issue(t, client, turnstile.EmulatorBlock)), "invalid-input-response")
}

func TestEmulatorTokenIsSingleUse(t *testing.T) {
	client := newApp(t, emulatorEnv)
	token := issue(t, client, turnstile.EmulatorPass)

	if !verifyToken(t, client, token).Successful {
		t.Fatal("the first verification failed")
	}
	assertFailed(t, verifyToken(t, client, token), "timeout-or-duplicate")
}

func TestEmulatorTokenExpires(t *testing.T) {
	client := newApp(t, emulatorEnv)
	token := issue(t, client, turnstile.EmulatorPass)
	client.Travel(5*time.Minute + 2*time.Second)

	assertFailed(t, verifyToken(t, client, token), "timeout-or-duplicate")
}

func TestEmulatorRefusesOtherTokens(t *testing.T) {
	client := newApp(t, emulatorEnv)
	foreign, err := crypt.EncryptString(client.Context(), `{"other":"payload"}`)
	if err != nil {
		t.Fatal(err)
	}

	assertFailed(t, verifyToken(t, client, ""), "missing-input-response")
	for _, token := range []string{"XXXX.token", "EMU.garbage", "EMU." + foreign} {
		assertFailed(t, verifyToken(t, client, token), "invalid-input-response")
	}
}

func TestFakeBeatsTheEmulator(t *testing.T) {
	client := newApp(t, emulatorEnv)
	fakeChallenge(client, turnstile.Challenge{Successful: true, Action: "faked"})

	if got := verifyToken(t, client, "not-a-token"); got.Action != "faked" {
		t.Fatalf("challenge = %+v", got)
	}
}

func TestEmulatorBeatsTheTestingEnvironment(t *testing.T) {
	client := newApp(t, map[string]string{"TURNSTILE_EMULATOR": "true"})

	assertFailed(t, verifyToken(t, client, "not-a-token"), "invalid-input-response")
}

func TestDisabledBeatsTheEmulator(t *testing.T) {
	client := newApp(t, map[string]string{"TURNSTILE_ENV": "false", "TURNSTILE_EMULATOR": "true"})

	if !verifyToken(t, client, "not-a-token").Successful {
		t.Fatal("a disabled Turnstile must pass")
	}
	client.Get("/turnstile-emulator/api.js").AssertNotFound()
}

func TestEmulatorSettingsAbortStartup(t *testing.T) {
	keys := map[string]string{"TURNSTILE_SITE_KEY": "k", "TURNSTILE_SECRET_KEY": "s", "TURNSTILE_EMULATOR": "true"}
	tests := map[string]struct {
		name, value, want string
	}{
		"production":      {"TURNSTILE_ENV", "production", "must be disabled on production"},
		"unknown outcome": {"TURNSTILE_EMULATOR_OUTCOME", "win", "TURNSTILE_EMULATOR_OUTCOME"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{test.name: test.value}
			for key, value := range keys {
				env[key] = value
			}
			err := metatesting.Start(t, env, turnstile.New())
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want one with %q", err, test.want)
			}
		})
	}
}

func TestEmulatorRoutesAreOffByDefault(t *testing.T) {
	client := newApp(t, nil)

	client.Get("/turnstile-emulator/api.js").AssertNotFound()
	client.PostJSON("/turnstile-emulator/token", map[string]string{}).AssertNotFound()
}

func TestEmulatorServesTheScriptWithItsSettings(t *testing.T) {
	client := newApp(t, map[string]string{"TURNSTILE_ENV": "staging", "TURNSTILE_EMULATOR": "true", "TURNSTILE_EMULATOR_OUTCOME": "block"})

	res := client.Get("/turnstile-emulator/api.js").AssertOK().AssertHeader("Content-Type", "application/javascript; charset=utf-8")
	want := `window.TurnstileEmulatorConfig = {"outcome":"block","tokenUrl":"http://example.com/turnstile-emulator/token"};` + "\n"
	if body := res.Body; !strings.HasPrefix(body, want) || !strings.Contains(body, "window.turnstile = {") {
		t.Fatalf("body starts with %.200s", body)
	}
}

func TestEmulatorIssuesATokenTheMiddlewareAccepts(t *testing.T) {
	client := newApp(t, emulatorEnv)
	answer := client.PostJSON("/turnstile-emulator/token", map[string]string{
		"sitekey": "abc", "action": "login", "cdata": "x", "outcome": "pass",
	}).AssertOK().JSON[struct {
		Token string `json:"token"`
	}]()

	client.Post("/check/action", tokenForm(answer.Token)).AssertOK().AssertSee("passed with challenge example.com")
	client.PostJSON("/check/action", map[string]string{"cf-turnstile-response": answer.Token}).AssertStatus(http.StatusUnprocessableEntity)
}

func TestEmulatorTokenRouteValidatesItsInput(t *testing.T) {
	client := newApp(t, emulatorEnv)
	// An empty action and customer data are what a widget without them sends.
	client.PostJSON("/turnstile-emulator/token", map[string]string{"sitekey": "a", "action": "", "cdata": "", "outcome": "pass"}).AssertOK()

	for name, body := range map[string]map[string]string{
		"block":         {"sitekey": "a", "outcome": "block"},
		"no site key":   {"outcome": "pass"},
		"no outcome":    {"sitekey": "a"},
		"bad action":    {"sitekey": "a", "outcome": "pass", "action": "bad action!"},
		"long action":   {"sitekey": "a", "outcome": "pass", "action": strings.Repeat("a", 33)},
		"long customer": {"sitekey": "a", "outcome": "pass", "cdata": strings.Repeat("a", 256)},
	} {
		if got := client.PostJSON("/turnstile-emulator/token", body); got.Status != http.StatusUnprocessableEntity {
			t.Errorf("%s: status = %d", name, got.Status)
		}
	}
}

func TestScriptLoadsTheEmulator(t *testing.T) {
	// The preconnect link points to Cloudflare, so the emulator leaves it out.
	got := render(t, `{{turnstileScript "explicit" true "preconnect" true}}`, emulatorEnv)

	if want := `<script src="http://localhost/turnstile-emulator/api.js?render=explicit" defer async></script>`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}
