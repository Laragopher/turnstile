package turnstile_test

import (
	"net/http"
	"net/url"
	"testing"
	"testing/fstest"
	"time"

	"go.laravel.com/laraveltest"
	"go.laravel.com/web"

	"github.com/laragopher/turnstile"
)

// enabled turns the interstitial routes on.
func enabled(c *turnstile.Config) { c.Interstitial.Enabled = true }

// interstitialApp boots an application with the interstitial routes and no
// redirect following, so a test sees every Location.
func interstitialApp(t testing.TB, configure ...func(*turnstile.Config)) *laraveltest.Client {
	t.Helper()

	return newApp(t, nil, append([]func(*turnstile.Config){enabled}, configure...)...).WithoutRedirects()
}

const solved = "_turnstile.interstitial"

func TestInterstitialRoutesAreOffByDefault(t *testing.T) {
	newApp(t, nil).Get("/turnstile/interstitial").AssertNotFound()
}

func TestInterstitialRedirectsAVisitorWithoutAChallenge(t *testing.T) {
	client := interstitialApp(t)

	client.Get("/guarded").AssertRedirectToRoute("turnstile.interstitial")
}

func TestInterstitialAnswersJSONWithTheRedirectURL(t *testing.T) {
	client := interstitialApp(t)

	client.GetJSON("/guarded").AssertBadRequest().
		AssertJSONPath("success", false).
		AssertJSONPath("message", "Requires Turnstile Challenge.").
		AssertJSONPath("redirect_url", "http://example.com/turnstile/interstitial")
}

func TestInterstitialLetsAnAuthenticatedUserThroughOnlyWhenAsked(t *testing.T) {
	client := interstitialApp(t)
	acting := client.ActingAs(&user{ID: "1"})

	acting.Get("/guarded/skip").AssertOK().AssertSee("guarded")
	acting.Get("/guarded").AssertRedirectToRoute("turnstile.interstitial")
}

func TestInterstitialLetsARememberedChallengeThrough(t *testing.T) {
	future := time.Now().Add(time.Hour).Unix()
	past := time.Now().Add(-time.Hour).Unix()

	tests := map[string]struct {
		value any
		pass  bool
	}{
		"for the whole session": {true, true},
		"future expiry":         {future, true},
		"past expiry":           {past, false},
		"false":                 {false, false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			res := interstitialApp(t).WithSession(map[string]any{solved: test.value}).Get("/guarded")
			if test.pass {
				res.AssertOK().AssertSee("guarded")
			} else {
				res.AssertRedirectToRoute("turnstile.interstitial")
			}
		})
	}
}

func TestInterstitialPageShowsTheWidgetAndTheForm(t *testing.T) {
	client := interstitialApp(t)

	client.Get("/turnstile/interstitial").AssertOK().
		AssertSee("Checking for secure connection").
		AssertSee("Your browser will be automatically redirected").
		AssertSee(`<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" defer async></script>`).
		AssertSee(`class="cf-turnstile" data-sitekey="1x00000000000000000000AA" data-action="interstitial" data-callback="submitForm"`).
		AssertSee(`method="POST" action="http://example.com/turnstile/interstitial"`).
		AssertSee(`name="_token"`).
		AssertDontSee("The challenge is invalid")
}

func TestInterstitialPageRedirectsWhenTheChallengeIsRemembered(t *testing.T) {
	client := interstitialApp(t).WithSession(map[string]any{solved: true})
	client.Get("/turnstile/interstitial").AssertRedirect("/")

	future := time.Now().Add(time.Hour).Unix()
	interstitialApp(t).WithSession(map[string]any{solved: future}).Get("/turnstile/interstitial").AssertRedirect("/")
}

func TestInterstitialPageShowsWhenTheRememberedChallengeExpired(t *testing.T) {
	past := time.Now().Add(-time.Hour).Unix()

	interstitialApp(t).WithSession(map[string]any{solved: past}).Get("/turnstile/interstitial").AssertOK().AssertSee("Checking for secure connection")
}

func TestInterstitialAllowRemembersTheChallengeAndReturnsToTheIntendedURL(t *testing.T) {
	client := interstitialApp(t)

	client.Get("/guarded?page=2").AssertRedirectToRoute("turnstile.interstitial")
	client.Post("/turnstile/interstitial", tokenForm("token")).
		AssertStatus(http.StatusSeeOther).AssertRedirectContains("/guarded?page=2").AssertSessionHas(solved, true)

	client.Get("/guarded").AssertOK().AssertSee("guarded")
}

func TestInterstitialAllowReturnsToTheRootWithoutAnIntendedURL(t *testing.T) {
	interstitialApp(t).Post("/turnstile/interstitial", tokenForm("token")).AssertStatus(http.StatusSeeOther).AssertRedirect("/")
}

func TestInterstitialAllowRemembersTheChallengeForTheDuration(t *testing.T) {
	client := interstitialApp(t, func(c *turnstile.Config) { c.Interstitial.Duration = 10 * time.Minute })

	client.Post("/turnstile/interstitial", tokenForm("token")).AssertStatus(http.StatusSeeOther).
		AssertSessionHas(solved, client.Now().Add(10*time.Minute).Unix())

	client.Travel(9 * time.Minute).Get("/guarded").AssertOK()
	client.Travel(2 * time.Minute).Get("/guarded").AssertRedirectToRoute("turnstile.interstitial")
}

func TestInterstitialAllowRejectsAFailedToken(t *testing.T) {
	client := interstitialApp(t)
	fakeChallenge(client, turnstile.Challenge{Successful: false})

	client.From("/turnstile/interstitial").Post("/turnstile/interstitial", tokenForm("token")).AssertRedirectBackWithErrors("cf-turnstile-response").
		AssertSessionMissing(solved)
}

func TestInterstitialAllowRejectsAMissingToken(t *testing.T) {
	client := interstitialApp(t)

	client.From("/turnstile/interstitial").Post("/turnstile/interstitial", url.Values{}).AssertRedirectBackWithErrors("cf-turnstile-response").AssertSessionMissing(solved)
}

func TestInterstitialPageShowsTheErrorAfterAFailedToken(t *testing.T) {
	client := newApp(t, nil, enabled)
	fakeChallenge(client, turnstile.Challenge{Successful: false})

	client.From("/turnstile/interstitial").Post("/turnstile/interstitial", tokenForm("token")).
		AssertOK().AssertSee("The challenge is invalid. Try again or refresh the page.")
}

func TestInterstitialAllowSkipsTheCheckWhenAlreadyRemembered(t *testing.T) {
	client := interstitialApp(t).WithSession(map[string]any{solved: true})

	client.Post("/turnstile/interstitial", url.Values{}).AssertRedirect("/")
}

func TestInterstitialAllowChecksTheTokenWhenTheRememberedChallengeExpired(t *testing.T) {
	past := time.Now().Add(-time.Hour).Unix()
	client := interstitialApp(t).WithSession(map[string]any{solved: past})
	fakeChallenge(client, turnstile.Challenge{Successful: false})

	client.Post("/turnstile/interstitial", tokenForm("token")).AssertFound().AssertInvalid("cf-turnstile-response")
}

func TestInterstitialUsesTheConfiguredKeysAndNames(t *testing.T) {
	client := interstitialApp(t, func(c *turnstile.Config) {
		c.Key = "captcha"
		c.Interstitial.Path, c.Interstitial.Route, c.Interstitial.SessionKey = "verify/human/", "human.verify", "human"
	})

	client.Get("/guarded").AssertRedirectToRoute("human.verify")
	client.Get("/verify/human").AssertOK().AssertSee(`action="http://example.com/verify/human"`)
	client.Post("/verify/human", url.Values{"captcha": {"token"}}).AssertStatus(http.StatusSeeOther).AssertSessionHas("human", true)
	client.Get("/guarded").AssertOK()
}

func TestInterstitialRoutesRunTheConfiguredMiddleware(t *testing.T) {
	teapot := web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		return web.Text("tea").WithStatus(http.StatusTeapot)
	})
	client := interstitialApp(t, func(c *turnstile.Config) { c.Interstitial.Middleware = []web.Middleware{teapot} })

	client.Get("/turnstile/interstitial").AssertStatus(http.StatusTeapot)
	client.Post("/turnstile/interstitial", tokenForm("token")).AssertStatus(http.StatusTeapot)
}

func TestInterstitialViewCanBeOverriddenByTheApplication(t *testing.T) {
	opts := options(enabled)
	opts.Views = fstest.MapFS{"vendor/turnstile/interstitial.html": {Data: []byte(`custom {{.Route}} {{.Key}}`)}}
	client := laraveltest.New(t, opts, laraveltest.Env(noEnv))

	client.Get("/turnstile/interstitial").AssertOK().AssertSee("custom turnstile.interstitial cf-turnstile-response")
}

func TestInterstitialWorksWhenTurnstileIsDisabled(t *testing.T) {
	client := newApp(t, map[string]string{"TURNSTILE_ENV": "false"}, enabled).WithoutRedirects()

	client.Get("/turnstile/interstitial").AssertOK().AssertDontSee("cf-turnstile")
	client.Post("/turnstile/interstitial", url.Values{}).AssertStatus(http.StatusSeeOther).AssertSessionHas(solved, true)
}

func TestInterstitialMiddlewareFailsWhenTheRoutesAreNotEnabled(t *testing.T) {
	client := newApp(t, nil).WithoutRedirects()

	client.GetJSON("/guarded").AssertInternalServerError()
	client.Get("/guarded").AssertInternalServerError()
}
