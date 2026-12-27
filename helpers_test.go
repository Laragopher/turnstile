package turnstile_test

import (
	"maps"
	"net/url"
	"testing"
	"testing/fstest"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"github.com/laragopher/turnstile"
)

// noEnv blanks the variables the package reads, so a variable of the
// machine running the tests never changes a result.
var noEnv = map[string]string{"TURNSTILE_ENV": "", "TURNSTILE_SITE_KEY": "", "TURNSTILE_SECRET_KEY": "", "TURNSTILE_EMULATOR": "", "TURNSTILE_EMULATOR_OUTCOME": ""}

// realEnv makes the package call Cloudflare, which the tests answer with
// httpclienttest, because the testing environment fakes every verification.
var realEnv = map[string]string{"TURNSTILE_ENV": "local"}

// user is the authenticated user of the tests.
type user struct{ ID string }

func (u user) AuthIdentifier() string    { return u.ID }
func (u user) AuthPassword() string      { return "" }
func (u user) AuthRememberToken() string { return "" }

// loginForm is a form whose token is checked by the rule.
type loginForm struct {
	Token string `json:"cf-turnstile-response"`
}

// Rules builds the rule from the request, as an application does. The mode
// query parameter picks the rule variant.
func (f *loginForm) Rules(r *web.Request) (validation.Rules, error) {
	valid := turnstile.Valid(r)
	switch r.URL.Query().Get("mode") {
	case "skip":
		valid = valid.SkipAuthenticated()
	case "accept":
		valid = valid.AcceptFailed()
	}

	return validation.For(f, rule.Field(&f.Token, valid)), nil
}

// report answers what the handler can read of the challenge.
func report(r *web.Request) *web.Response {
	challenge, ok := turnstile.ChallengeOf(r)
	if !ok {
		return web.Text("passed without challenge")
	}
	if challenge.Successful {
		return web.Text("passed with challenge " + challenge.Hostname)
	}

	return web.Text("passed with failed challenge")
}

// options returns the application options of the tests: the package, one route
// per middleware variant, the form routes, the guarded routes and an app view
// that uses the template functions.
func options(configure ...func(*turnstile.Config)) laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{turnstile.New(configure...)},
		Views:    fstest.MapFS{"page.html": {Data: []byte(`{{turnstileScript "explicit" true}}|{{turnstileWidget}}`)}},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Post("/check", report).Middleware(turnstile.Middleware{})
			route.Post("/check/skip", report).Middleware(turnstile.Middleware{SkipAuthenticated: true})
			route.Post("/check/action", report).Middleware(turnstile.Middleware{Action: "login"})
			route.Post("/check/accept", report).Middleware(turnstile.Middleware{AcceptFailed: true})
			route.Post("/check/key", report).Middleware(turnstile.Middleware{Input: "token"})
			route.Post("/check/captured", report).Middleware(turnstile.Capture, turnstile.Middleware{})
			route.Post("/form", func(r *web.Request) *web.Response {
				if _, err := r.Validate[loginForm](); err != nil {
					return web.Fail(err)
				}

				return report(r)
			}).Middleware(turnstile.Capture)
			route.Get("/guarded", web.Handler(func(*web.Request) *web.Response { return web.Text("guarded") }).Through(turnstile.Interstitial{}))
			route.Get("/guarded/skip", web.Handler(func(*web.Request) *web.Response { return web.Text("guarded") }).Through(turnstile.Interstitial{SkipAuthenticated: true}))
			route.Get("/page", func(r *web.Request) *web.Response { return web.View("page", nil) })
		}},
	}
}

// newApp boots an application with the package and the test routes. The
// environment variables of the package are blank unless env sets them.
func newApp(t testing.TB, env map[string]string, configure ...func(*turnstile.Config)) *laraveltest.Client {
	t.Helper()
	vars := maps.Clone(noEnv)
	maps.Copy(vars, env)

	return laraveltest.New(t, options(configure...), laraveltest.Env(vars))
}

// fakeChallenge makes the next verification answer with challenge.
func fakeChallenge(client *laraveltest.Client, challenge turnstile.Challenge) {
	turnstile.Fake(client.Context(), challenge)
}

// passing makes the next verification pass.
func passing(client *laraveltest.Client) {
	fakeChallenge(client, turnstile.Challenge{Successful: true})
}

// siteverify installs the Cloudflare fake that answers every call with answer,
// and rejects any other request.
func siteverify(client *laraveltest.Client, answer httpclienttest.Answer) *httpclienttest.Fake {
	return httpclienttest.New(client).PreventStrayRequests().Respond("challenges.cloudflare.com/turnstile/v0/siteverify", answer)
}

// tokenForm is the form body that carries a token.
func tokenForm(token string) url.Values {
	return url.Values{"cf-turnstile-response": {token}}
}
