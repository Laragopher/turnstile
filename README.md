# Turnstile

[![Tests](https://github.com/Laragopher/turnstile/actions/workflows/tests.yml/badge.svg?branch=0.x)](https://github.com/Laragopher/turnstile/actions/workflows/tests.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/laragopher/turnstile.svg)](https://pkg.go.dev/github.com/laragopher/turnstile)
[![Go Version](https://img.shields.io/github/go-mod/go-version/Laragopher/turnstile)](go.mod)
[![License](https://img.shields.io/github/license/Laragopher/turnstile)](LICENSE.md)

Cloudflare Turnstile for Laravel Go: siteverify client, validation rule, middleware, widget, emulator and test fake.

```go
import "github.com/laragopher/turnstile"

route.Post("/login", login).Middleware(turnstile.Middleware{})
```

```html
{{turnstileScript}}
<form method="POST" action="/login">
	{{csrfField}}
	{{turnstileWidget}}
	<button>Log in</button>
</form>
```

## Requirements

* Go 1.27 or later
* Laravel Go (`go.laravel.com`) v0.7.0

## Installation

Fire up Go and require it into your project:

```shell
go get github.com/laragopher/turnstile
```

Then list the package in your application options:

```go
import (
	laravel "go.laravel.com"

	"github.com/laragopher/turnstile"
)

app, err := laravel.New(laravel.Options{
	Packages: []laravel.Package{turnstile.New()},
})
```

Every function of the package needs a context that carries the application: a `*web.Request`, or the context a job, listener or command receives. Set the keys of your Cloudflare site in your environment:

```dotenv
TURNSTILE_SITE_KEY=0x4AAAAAAA...
TURNSTILE_SECRET_KEY=0x4AAAAAAA...
```

Outside production you can leave both empty: the package uses the [Cloudflare test keys](https://developers.cloudflare.com/turnstile/troubleshooting/testing/) that always pass. In production, an empty site key or secret key stops the application from starting.

## Showing the widget

The package adds two template functions to every view. Both render nothing when Turnstile is [disabled](#environments).

```html
{{turnstileScript}}
{{turnstileWidget}}
```

Each one takes name and value pairs. `turnstileScript` understands `"explicit"` (`true` adds `render=explicit`), `"onload"` (a callback name), `"async"` and `"defer"` (`true` by default; pass `false` to remove them), `"preconnect"` (`true` adds the preconnect link) and `"meta"` (`true`, or a name, adds a meta tag with the site key). Any other pair is an attribute of the `<script>` tag:

```html
{{turnstileScript "explicit" true "onload" "renderWidgets" "preconnect" true "meta" true "nonce" "abc"}}
```

`turnstileWidget` understands `"site-key"` and `"class"`. Any other pair is an attribute of the `<div>`:

```html
{{turnstileWidget "class" "mt-4" "data-theme" "dark" "data-action" "login"}}
```

`"site-key"` takes a real site key, or one of the test key names (`visible-passing`, `visible-blocks`, `invisible-passing`, `invisible-blocks`, `force-interaction`, in any case, with dashes, underscores or none) outside production. It is the configured site key when omitted. Attribute names must be plain HTML attribute names, or the view fails to render.

## Validating the token

### Middleware

`turnstile.Middleware` verifies the token of the request before the handler. When the token is missing or the challenge fails, it answers with a validation error on the field: a redirect back with the error for a form, and a `422` for JSON. The message is `The cf-turnstile-response field must be a valid Turnstile challenge.`

```go
route.Post("/login", login).Middleware(turnstile.Middleware{})
```

| Field               | Default      | Description                                                                                             |
|---------------------|--------------|---------------------------------------------------------------------------------------------------------|
| `Input`             | `Config.Key` | Name of the form or JSON field that carries the token.                                                  |
| `SkipAuthenticated` | `false`      | Lets an authenticated user through without a challenge. The route needs an authentication guard.        |
| `Action`            | `""`         | When set, the challenge must have been rendered with exactly this action.                               |
| `AcceptFailed`      | `false`      | Lets the request through even when the token is missing or failed. Check the result with `ChallengeOf`. |

An authenticated user is challenged like anybody else unless you set `SkipAuthenticated`.

### Rule

`turnstile.Valid(r)` is a validation rule. It is implicit, so an empty token fails. Build it in a form's `Rules` method with the request, which gives it the visitor's address:

```go
type Login struct {
	Email string `json:"email"`
	Token string `json:"cf-turnstile-response"`
}

func (f *Login) Rules(r *web.Request) (validation.Rules, error) {
	return validation.For(f,
		rule.Field(&f.Email, rule.Required, rule.Email),
		rule.Field(&f.Token, turnstile.Valid(r)),
	), nil
}
```

The rule has `SkipAuthenticated()`, `AcceptFailed()` and `Message(text)`, each returning a copy. With `AcceptFailed()` a non-empty token passes even when its challenge failed, but an empty one still fails. The request may be `nil`, which sends no address and keeps no challenge.

### Reading the challenge

The middleware and the rule keep the challenge of the request. Read it in the handler with `ChallengeOf`:

```go
challenge, ok := turnstile.ChallengeOf(r)
if ok && challenge.IsAction("login") && challenge.IsCustomerData("order-*") {
	// ...
}
```

The middleware creates the place where the challenge is kept. For a route that only uses the rule, add `turnstile.Capture` before it: `route.Post("/login", login).Middleware(turnstile.Capture)`.

### The challenge

`Verify` checks a token without the middleware or the rule, and returns a `*Challenge`:

```go
challenge, err := turnstile.Verify(ctx, turnstile.Request{Token: token, IP: r.IP()})
```

Empty fields of the `Request` are not sent. The `Challenge` holds `Successful`, `Hostname`, `Action`, `CustomerData`, `Metadata`, `Errors` and `SolvedAt`, and these helpers:

| Method                        | Description                                                                                             |
|-------------------------------|---------------------------------------------------------------------------------------------------------|
| `IsFrontendError()`           | The token or the secret key was missing or invalid, or the token expired or was already used (`timeout-or-duplicate`). |
| `IsBackendError()`            | The request was bad (`bad-request`).                                                                    |
| `IsServerError()`             | Cloudflare failed (`internal-error`).                                                                   |
| `HasError(codes...)`          | Any of the codes was returned. It is `false` with no codes.                                             |
| `MetadataValue("a.b")`        | The metadata at a dot path, and whether it exists.                                                      |
| `IsAction(action)`            | The action is exactly `action`.                                                                         |
| `IsCustomerData(patterns...)` | The customer data matches a pattern, where `*` matches any characters.                                  |

A token that Cloudflare refuses is not an error: `Successful` is `false`. That includes a token that expired or was already used (`timeout-or-duplicate`), so the rule and the middleware fail validation on the token field, like a missing or invalid token, and a visitor never sees a server error for it. A backend or server error (`bad-request`, `internal-error`) returns an `*InvalidChallengeError`, which matches `turnstile.ErrInvalidChallenge` with `errors.Is` and holds the `Challenge`. The rule and the middleware return that error as it is, so the application answers with a server error. A failed HTTP call returns the framework error (`*httpclient.StatusError` or `*httpclient.ConnectionError`), wrapped.

Every error type of the package implements the `turnstile.Error` interface, so an application can filter them all with `errors.As`:

```go
var tsErr turnstile.Error
if errors.As(err, &tsErr) {
	// an error of the Turnstile package, such as *turnstile.InvalidChallengeError
}
```

The framework errors that `Verify` wraps do not implement it.

## Interstitial

The interstitial asks a visitor for a challenge once, and remembers it in the session. It is off by default. Turn it on, and put the `turnstile.Interstitial` middleware on the routes to protect:

```go
turnstile.New(func(c *turnstile.Config) {
	c.Interstitial.Enabled = true
	c.Interstitial.Duration = 30 * time.Minute
})

route.Get("/dashboard", dashboard).Middleware(turnstile.Interstitial{})
```

A visitor without a solved challenge is redirected to the page at `/turnstile/interstitial`, and sent back to the URL they asked for once the challenge is solved. A request that expects JSON gets a `400` instead:

```json
{"success": false, "message": "Requires Turnstile Challenge.", "redirect_url": "https://example.com/turnstile/interstitial"}
```

`Interstitial{SkipAuthenticated: true}` lets authenticated users through. To change the page, publish its view with `laravel vendor:publish turnstile interstitial`, or put your own at `resources/views/vendor/turnstile/interstitial.html`. The view receives `.Route` (the name of the page route) and `.Key` (the field name).

## Environments

The environment decides what the package does, and is the application's environment unless you change it with `TURNSTILE_ENV` or `Config.Environment`:

| Environment    | Behavior                                                                                                                            |
|----------------|-------------------------------------------------------------------------------------------------------------------------------------|
| `production`   | Uses your keys as they are. They are required.                                                                                      |
| `testing`      | Does not call Cloudflare: see [Testing](#testing).                                                                                  |
| any other name | Calls Cloudflare. An empty key, or a test key name, gives the Cloudflare test key.                                                  |
| `false`        | Turnstile is disabled: the rule and the middleware pass, the template functions render nothing, and `Verify` answers like the fake. |

Outside production, `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET_KEY` may also be a test key name: `VisiblePassing`, `VisibleBlocks`, `InvisiblePassing`, `InvisibleBlocks` or `ForceInteraction` for the site key, and `Passing`, `Fails` or `Spent` for the secret key. The Cloudflare keys are the constants `turnstile.SiteKeyVisiblePassing`, `turnstile.SecretKeyFails` and so on. `turnstile.SiteKeyOf(ctx)` and `turnstile.SecretKeyOf(ctx)` return the keys in use.

## Testing

In the `testing` environment, which `laraveltest` uses, `Verify` never calls Cloudflare. The first call passes, and every later call fails like a spent token, with `timeout-or-duplicate`. Change the first answer with `Fake`, which also starts the sequence over:

```go
turnstile.Fake(client.Context(), turnstile.Challenge{Successful: true, Action: "login"})
client.Post("/login", url.Values{"cf-turnstile-response": {"token"}}).AssertRedirect("/")

turnstile.Fake(client.Context(), turnstile.Challenge{Errors: []string{"invalid-input-response"}})
client.Post("/login", form).AssertInvalid("cf-turnstile-response")
```

`Fake` works in any environment. To test the call to Cloudflare itself, set `TURNSTILE_ENV=local` and answer with `httpclienttest`:

```go
httpclienttest.New(client).
	Respond("challenges.cloudflare.com/turnstile/v0/siteverify", httpclienttest.JSON(map[string]any{"success": true}))
```

## Emulator

The emulator replaces Cloudflare with your own application: it serves its own widget script and verifies its tokens locally. Your staging application can run every Turnstile result without contacting Cloudflare, and a browser test can pass or fail a challenge on demand. Turn it on with an environment variable, or with `Config.Emulator.Enabled`:

```dotenv
TURNSTILE_EMULATOR=true
```

`{{turnstileScript}}` then loads `/turnstile-emulator/api.js`, so your views and the [interstitial](#interstitial) need no change. The script draws a widget labelled "Turnstile Emulator" and has the same `window.turnstile` API, with implicit and explicit rendering. A Cloudflare script URL written by hand in a view is not replaced.

> [!WARNING]
>
> Anybody can pass the emulator, so it is no protection. The application does not start when the emulator is on and the [environment](#environments) is `production`. If your staging application uses `APP_ENV=production`, set `TURNSTILE_ENV=staging`.

The tokens are encrypted with `APP_KEY`, last five minutes, and work once. The default cache remembers the used ones, so several processes need a shared cache. The emulator also replaces the automatic fake of the `testing` environment, but [`Fake`](#testing) still wins over it, and a disabled Turnstile turns it off.

### Outcomes

| Outcome       | Widget                                          | Verification                         |
|---------------|-------------------------------------------------|--------------------------------------|
| `pass`        | Solves itself.                                  | Succeeds.                            |
| `interactive` | Shows a checkbox to click, then solves.         | Succeeds.                            |
| `block`       | Fails with code `600010`, and gives no token.   | Not applicable.                      |
| `fail`        | Solves itself.                                  | Fails with `invalid-input-response`. |
| `spent`       | Solves itself.                                  | Fails with `timeout-or-duplicate`.   |

The first of these that is set decides the outcome:

1. The JavaScript API, for one widget. Give its id, element or selector, or nothing for the first widget:

   ```js
   turnstile.emulator.solve();
   turnstile.emulator.block(undefined, '600010');
   turnstile.emulator.expire();
   turnstile.emulator.state();   // 'idle', 'pending', 'interactive', 'solved', 'expired' or 'error'
   turnstile.emulator.widgets(); // [{ id, state, token }]
   ```

2. The `turnstile-emulator` cookie. Visit any page that loads the script with `?turnstile-emulator=fail`, or call `turnstile.emulator.outcome('fail')`. An empty query value or `outcome(null)` clears it.
3. The test site keys: `VisibleBlocks` and `InvisibleBlocks` block, and `ForceInteraction` is interactive.
4. `TURNSTILE_EMULATOR_OUTCOME` or `Config.Emulator.Outcome`, `pass` by default.

### Browser tests

The element of the widget has its state in `data-turnstile-emulator-state`, so a test can wait for it. For example, with Playwright:

```js
await page.goto('/login?turnstile-emulator=pass');
await page.waitForSelector('[data-turnstile-emulator-state="solved"]');
await page.click('button[type="submit"]');
```

A Go test that needs a token without a browser issues it with `EmulatorToken`:

```go
token, err := turnstile.EmulatorToken(client.Context(), turnstile.EmulatorPass, "login", "", "localhost")
```

## Configuration

This package works out of the box, but you may want to change a setting. `turnstile.New()` takes functions that change the package defaults:

```go
turnstile.New(func(c *turnstile.Config) {
	c.Key = "captcha"
})
```

The settings flow in one direction: the package defaults, then the environment, then the functions given to `turnstile.New()`, so the application's code has the last word. The environment is read only for the settings that change between production and a developer's machine.

| Field                     | Source                 | Default                              | Description                                                                             |
|---------------------------|------------------------|--------------------------------------|-----------------------------------------------------------------------------------------|
| `Environment`             | `TURNSTILE_ENV`        | `""` (the application's environment) | Environment name. `false` or `off` sets `Disabled`.                                     |
| `Disabled`                | `TURNSTILE_ENV=false`  | `false`                              | Turns every check off.                                                                  |
| `SiteKey`                 | `TURNSTILE_SITE_KEY`   | `""`                                 | Public key of the widget. Required in production.                                       |
| `SecretKey`               | `TURNSTILE_SECRET_KEY` | `""`                                 | Private key sent to Cloudflare. Required in production.                                 |
| `TestingSiteKey`          | code                   | `SiteKeyVisiblePassing`              | Site key used outside production when `SiteKey` is empty.                               |
| `TestingSecretKey`        | code                   | `SecretKeyPassing`                   | Secret key used outside production when `SecretKey` is empty.                           |
| `Key`                     | code                   | `cf-turnstile-response`              | Name of the form or JSON field that carries the token.                                  |
| `Endpoint`                | code                   | the Cloudflare siteverify URL        | Where `Verify` posts.                                                                   |
| `HTTP`                    | code                   | `nil`                                | `func(*httpclient.Client) *httpclient.Client` to set a timeout, a proxy or a transport. |
| `Interstitial.Enabled`    | code                   | `false`                              | Mounts the interstitial routes.                                                         |
| `Interstitial.Path`       | code                   | `/turnstile/interstitial`            | URL path of the page.                                                                   |
| `Interstitial.Route`      | code                   | `turnstile.interstitial`             | Name of the page route.                                                                 |
| `Interstitial.SessionKey` | code                   | `_turnstile.interstitial`            | Session key that remembers the solved challenge.                                        |
| `Interstitial.Duration`   | code                   | `0` (the whole session)              | How long a solved challenge is remembered.                                              |
| `Interstitial.Middleware` | code                   | none                                 | Middleware that runs first on the page routes, like a guest-only one.                   |
| `Emulator.Enabled`        | `TURNSTILE_EMULATOR`   | `false`                              | Turns the [emulator](#emulator) on. Refused in production.                              |
| `Emulator.Outcome`        | `TURNSTILE_EMULATOR_OUTCOME` | `EmulatorPass`                 | Outcome of the emulator when nothing else sets one.                                     |

Read the resolved settings with `turnstile.From(ctx)`. They live in the application, so applications started side by side in the same process never share them.

## Differences from the PHP package

This port follows Laravel Go idioms where they diverge from PHP Laravel.

### Dropped

| PHP feature | Why |
|-------------|-----|
| Livewire trait `InteractsWithTurnstile` and Filament `TurnstileWidget` | They need Livewire and Filament, which Laravel Go does not have. |
| Precognitive handling and `onPrecognitive()` | The PHP method never existed. The middleware verifies the token on live checks too, which spends it, so do not use it on a `Precognitive()` route. |
| Named guards: `auth('admin')`, `auth=a,b` | A Laravel Go route has one authentication guard. One option, `SkipAuthenticated`, replaces them. |
| `TurnstileRequest` form request, and its `challenge()`, `metadata()`, `isAction()`, `isCustomerData()` helpers | Use a form with `Valid(r)` and read `ChallengeOf(r)`. |
| The `turnstile` and `turnstile.interstitial` middleware aliases and the `turnstile:input,guards,action,failed` parameter strings | Middleware are typed values with fields. |
| Facade, `Macroable`, `Enums::collect()` | Use the package functions, and `errors.Is(err, ErrInvalidChallenge)`. |
| `Turnstile::rule()`, `rules()`, `key()`, `isEnabled()`, `isDisabled()` helpers | Use `Config.Key`, `Valid(r)` and `IsEnabled(ctx)`. |
| `isNotAction()`, `isNotCustomerData()`, `missingError()`, `strOfCustomerData()` | Use `!` on the matching method. |
| Magic properties `success`, `failed`, `cdata`, `solved_at` | Use the fields. |
| `Stringable` tokens | A token is a `string`. |
| HTTP/3 and the Guzzle `client` options | Go negotiates HTTP/2 by itself. Use `Config.HTTP` for timeouts, proxies and transports. |
| Translations (`lang/es`) and publishing of the config and the translations | English only. The view can still be published. |
| Blade components `<x-turnstile::script>` and `<x-turnstile::widget>` | Replaced by `{{turnstileScript}}` and `{{turnstileWidget}}`. |
| `skills/` | It has no Turnstile content. |

### Fixed bugs

Each fix has a test. Upstream PRs on Laragear/Turnstile: [#13](https://github.com/Laragear/Turnstile/pull/13) (`error-codes` and the duplicate code), [#14](https://github.com/Laragear/Turnstile/pull/14) (duplicate token as validation failure, `TurnstileException`), [#15](https://github.com/Laragear/Turnstile/pull/15) (middleware guards), [#16](https://github.com/Laragear/Turnstile/pull/16) (`ForceInteraction`, widget site key, strict environment), [#17](https://github.com/Laragear/Turnstile/pull/17) (Livewire), [#18](https://github.com/Laragear/Turnstile/pull/18) (interstitial message), [#19](https://github.com/Laragear/Turnstile/pull/19) (docs).

| Bug in the PHP package | What this package does |
|------------------------|------------------------|
| Cloudflare answers errors in `error-codes`, but PHP reads `errors`, so `Errors` was always empty and `InvalidChallengeException` was unreachable. | Reads `error-codes`. |
| PHP checks the code `timeout-or-duplicated`, but Cloudflare sends `timeout-or-duplicate`, so a duplicate token never matched. | Checks `timeout-or-duplicate`: `IsFrontendError` is true and the challenge fails validation (see "Other changes"). |
| `TURNSTILE_SITE_KEY=ForceInteraction` rendered the literal text, since only four names were matched. | `ForceInteraction` gives its test key. |
| The guard `a&b` of the middleware could never match, and a plain `turnstile` middleware let any authenticated user skip the challenge, since an empty guard means the default guard. | No bypass unless `SkipAuthenticated` is set. |
| The widget `site-key` attribute ignored a real key, and rendered a test key in production. | A real key is rendered as given, and test key names only work outside production. |
| `shouldFake()` compared the environment loosely, so an empty environment faked while the checks stayed enabled. | An empty `TURNSTILE_ENV` is "not set". Only `testing`, a disabled Turnstile and `Fake` fake. |
| The interstitial middleware read the session timestamp without a cast. | The timestamp is read as an integer. |

The Livewire null token bug disappears with the dropped feature.

### Other changes

* A duplicate or expired token (`timeout-or-duplicate`) is a failed challenge, so the rule and the middleware fail validation on the token field (a 422, or a redirect back with the error) instead of a server error. User decision 2026-12-10, also made in the PHP package ([Laragear/Turnstile#14](https://github.com/Laragear/Turnstile/pull/14)). `bad-request` and `internal-error` still return an `*InvalidChallengeError`.
* `turnstile.Error` is the interface that every error type of the package implements, replacing PHP's `Contracts\TurnstileException` marker. The PHP counterpart is `Laragear\Turnstile\Contracts\TurnstileException`.
* The challenge of the request is kept in a holder that `Middleware` or `Capture` places in the request context, and read with `ChallengeOf(r)`, instead of the service container.
* The interstitial routes are opt-in (`Interstitial.Enabled`), and the page is a compact view with a small inline stylesheet, in English. The PHP package mounts them when the application calls `InterstitialController::register()`.
* The validation message follows the Laravel Go wording: `The :attribute field must be a valid Turnstile challenge.` The PHP text was `The Cloudflare Turnstile challenge is invalid, absent, or has failed.`
* In production, an empty site key or secret key stops the application from starting. PHP sent an empty secret.
* `TURNSTILE_ENV` accepts a name or `false`, `off`, `no` or `0`; any other value, like `true`, stops the application from starting.
* The faked hostname is the host of `APP_URL`, or `localhost`. PHP fell back to the machine name.
* `Fake` takes the whole `Challenge` instead of an array, and starts the duplicate sequence over each time.
* `Verify` leaves empty fields out of the body, like PHP's `array_filter`, but keeps a token of `"0"`.
* `HasError()` with no arguments is `false` instead of an exception.
* The emulator uses the script of the PHP package as it is, whose tests live [there](https://github.com/Laragear/Turnstile). `EmulatorToken` replaces `Emulator::issue()`, an unknown default outcome stops the application from starting, and a `block` token fails instead of passing.
* The duration of the interstitial is a `time.Duration`. `true` (forever) is zero.

## Security

If you discover any security-related issues, please report them privately through the security advisories of the repository instead of using the issue tracker.

# License

This specific package version is licensed under the terms of the [MIT License](LICENSE.md), at the time of publishing.

[Laravel](https://laravel.com) is a Trademark of [Taylor Otwell](https://github.com/TaylorOtwell/). Copyright © 2011–2026 Laravel LLC.
