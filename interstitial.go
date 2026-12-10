package turnstile

import (
	"net/http"
	"slices"
	"strings"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/routing"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// intendedKey is the session key that holds the URL to return to once the
// interstitial challenge is solved.
const intendedKey = "_turnstile.intended"

// Interstitial is a middleware that sends a visitor who has not solved the
// interstitial challenge to the interstitial page, which needs
// [InterstitialConfig.Enabled]. A request that expects JSON gets a 400 answer
// with the URL of the page instead:
//
//	{"success": false, "message": "Requires Turnstile Challenge.", "redirect_url": "..."}
//
// The route needs a session.
type Interstitial struct {
	// SkipAuthenticated lets an authenticated user through. The route needs an
	// authentication guard. It is off by default.
	SkipAuthenticated bool
}

// Handle implements [web.Middleware].
func (m Interstitial) Handle(r *web.Request, next web.Next) *web.Response {
	if (m.SkipAuthenticated && auth.ID(r) != "") || challengeRemembered(r) {
		return next(r)
	}

	if r.ExpectsJSON() {
		location, err := urls.Route(r, From(r).Interstitial.Route)
		if err != nil {
			return web.Fail(err)
		}

		return web.JSON(map[string]any{
			"success": false, "message": "Requires Turnstile Challenge.", "redirect_url": location,
		}).WithStatus(http.StatusBadRequest)
	}

	r.Session().Put(intendedKey, r.FullURL())

	return web.RedirectRoute(From(r).Interstitial.Route)
}

// challengeRemembered reports whether the session holds a solved interstitial
// challenge: true for a challenge that lasts the whole session, or a future
// expiry in Unix seconds.
func challengeRemembered(r *web.Request) bool {
	key := From(r).Interstitial.SessionKey
	if forever, _ := r.Session().Value[bool](key); forever {
		return true
	}
	expiry, ok := r.Session().Value[int64](key)

	return ok && expiry > date.Now(r).Unix()
}

// registerInterstitial mounts the page and its submit route. Both skip to the
// intended URL when the challenge is already solved. The submit route verifies
// the token with [Middleware] before it remembers the challenge.
func registerInterstitial(route *routing.Router, cfg InterstitialConfig) {
	path := "/" + strings.Trim(cfg.Path, "/")
	skip := web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		if challengeRemembered(r) {
			return redirectIntended(r)
		}

		return next(r)
	})

	route.Get(path, showInterstitial).Name(cfg.Route).Middleware(slices.Concat(cfg.Middleware, []web.Middleware{skip})...)
	route.Post(path, allowInterstitial).Middleware(slices.Concat(cfg.Middleware, []web.Middleware{skip, Middleware{}})...)
}

// showInterstitial renders the interstitial page.
func showInterstitial(r *web.Request) *web.Response {
	cfg := From(r)

	return web.View("turnstile::interstitial", map[string]string{"Route": cfg.Interstitial.Route, "Key": cfg.Key})
}

// allowInterstitial remembers the solved challenge in the session and returns
// to the intended URL.
func allowInterstitial(r *web.Request) *web.Response {
	cfg := From(r).Interstitial
	if cfg.Duration == 0 {
		r.Session().Put(cfg.SessionKey, true)
	} else {
		r.Session().Put(cfg.SessionKey, date.Now(r).Add(cfg.Duration).Unix())
	}

	return redirectIntended(r)
}

// redirectIntended sends the visitor to the URL stored before the interstitial,
// or to "/" when there is none.
func redirectIntended(r *web.Request) *web.Response {
	intended, ok := r.Session().Pull[string](intendedKey)
	if !ok {
		intended = "/"
	}

	return web.Redirect(intended).WithStatus(http.StatusSeeOther)
}
