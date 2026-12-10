package turnstile

import (
	"cmp"
	"context"
	"strings"
	"sync"

	"go.laravel.com/auth"
	"go.laravel.com/web"
)

// invalidMessage is the message of a failed challenge. The rule and the
// middleware replace :attribute with the field name.
const invalidMessage = "The :attribute field must be a valid Turnstile challenge."

// challengeStore holds the challenge of one request. [Capture] and
// [Middleware] put it in the request context, and the rule and the middleware
// fill it.
type challengeStore struct {
	mu        sync.Mutex
	challenge *Challenge
}

// storeKey is the context key of the [challengeStore].
type storeKey struct{}

// storeOf returns the store of the request, or nil when no middleware created
// one.
func storeOf(ctx context.Context) *challengeStore {
	store, _ := ctx.Value(storeKey{}).(*challengeStore)

	return store
}

// set keeps challenge as the one of the request. It does nothing on a nil
// store.
func (s *challengeStore) set(challenge *Challenge) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.challenge = challenge
}

// ChallengeOf returns the challenge the rule or the middleware verified for the
// request, and whether there is one. It needs [Capture] or [Middleware] earlier
// in the route, which create the store. The request must be the one the
// handler received.
func ChallengeOf(r *web.Request) (*Challenge, bool) {
	store := storeOf(r)
	if store == nil {
		return nil, false
	}
	store.mu.Lock()
	defer store.mu.Unlock()

	return store.challenge, store.challenge != nil
}

// withStore returns r carrying a store, creating it when there is none.
func withStore(r *web.Request) *web.Request {
	if storeOf(r) != nil {
		return r
	}

	return r.WithContext(context.WithValue(r.Context(), storeKey{}, &challengeStore{}))
}

// Capture is a middleware that only creates the store [ChallengeOf] reads, for
// routes that verify the token with [Valid] instead of [Middleware].
var Capture web.Middleware = web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
	return next(withStore(r))
})

// verify verifies a token and keeps the challenge in store. An empty token
// returns no challenge and no error, without calling Cloudflare.
func verify(ctx context.Context, store *challengeStore, token, ip string) (*Challenge, error) {
	if token == "" {
		return nil, nil
	}
	challenge, err := Verify(ctx, Request{Token: token, IP: ip})
	if err != nil {
		return nil, err
	}
	store.set(challenge)

	return challenge, nil
}

// Middleware verifies the Turnstile token of a request before the handler. It
// continues when Turnstile is disabled, when the user is authenticated and
// SkipAuthenticated is set, when the challenge passed, or when AcceptFailed is
// set. Otherwise it answers with a validation error on the field: a redirect
// back with the error for a form, or a 422 for JSON. It stores the challenge,
// which the handler reads with [ChallengeOf].
//
//	route.Post("/login", login).Middleware(turnstile.Middleware{})
type Middleware struct {
	// Input is the name of the field that carries the token. It is
	// [Config.Key] when empty.
	Input string
	// SkipAuthenticated lets an authenticated user through without a
	// challenge. The route needs an authentication guard. It is off by default,
	// so a signed-in user is challenged like anybody.
	SkipAuthenticated bool
	// Action, when set, makes the challenge pass only when its action is
	// exactly this.
	Action string
	// AcceptFailed lets the request through even when the token is missing or
	// failed, so the handler decides with [ChallengeOf].
	AcceptFailed bool
}

// Handle implements [web.Middleware].
func (m Middleware) Handle(r *web.Request, next web.Next) *web.Response {
	r = withStore(r)
	if !IsEnabled(r) || (m.SkipAuthenticated && auth.ID(r) != "") {
		return next(r)
	}

	key := cmp.Or(m.Input, From(r).Key)
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	token, _ := input[key].(string)
	challenge, err := verify(r, storeOf(r), token, r.IP())
	if err != nil {
		return web.Fail(err)
	}

	passed := challenge != nil && challenge.Successful && (m.Action == "" || challenge.IsAction(m.Action))
	if passed || m.AcceptFailed {
		return next(r)
	}

	return web.Invalid(key, strings.Replace(invalidMessage, ":attribute", key, 1))
}
