package turnstile

import (
	"context"

	"go.laravel.com/auth"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// Rule is the [validation.Rule] returned by [Valid]. It is implicit: an empty or
// missing token fails.
type Rule struct {
	store             *challengeStore
	ip                string
	skipAuthenticated bool
	acceptFailed      bool
	message           string
}

// Valid fails a field that is not a Turnstile token that Cloudflare accepts. It
// passes when Turnstile is disabled. Build it in a form's Rules method with the
// request, which gives the address of the visitor and, after [Capture], the
// store for [ChallengeOf]:
//
//	func (f *Login) Rules(r *web.Request) (validation.Rules, error) {
//		return validation.For(f, rule.Field(&f.Token, turnstile.Valid(r))), nil
//	}
//
// The request may be nil, which sends no address and keeps no challenge.
func Valid(r *web.Request) Rule {
	rule := Rule{message: invalidMessage}
	if r != nil {
		rule.ip, rule.store = r.IP(), storeOf(r)
	}

	return rule
}

// SkipAuthenticated returns a copy of the rule that passes for an authenticated
// user. The route needs an authentication guard.
func (r Rule) SkipAuthenticated() Rule {
	r.skipAuthenticated = true

	return r
}

// AcceptFailed returns a copy of the rule that passes a non-empty token even
// when its challenge failed, so the handler decides with [ChallengeOf].
func (r Rule) AcceptFailed() Rule {
	r.acceptFailed = true

	return r
}

// Message returns a copy of the rule failing with text, which may use
// :attribute.
func (r Rule) Message(text string) Rule {
	r.message = text

	return r
}

// Implicit makes the rule run on an empty or missing field. It implements the
// framework's implicit rule contract.
func (Rule) Implicit() bool { return true }

// Validate implements [validation.Rule]. It returns the error of [Verify] as it
// is, which stops the validation.
func (r Rule) Validate(ctx context.Context, f validation.Field) error {
	if !IsEnabled(ctx) || (r.skipAuthenticated && auth.ID(ctx) != "") {
		return nil
	}

	token, _ := f.Value.(string)
	challenge, err := verify(ctx, r.store, token, r.ip)
	if err != nil {
		return err
	}
	if challenge != nil && (challenge.Successful || r.acceptFailed) {
		return nil
	}

	return &validation.Failure{Rule: "turnstile", Message: r.message}
}
