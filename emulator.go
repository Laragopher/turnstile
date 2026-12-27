package turnstile

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/routing"
	"go.laravel.com/str"
	"go.laravel.com/urls"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"
)

// EmulatorOutcome is how the emulator resolves a challenge.
type EmulatorOutcome string

// The outcomes of the emulator.
const (
	// EmulatorPass solves the widget by itself, and the token verifies.
	EmulatorPass EmulatorOutcome = "pass"
	// EmulatorInteractive asks for a click on a checkbox, then passes.
	EmulatorInteractive EmulatorOutcome = "interactive"
	// EmulatorBlock makes the widget fail with code 600010, without a token.
	EmulatorBlock EmulatorOutcome = "block"
	// EmulatorFail solves the widget, and the token fails with
	// invalid-input-response.
	EmulatorFail EmulatorOutcome = "fail"
	// EmulatorSpent solves the widget, and the token fails with
	// timeout-or-duplicate.
	EmulatorSpent EmulatorOutcome = "spent"
)

// emulatorOutcomes lists every outcome [EmulatorConfig.Outcome] accepts.
var emulatorOutcomes = []EmulatorOutcome{EmulatorPass, EmulatorInteractive, EmulatorBlock, EmulatorFail, EmulatorSpent}

const (
	// emulatorPrefix starts every emulated token.
	emulatorPrefix = "EMU."
	// emulatorTTL is how long an emulated token is valid, like Cloudflare's.
	emulatorTTL = 5 * time.Minute

	emulatorScriptRoute = "turnstile.emulator.script"
	emulatorTokenRoute  = "turnstile.emulator.token"
)

// emulatorScript replaces Cloudflare's api.js. It is the same file as in the PHP
// package, which has its tests.
//
//go:embed js/turnstile-emulator.js
var emulatorScript string

// emulatorToken is the content of an emulated token, encrypted with the
// application key.
type emulatorToken struct {
	ID           string          `json:"id"`
	Outcome      EmulatorOutcome `json:"outcome"`
	Action       string          `json:"action"`
	CustomerData string          `json:"cdata"`
	Hostname     string          `json:"hostname"`
	IssuedAt     int64           `json:"iat"`
}

// EmulatorToken issues a token as the emulated widget does, for tests that need
// one without a browser. [Verify] accepts it once, for five minutes, while the
// emulator is on. Only [EmulatorPass] and [EmulatorInteractive] give a token
// that verifies. The ctx must carry the application, which needs an APP_KEY.
func EmulatorToken(ctx context.Context, outcome EmulatorOutcome, action, customerData, hostname string) (string, error) {
	payload, err := json.Marshal(emulatorToken{
		ID: str.UUID(), Outcome: outcome, Action: action, CustomerData: customerData, Hostname: hostname,
		IssuedAt: date.Now(ctx).Unix(),
	})
	if err != nil {
		return "", err
	}
	encrypted, err := crypt.EncryptString(ctx, string(payload))
	if err != nil {
		return "", err
	}

	return emulatorPrefix + encrypted, nil
}

// emulate verifies a token locally, with the answers Cloudflare gives. It
// returns an error only when the application key is missing or the cache fails.
func emulate(ctx context.Context, token string) (*Challenge, error) {
	if token == "" {
		return &Challenge{Errors: []string{"missing-input-response"}}, nil
	}

	invalid := &Challenge{Errors: []string{"invalid-input-response"}}
	spent := &Challenge{Errors: []string{"timeout-or-duplicate"}}

	encrypted, emulated := strings.CutPrefix(token, emulatorPrefix)
	if !emulated {
		return invalid, nil
	}
	payload, err := crypt.DecryptString(ctx, encrypted)
	if errors.Is(err, crypt.ErrMissingKey) {
		return nil, err
	}
	var content emulatorToken
	if err != nil || json.Unmarshal([]byte(payload), &content) != nil || content.ID == "" {
		return invalid, nil
	}

	issuedAt := time.Unix(content.IssuedAt, 0)
	if date.Now(ctx).Sub(issuedAt) > emulatorTTL {
		return spent, nil
	}
	// The token is single-use: only the first verification adds its id.
	first, err := cache.Add(ctx, "turnstile-emulator:"+content.ID, true, emulatorTTL)
	if err != nil {
		return nil, err
	}

	switch {
	case !first || content.Outcome == EmulatorSpent:
		return spent, nil
	case content.Outcome != EmulatorPass && content.Outcome != EmulatorInteractive:
		return invalid, nil
	}

	return &Challenge{
		Successful: true, Hostname: content.Hostname, Action: content.Action, CustomerData: content.CustomerData,
		Metadata: map[string]any{"emulated": true}, SolvedAt: issuedAt,
	}, nil
}

// registerEmulator mounts the script and the token endpoint. They have no
// session, since the script sends no CSRF token.
func registerEmulator(route *routing.Router, _ *config.Config) {
	route.Get("/turnstile-emulator/api.js", showEmulatorScript).Name(emulatorScriptRoute)
	route.Post("/turnstile-emulator/token", issueEmulatorToken).Name(emulatorTokenRoute)
}

// showEmulatorScript answers the script, after the global that configures it.
func showEmulatorScript(r *web.Request) *web.Response {
	tokenURL, err := urls.Route(r, emulatorTokenRoute)
	if err != nil {
		return web.Fail(err)
	}
	settings, err := json.Marshal(map[string]string{"outcome": string(From(r).Emulator.Outcome), "tokenUrl": tokenURL})
	if err != nil {
		return web.Fail(err)
	}

	return web.Text("window.TurnstileEmulatorConfig = "+string(settings)+";\n"+emulatorScript).
		WithHeader("Content-Type", "application/javascript; charset=utf-8")
}

// emulatorForm is what the emulated widget sends to get a token.
type emulatorForm struct {
	SiteKey      string          `json:"sitekey"`
	Action       string          `json:"action"`
	CustomerData string          `json:"cdata"`
	Outcome      EmulatorOutcome `json:"outcome"`
}

// Rules keeps the limits Cloudflare has for the action and the customer data. A
// blocked widget never asks for a token.
func (f *emulatorForm) Rules(*web.Request) (validation.Rules, error) {
	return validation.For(f,
		rule.Field(&f.SiteKey, rule.Required),
		rule.Field(&f.Action, rule.Max(32), rule.Regex(`^[A-Za-z0-9_-]*$`)),
		rule.Field(&f.CustomerData, rule.Max(255)),
		rule.Field(&f.Outcome, rule.Required, rule.In(EmulatorPass, EmulatorInteractive, EmulatorFail, EmulatorSpent)),
	), nil
}

// issueEmulatorToken answers a token for the widget.
func issueEmulatorToken(r *web.Request) *web.Response {
	form, err := r.Validate[emulatorForm]()
	if err != nil {
		return web.Fail(err)
	}
	token, err := EmulatorToken(r, form.Outcome, form.Action, form.CustomerData, r.Hostname())
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(map[string]string{"token": token})
}

// emulates reports whether the emulator replaces Cloudflare. A disabled
// Turnstile turns it off too.
func (s *settings) emulates() bool {
	return s.cfg.Emulator.Enabled && !s.cfg.Disabled
}

// validateEmulator checks the emulator settings. It refuses production, so a
// leaked staging environment never turns the protection off.
func (s *settings) validateEmulator() error {
	switch {
	case !s.emulates():
		return nil
	case s.env == config.Production:
		return errors.New("turnstile: the emulator must be disabled on production")
	case !slices.Contains(emulatorOutcomes, s.cfg.Emulator.Outcome):
		return errors.New("turnstile: TURNSTILE_EMULATOR_OUTCOME (Config.Emulator.Outcome) must be pass, interactive, block, fail or spent")
	}

	return nil
}
