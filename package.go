// Package turnstile verifies Cloudflare Turnstile challenges in go.laravel.com
// applications: a siteverify client, a validation rule, a middleware, template
// functions for the script and the widget, an optional interstitial page, a
// local emulator and a built-in fake for tests. List [New] in
// laravel.Options.Packages, then call [Verify] or use [Valid] and [Middleware]
// with a context that carries the application.
package turnstile

import (
	"cmp"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"net/url"
	"regexp"
	"slices"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
)

// Package installs the Turnstile settings in an application. List it in
// laravel.Options.Packages.
type Package struct {
	configure []func(*Config)
}

// New returns the package. Each configure function changes the package
// defaults, after the environment is read.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// Register resolves the [Config]: the defaults, then the environment variables,
// then the configure functions, then the validation. It stores the result as
// the application's services, registers the views and the template functions,
// and mounts the interstitial and the emulator routes when they are enabled. It
// returns an error that stops the application from starting when a setting is
// invalid.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := defaults()
	if value := env.Value("TURNSTILE_ENV", environment{}, parseEnvironment); value != (environment{}) {
		cfg.Environment, cfg.Disabled = value.name, value.disabled
	}
	cfg.SiteKey = env.String("TURNSTILE_SITE_KEY", cfg.SiteKey)
	cfg.SecretKey = env.String("TURNSTILE_SECRET_KEY", cfg.SecretKey)
	cfg.Emulator.Enabled = env.Bool("TURNSTILE_EMULATOR", cfg.Emulator.Enabled)
	cfg.Emulator.Outcome = EmulatorOutcome(env.String("TURNSTILE_EMULATOR_OUTCOME", string(cfg.Emulator.Outcome)))
	for _, configure := range p.configure {
		configure(&cfg)
	}

	appConfig := app.Config()
	s := &settings{cfg: cfg, env: cmp.Or(cfg.Environment, appConfig.App.Env), hostname: "localhost"}
	if parsed, err := url.Parse(appConfig.App.URL); err == nil && parsed.Hostname() != "" {
		s.hostname = parsed.Hostname()
	}
	if err := cmp.Or(s.validate(), s.validateEmulator()); err != nil {
		return err
	}

	files, err := fs.Sub(viewFiles, "views")
	if err != nil {
		return err
	}
	app.Services(s)
	app.Views("turnstile", files)
	app.ViewFuncs(func(ctx context.Context) template.FuncMap {
		return template.FuncMap{
			"turnstileScript": func(args ...any) (template.HTML, error) { return s.script(ctx, args...) },
			"turnstileWidget": s.widget,
		}
	})
	if cfg.Interstitial.Enabled {
		app.Web(func(route *routing.Router, _ *config.Config) { registerInterstitial(route, cfg.Interstitial) })
	}
	if s.emulates() {
		app.Bare(registerEmulator)
	}

	return nil
}

// From returns a copy of the resolved [Config] of the application that ctx
// carries. It panics when the package is not installed, like
// [laravel.ServicesOf].
func From(ctx context.Context) Config {
	cfg := laravel.ServicesOf[*settings](ctx).cfg
	cfg.Interstitial.Middleware = slices.Clone(cfg.Interstitial.Middleware)

	return cfg
}

// IsEnabled reports whether Turnstile checks run in the application that ctx
// carries. It is false only when the environment is disabled with
// TURNSTILE_ENV=false or [Config.Disabled].
func IsEnabled(ctx context.Context) bool {
	return !laravel.ServicesOf[*settings](ctx).cfg.Disabled
}

// SiteKeyOf returns the site key to render in the application that ctx
// carries. Outside production an empty setting gives [Config.TestingSiteKey],
// and a test key name such as "ForceInteraction" gives its key, in any case.
// In production the setting is returned as it is.
func SiteKeyOf(ctx context.Context) string {
	return laravel.ServicesOf[*settings](ctx).siteKey()
}

// SecretKeyOf returns the secret key sent to Cloudflare in the application that
// ctx carries. Outside production an empty setting gives
// [Config.TestingSecretKey], and a test key name such as "fails" gives its
// key, in any case. In production the setting is returned as it is.
func SecretKeyOf(ctx context.Context) string {
	return laravel.ServicesOf[*settings](ctx).secretKey()
}

// environmentName matches the names TURNSTILE_ENV accepts.
var environmentName = regexp.MustCompile(`^[a-z0-9_.-]+$`)

// environment is the parsed TURNSTILE_ENV: a name, or the disabled state.
type environment struct {
	name     config.Environment
	disabled bool
}

// parseEnvironment reads TURNSTILE_ENV: a false word disables the checks, and
// any other word is an environment name in lower case. The error text completes
// the sentence the framework builds.
func parseEnvironment(value string) (environment, error) {
	value = strings.ToLower(value)
	switch {
	case slices.Contains([]string{"false", "off", "no", "0"}, value):
		return environment{disabled: true}, nil
	case !environmentName.MatchString(value) || slices.Contains([]string{"true", "on", "yes", "1"}, value):
		return environment{}, errors.New("isn't an environment name or false")
	}

	return environment{name: config.Environment(value)}, nil
}

// validate checks the resolved settings and returns the first mistake, naming
// the setting. Production needs both keys unless the checks are disabled.
func (s *settings) validate() error {
	cfg := s.cfg
	switch {
	case cfg.Key == "":
		return errors.New("turnstile: Config.Key must not be empty")
	case cfg.Endpoint == "":
		return errors.New("turnstile: Config.Endpoint must not be empty")
	case cfg.Interstitial.Duration < 0:
		return errors.New("turnstile: Config.Interstitial.Duration must not be negative")
	case cfg.Interstitial.Enabled && strings.Trim(cfg.Interstitial.Path, "/") == "":
		return errors.New("turnstile: Config.Interstitial.Path must not be empty")
	case cfg.Interstitial.Enabled && cfg.Interstitial.Route == "":
		return errors.New("turnstile: Config.Interstitial.Route must not be empty")
	case cfg.Interstitial.Enabled && cfg.Interstitial.SessionKey == "":
		return errors.New("turnstile: Config.Interstitial.SessionKey must not be empty")
	case s.env == config.Production && !cfg.Disabled && cfg.SiteKey == "":
		return fmt.Errorf("turnstile: set TURNSTILE_SITE_KEY (Config.SiteKey) when the environment is %q", config.Production)
	case s.env == config.Production && !cfg.Disabled && cfg.SecretKey == "":
		return fmt.Errorf("turnstile: set TURNSTILE_SECRET_KEY (Config.SecretKey) when the environment is %q", config.Production)
	}

	return nil
}

// viewFiles holds the views the package registers.
//
//go:embed views
var viewFiles embed.FS
