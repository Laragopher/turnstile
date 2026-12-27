package turnstile

import (
	"strings"
	"sync"
	"time"

	"go.laravel.com/config"
	"go.laravel.com/httpclient"
	"go.laravel.com/web"
)

// SiteKey is a Cloudflare test site key. Cloudflare publishes them, so they
// are not secrets.
type SiteKey string

// The Cloudflare test site keys.
const (
	// SiteKeyVisiblePassing is a visible widget that always passes.
	SiteKeyVisiblePassing SiteKey = "1x00000000000000000000AA"
	// SiteKeyVisibleBlocks is a visible widget that always blocks.
	SiteKeyVisibleBlocks SiteKey = "2x00000000000000000000AB"
	// SiteKeyInvisiblePassing is an invisible widget that always passes.
	SiteKeyInvisiblePassing SiteKey = "1x00000000000000000000BB"
	// SiteKeyInvisibleBlocks is an invisible widget that always blocks.
	SiteKeyInvisibleBlocks SiteKey = "2x00000000000000000000BB"
	// SiteKeyForceInteraction is a visible widget that always asks the user to interact.
	SiteKeyForceInteraction SiteKey = "3x00000000000000000000FF"
)

// SecretKey is a Cloudflare test secret key. Cloudflare publishes them, so they
// are not secrets.
type SecretKey string

// The Cloudflare test secret keys.
const (
	// SecretKeyPassing makes every token valid.
	SecretKeyPassing SecretKey = "1x0000000000000000000000000000000AA"
	// SecretKeyFails makes every token invalid.
	SecretKeyFails SecretKey = "2x0000000000000000000000000000000AA"
	// SecretKeySpent makes every token fail as already spent.
	SecretKeySpent SecretKey = "3x0000000000000000000000000000000AA"
)

// Names and addresses the package uses.
const (
	// SiteverifyURL is the Cloudflare endpoint that verifies a token.
	SiteverifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	// DefaultKey is the default name of the form or JSON field that carries the
	// token.
	DefaultKey = "cf-turnstile-response"
)

// siteKeyNames and secretKeyNames map the lower case test key names, without
// dashes or underscores, to their keys.
var (
	siteKeyNames = map[string]SiteKey{
		"visiblepassing": SiteKeyVisiblePassing, "visibleblocks": SiteKeyVisibleBlocks,
		"invisiblepassing": SiteKeyInvisiblePassing, "invisibleblocks": SiteKeyInvisibleBlocks,
		"forceinteraction": SiteKeyForceInteraction,
	}
	secretKeyNames = map[string]SecretKey{
		"passing": SecretKeyPassing, "fails": SecretKeyFails, "spent": SecretKeySpent,
	}
)

// Config holds every setting of the package. Each application changes the
// defaults with the functions it gives to [New]. Only the settings that differ
// between production and a developer's machine read the environment:
// TURNSTILE_ENV, TURNSTILE_SITE_KEY, TURNSTILE_SECRET_KEY, TURNSTILE_EMULATOR and
// TURNSTILE_EMULATOR_OUTCOME.
type Config struct {
	// Environment is the environment name that decides how Turnstile behaves.
	// It is empty by default, which means the application's environment.
	// TURNSTILE_ENV sets it. The environment "testing" fakes every
	// verification, and "production" is the only one that uses the keys as they
	// are.
	Environment config.Environment
	// Disabled turns every check off: the rule and the middleware pass, the
	// template functions render nothing, and [Verify] answers like the fake.
	// It is off by default; TURNSTILE_ENV=false sets it.
	Disabled bool
	// SiteKey is the public key of the widget. Outside production it may be
	// empty, a test key name or a test key; see [SiteKeyOf]. TURNSTILE_SITE_KEY
	// sets it. Production needs it.
	SiteKey string
	// SecretKey is the private key sent to Cloudflare. Outside production it may
	// be empty, a test key name or a test key; see [SecretKeyOf].
	// TURNSTILE_SECRET_KEY sets it. Production needs it.
	SecretKey string
	// TestingSiteKey replaces an empty SiteKey outside production. It is
	// [SiteKeyVisiblePassing] by default.
	TestingSiteKey SiteKey
	// TestingSecretKey replaces an empty SecretKey outside production. It is
	// [SecretKeyPassing] by default.
	TestingSecretKey SecretKey
	// Key is the name of the form or JSON field that carries the token. It is
	// [DefaultKey] by default.
	Key string
	// Endpoint is the address [Verify] posts to. It is [SiteverifyURL] by
	// default; change it to point tests or a proxy elsewhere.
	Endpoint string
	// HTTP changes the HTTP client that calls Cloudflare, for example to set a
	// timeout or a transport. It is nil by default.
	HTTP func(*httpclient.Client) *httpclient.Client
	// Interstitial configures the page that asks for a challenge once per
	// session.
	Interstitial InterstitialConfig
	// Emulator configures the local replacement of Cloudflare.
	Emulator EmulatorConfig
}

// EmulatorConfig configures the emulator, which serves its own widget script and
// verifies its tokens locally, so staging applications and browser tests pass
// or fail challenges on demand. Anybody can pass it: it is no protection.
type EmulatorConfig struct {
	// Enabled turns the emulator on and mounts its routes. It is off by default;
	// TURNSTILE_EMULATOR sets it. The application does not start when the
	// environment is "production", and a disabled Turnstile ignores it.
	Enabled bool
	// Outcome is the outcome when the page, the cookie or the site key do not
	// choose one. It is [EmulatorPass] by default; TURNSTILE_EMULATOR_OUTCOME
	// sets it.
	Outcome EmulatorOutcome
}

// InterstitialConfig configures the interstitial page and its routes.
type InterstitialConfig struct {
	// Enabled mounts the interstitial routes. It is off by default.
	Enabled bool
	// Path is the URL path of the page. It is "/turnstile/interstitial" by
	// default.
	Path string
	// Route is the name of the page route, where [Interstitial] redirects to.
	// It is "turnstile.interstitial" by default.
	Route string
	// SessionKey is the session key that remembers the solved challenge. It is
	// "_turnstile.interstitial" by default.
	SessionKey string
	// Duration is how long a solved challenge is remembered. Zero means for the
	// whole session. It is zero by default.
	Duration time.Duration
	// Middleware runs before the challenge check on the page routes, for example
	// a guest-only middleware. There is none by default.
	Middleware []web.Middleware
}

// settings is the services value of the package: the resolved [Config] and the
// state of the fake. The config is never changed after [Package.Register]
// stores it; the fake state is guarded by mu.
type settings struct {
	cfg      Config
	env      config.Environment
	hostname string

	mu    sync.Mutex
	fake  *Challenge
	calls int
}

// defaults returns the package defaults, the one place they are written. The
// environment and the application's functions change them in [Package.Register].
func defaults() Config {
	return Config{
		TestingSiteKey:   SiteKeyVisiblePassing,
		TestingSecretKey: SecretKeyPassing,
		Key:              DefaultKey,
		Endpoint:         SiteverifyURL,
		Interstitial: InterstitialConfig{
			Path:       "/turnstile/interstitial",
			Route:      "turnstile.interstitial",
			SessionKey: "_turnstile.interstitial",
		},
		Emulator: EmulatorConfig{Outcome: EmulatorPass},
	}
}

// siteKey resolves the configured site key: outside production, empty gives the
// testing key and a test key name gives its key.
func (s *settings) siteKey() string {
	if s.env == config.Production {
		return s.cfg.SiteKey
	}
	if s.cfg.SiteKey == "" {
		return string(s.cfg.TestingSiteKey)
	}

	return s.resolveSiteKey(s.cfg.SiteKey)
}

// resolveSiteKey returns the test key a name stands for outside production, in
// any case and with or without dashes and underscores, or value as it is.
func (s *settings) resolveSiteKey(value string) string {
	if key, ok := siteKeyNames[nameOf(value)]; ok && s.env != config.Production {
		return string(key)
	}

	return value
}

// secretKey resolves the configured secret key like [settings.siteKey].
func (s *settings) secretKey() string {
	if s.env == config.Production {
		return s.cfg.SecretKey
	}
	if s.cfg.SecretKey == "" {
		return string(s.cfg.TestingSecretKey)
	}
	if key, ok := secretKeyNames[nameOf(s.cfg.SecretKey)]; ok {
		return string(key)
	}

	return s.cfg.SecretKey
}

// nameOf returns value in lower case without dashes and underscores, the form
// of the keys of siteKeyNames and secretKeyNames.
func nameOf(value string) string {
	return strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(value))
}

// fakes reports whether [Verify] answers without calling Cloudflare: after
// [Fake], when the checks are disabled, and in the testing environment unless
// the emulator is on.
func (s *settings) fakes() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.fake != nil || s.cfg.Disabled || (s.env == config.Testing && !s.cfg.Emulator.Enabled)
}
