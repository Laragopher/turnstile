package turnstile_test

import (
	"strings"
	"testing"

	"go.laravel.com/config"
	"go.laravel.com/httpclient"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/web"

	"github.com/laragopher/metatesting"
	"github.com/laragopher/turnstile"
)

func TestDefaults(t *testing.T) {
	cfg := turnstile.From(newApp(t, nil).Context())

	if cfg.Environment != "" || cfg.Disabled || cfg.SiteKey != "" || cfg.SecretKey != "" || cfg.HTTP != nil {
		t.Errorf("environment, keys or hook differ from the defaults: %+v", cfg)
	}
	if cfg.TestingSiteKey != turnstile.SiteKeyVisiblePassing || cfg.TestingSecretKey != turnstile.SecretKeyPassing {
		t.Errorf("testing keys = %q, %q", cfg.TestingSiteKey, cfg.TestingSecretKey)
	}
	if cfg.Key != "cf-turnstile-response" || cfg.Endpoint != "https://challenges.cloudflare.com/turnstile/v0/siteverify" {
		t.Errorf("key = %q, endpoint = %q", cfg.Key, cfg.Endpoint)
	}
	if want := (turnstile.EmulatorConfig{Outcome: turnstile.EmulatorPass}); cfg.Emulator != want {
		t.Errorf("emulator = %+v, want %+v", cfg.Emulator, want)
	}
	want := turnstile.InterstitialConfig{Path: "/turnstile/interstitial", Route: "turnstile.interstitial", SessionKey: "_turnstile.interstitial"}
	if got := cfg.Interstitial; got.Enabled || got.Path != want.Path || got.Route != want.Route || got.SessionKey != want.SessionKey || got.Duration != 0 || len(got.Middleware) != 0 {
		t.Errorf("interstitial = %+v, want %+v", got, want)
	}
}

func TestTestKeysMatchCloudflare(t *testing.T) {
	keys := map[string]string{
		string(turnstile.SiteKeyVisiblePassing):   "1x00000000000000000000AA",
		string(turnstile.SiteKeyVisibleBlocks):    "2x00000000000000000000AB",
		string(turnstile.SiteKeyInvisiblePassing): "1x00000000000000000000BB",
		string(turnstile.SiteKeyInvisibleBlocks):  "2x00000000000000000000BB",
		string(turnstile.SiteKeyForceInteraction): "3x00000000000000000000FF",
		string(turnstile.SecretKeyPassing):        "1x0000000000000000000000000000000AA",
		string(turnstile.SecretKeyFails):          "2x0000000000000000000000000000000AA",
		string(turnstile.SecretKeySpent):          "3x0000000000000000000000000000000AA",
	}
	for got, want := range keys {
		if got != want {
			t.Errorf("key %q, want %q", got, want)
		}
	}
}

func TestEnvironmentVariablesOverrideDefaults(t *testing.T) {
	cfg := turnstile.From(newApp(t, map[string]string{
		"TURNSTILE_ENV": "Staging", "TURNSTILE_SITE_KEY": "site", "TURNSTILE_SECRET_KEY": "secret",
	}).Context())

	if cfg.Environment != "staging" || cfg.Disabled || cfg.SiteKey != "site" || cfg.SecretKey != "secret" {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestEnvironmentFalseDisables(t *testing.T) {
	for _, value := range []string{"false", "OFF", "no", "0"} {
		client := newApp(t, map[string]string{"TURNSTILE_ENV": value})
		if turnstile.IsEnabled(client.Context()) {
			t.Errorf("TURNSTILE_ENV=%s leaves Turnstile enabled", value)
		}
	}
	if !turnstile.IsEnabled(newApp(t, nil).Context()) {
		t.Error("Turnstile is disabled by default")
	}
}

func TestConfigureFuncsRunAfterEnv(t *testing.T) {
	cfg := turnstile.From(newApp(t, map[string]string{"TURNSTILE_SITE_KEY": "from-env"},
		func(c *turnstile.Config) { c.SiteKey = "from-code" },
		func(c *turnstile.Config) { c.Key = "token" },
	).Context())

	if cfg.SiteKey != "from-code" || cfg.Key != "token" {
		t.Fatalf("configure funcs did not win: %+v", cfg)
	}
}

func TestFromReturnsACopyOfTheMiddleware(t *testing.T) {
	client := newApp(t, nil, func(c *turnstile.Config) { c.Interstitial.Middleware = []web.Middleware{turnstile.Capture} })

	turnstile.From(client.Context()).Interstitial.Middleware[0] = nil
	if turnstile.From(client.Context()).Interstitial.Middleware[0] == nil {
		t.Fatal("changing the returned config changed the settings")
	}
}

func TestInvalidConfigAbortsStartup(t *testing.T) {
	tests := map[string]struct {
		env       map[string]string
		configure func(*turnstile.Config)
		want      string
	}{
		"environment is a truthy word":   {env: map[string]string{"TURNSTILE_ENV": "true"}, want: "TURNSTILE_ENV"},
		"environment has bad characters": {env: map[string]string{"TURNSTILE_ENV": "my env!"}, want: "TURNSTILE_ENV"},
		"production without site key":    {env: map[string]string{"TURNSTILE_ENV": "production", "TURNSTILE_SECRET_KEY": "s"}, want: "TURNSTILE_SITE_KEY"},
		"production without secret key":  {env: map[string]string{"TURNSTILE_ENV": "production", "TURNSTILE_SITE_KEY": "k"}, want: "TURNSTILE_SECRET_KEY"},
		"app environment production":     {env: map[string]string{"APP_ENV": "production"}, want: "TURNSTILE_SITE_KEY"},
		"empty key":                      {configure: func(c *turnstile.Config) { c.Key = "" }, want: "Config.Key"},
		"empty endpoint":                 {configure: func(c *turnstile.Config) { c.Endpoint = "" }, want: "Config.Endpoint"},
		"negative duration":              {configure: func(c *turnstile.Config) { c.Interstitial.Duration = -1 }, want: "Config.Interstitial.Duration"},
		"empty path":                     {configure: func(c *turnstile.Config) { c.Interstitial.Enabled, c.Interstitial.Path = true, "/" }, want: "Config.Interstitial.Path"},
		"empty route":                    {configure: func(c *turnstile.Config) { c.Interstitial.Enabled, c.Interstitial.Route = true, "" }, want: "Config.Interstitial.Route"},
		"empty session key":              {configure: func(c *turnstile.Config) { c.Interstitial.Enabled, c.Interstitial.SessionKey = true, "" }, want: "Config.Interstitial.SessionKey"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var configure []func(*turnstile.Config)
			if test.configure != nil {
				configure = append(configure, test.configure)
			}
			err := metatesting.Start(t, test.env, turnstile.New(configure...))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want one naming %s", err, test.want)
			}
		})
	}
}

func TestValidConfigStartsUp(t *testing.T) {
	tests := map[string]map[string]string{
		"production with both keys": {"TURNSTILE_ENV": "production", "TURNSTILE_SITE_KEY": "k", "TURNSTILE_SECRET_KEY": "s"},
		"production disabled":       {"TURNSTILE_ENV": "false", "APP_ENV": "production"},
		"local without keys":        {"TURNSTILE_ENV": "local"},
		"testing environment":       {},
	}
	for name, env := range tests {
		t.Run(name, func(t *testing.T) {
			if err := metatesting.Start(t, env, turnstile.New()); err != nil {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestSiteKey(t *testing.T) {
	tests := map[string]struct {
		environment config.Environment
		setting     string
		want        string
	}{
		"returns the key":                      {"local", "test_key", "test_key"},
		"empty gives the testing key":          {"local", "", "1x00000000000000000000AA"},
		"visible passing by name":              {"local", "VisiblePassing", "1x00000000000000000000AA"},
		"visible blocks by name":               {"staging", "visibleblocks", "2x00000000000000000000AB"},
		"invisible passing by name":            {"testing", "INVISIBLEPASSING", "1x00000000000000000000BB"},
		"invisible blocks by name":             {"local", "InvisibleBlocks", "2x00000000000000000000BB"},
		"force interaction by name (B3)":       {"local", "ForceInteraction", "3x00000000000000000000FF"},
		"force interaction in lower case (B3)": {"local", "forceinteraction", "3x00000000000000000000FF"},
		"production returns the setting as is": {"production", "ForceInteraction", "ForceInteraction"},
		"production returns a real key as is":  {"production", "0x4AAAAAAA", "0x4AAAAAAA"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, nil, func(c *turnstile.Config) {
				c.Environment, c.SiteKey, c.SecretKey = test.environment, test.setting, "secret"
			})
			if got := turnstile.SiteKeyOf(client.Context()); got != test.want {
				t.Fatalf("SiteKeyOf = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSecretKey(t *testing.T) {
	tests := map[string]struct {
		environment config.Environment
		setting     string
		want        string
	}{
		"returns the key":                      {"local", "test_secret", "test_secret"},
		"empty gives the testing key":          {"local", "", "1x0000000000000000000000000000000AA"},
		"passing by name":                      {"local", "Passing", "1x0000000000000000000000000000000AA"},
		"fails by name":                        {"staging", "FAILS", "2x0000000000000000000000000000000AA"},
		"spent by name":                        {"testing", "spent", "3x0000000000000000000000000000000AA"},
		"production returns the setting as is": {"production", "fails", "fails"},
		"production returns a real key as is":  {"production", "0x4AAAAAAA", "0x4AAAAAAA"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, nil, func(c *turnstile.Config) {
				c.Environment, c.SecretKey, c.SiteKey = test.environment, test.setting, "site"
			})
			if got := turnstile.SecretKeyOf(client.Context()); got != test.want {
				t.Fatalf("SecretKeyOf = %q, want %q", got, test.want)
			}
		})
	}
}

func TestTestingKeysCanBeChanged(t *testing.T) {
	client := newApp(t, nil, func(c *turnstile.Config) {
		c.Environment = "local"
		c.TestingSiteKey, c.TestingSecretKey = turnstile.SiteKeyInvisibleBlocks, turnstile.SecretKeySpent
	})

	if got := turnstile.SiteKeyOf(client.Context()); got != string(turnstile.SiteKeyInvisibleBlocks) {
		t.Errorf("SiteKeyOf = %q", got)
	}
	if got := turnstile.SecretKeyOf(client.Context()); got != string(turnstile.SecretKeySpent) {
		t.Errorf("SecretKeyOf = %q", got)
	}
}

func TestEnvironmentFollowsTheApplicationWhenEmpty(t *testing.T) {
	// The application environment is testing, so the production rules do not
	// apply and an empty key gives the testing key.
	if got := turnstile.SiteKeyOf(newApp(t, nil).Context()); got != string(turnstile.SiteKeyVisiblePassing) {
		t.Fatalf("SiteKeyOf = %q", got)
	}
	// An application in production uses the keys as they are.
	client := newApp(t, map[string]string{"APP_ENV": "production"}, func(c *turnstile.Config) { c.SiteKey, c.SecretKey = "Passing", "Passing" })
	if got := turnstile.SiteKeyOf(client.Context()); got != "Passing" {
		t.Fatalf("SiteKeyOf in production = %q", got)
	}
}

func TestHTTPHookIsGivenTheClient(t *testing.T) {
	var called bool
	client := newApp(t, realEnv, func(c *turnstile.Config) {
		c.HTTP = func(client *httpclient.Client) *httpclient.Client {
			called = true

			return client.Header("X-Test", "yes")
		}
	})
	fake := siteverify(client, httpclienttest.JSON(map[string]any{"success": true}))

	if _, err := turnstile.Verify(client.Context(), turnstile.Request{Token: "t"}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("the HTTP hook did not run")
	}
	fake.AssertSent(func(r *httpclienttest.Request) bool { return r.HasHeader("X-Test", "yes") })
}
