package turnstile_test

import (
	"strings"
	"testing"
	"testing/fstest"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"
	"go.laravel.com/view"

	"github.com/laragopher/turnstile"
)

// render executes a template that uses the template functions, in an
// application with the given environment and configure functions.
func render(t *testing.T, source string, env map[string]string, configure ...func(*turnstile.Config)) string {
	t.Helper()
	vars := map[string]string{"TURNSTILE_ENV": "", "TURNSTILE_SITE_KEY": "", "TURNSTILE_SECRET_KEY": ""}
	for name, value := range env {
		vars[name] = value
	}
	client := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{turnstile.New(configure...)},
		Views:    fstest.MapFS{"t.html": {Data: []byte(source)}},
	}, laraveltest.Env(vars))

	out, err := view.Render(client.Context(), "t", nil)
	if err != nil {
		t.Fatal(err)
	}

	return string(out)
}

const script = `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"`

func TestScriptRendersWithDefaults(t *testing.T) {
	got := render(t, `{{turnstileScript}}`, nil)

	if want := script + ` defer async></script>`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestScriptRendersNothingWhenDisabled(t *testing.T) {
	if got := render(t, `{{turnstileScript "meta" true}}|{{turnstileWidget}}`, map[string]string{"TURNSTILE_ENV": "false"}); got != "|" {
		t.Fatalf("got %q", got)
	}
}

func TestScriptOptions(t *testing.T) {
	tests := map[string]struct {
		call string
		want string
	}{
		"disables async":       {`"async" false`, script + ` defer></script>`},
		"disables defer":       {`"defer" false`, script + ` async></script>`},
		"disables both":        {`"async" false "defer" false`, script + `></script>`},
		"explicit":             {`"explicit" true`, `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" defer async></script>`},
		"explicit false":       {`"explicit" false`, script + ` defer async></script>`},
		"onload":               {`"onload" "myCallback"`, `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?onload=myCallback" defer async></script>`},
		"explicit and onload":  {`"explicit" true "onload" "cb"`, `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&amp;onload=cb" defer async></script>`},
		"attributes":           {`"nonce" "abc" "data-x" "a&b" "crossorigin" true "hidden" false`, script + ` nonce="abc" data-x="a&amp;b" crossorigin defer async></script>`},
		"meta tag":             {`"meta" true`, script + " defer async></script>\n" + `<meta name="turnstile-sitekey" content="1x00000000000000000000AA" />`},
		"meta tag with a name": {`"meta" "cf-site"`, script + " defer async></script>\n" + `<meta name="cf-site" content="1x00000000000000000000AA" />`},
		"meta false":           {`"meta" false`, script + ` defer async></script>`},
		"preconnect":           {`"preconnect" true`, script + " defer async></script>\n" + `<link rel="preconnect" href="https://challenges.cloudflare.com">`},
		"preconnect false":     {`"preconnect" false`, script + ` defer async></script>`},
		"meta and preconnect":  {`"meta" true "preconnect" true`, script + " defer async></script>\n" + `<link rel="preconnect" href="https://challenges.cloudflare.com">` + "\n" + `<meta name="turnstile-sitekey" content="1x00000000000000000000AA" />`},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if got := render(t, `{{turnstileScript `+test.call+`}}`, nil); got != test.want {
				t.Fatalf("got  %s\nwant %s", got, test.want)
			}
		})
	}
}

func TestWidgetRendersWithDefaults(t *testing.T) {
	got := render(t, `{{turnstileWidget}}`, nil)

	if want := `<div class="cf-turnstile" data-sitekey="1x00000000000000000000AA"></div>`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestWidgetUsesTheConfiguredSiteKey(t *testing.T) {
	got := render(t, `{{turnstileWidget}}`, nil, func(c *turnstile.Config) { c.SiteKey = "0x4AAA" })

	if want := `<div class="cf-turnstile" data-sitekey="0x4AAA"></div>`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestWidgetAttributesAndClassAreMerged(t *testing.T) {
	got := render(t, `{{turnstileWidget "class" "mt-4" "data-theme" "dark" "data-action" "a\"b"}}`, nil)

	want := `<div class="cf-turnstile mt-4" data-sitekey="1x00000000000000000000AA" data-theme="dark" data-action="a&#34;b"></div>`
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestWidgetSiteKeyNames(t *testing.T) {
	names := map[string]turnstile.SiteKey{
		"VisiblePassing": turnstile.SiteKeyVisiblePassing, "visible-passing": turnstile.SiteKeyVisiblePassing, "visible_passing": turnstile.SiteKeyVisiblePassing,
		"VisibleBlocks": turnstile.SiteKeyVisibleBlocks, "visible-blocks": turnstile.SiteKeyVisibleBlocks,
		"InvisiblePassing": turnstile.SiteKeyInvisiblePassing, "invisible_passing": turnstile.SiteKeyInvisiblePassing,
		"InvisibleBlocks": turnstile.SiteKeyInvisibleBlocks, "invisible-blocks": turnstile.SiteKeyInvisibleBlocks,
		"ForceInteraction": turnstile.SiteKeyForceInteraction, "force-interaction": turnstile.SiteKeyForceInteraction, "force_interaction": turnstile.SiteKeyForceInteraction,
	}
	for name, key := range names {
		got := render(t, `{{turnstileWidget "site-key" "`+name+`"}}`, nil)
		if want := `<div class="cf-turnstile" data-sitekey="` + string(key) + `"></div>`; got != want {
			t.Errorf("%s: got %s, want %s", name, got, want)
		}
	}
}

func TestWidgetSiteKeyAcceptsARealKey(t *testing.T) {
	// B8: a real key given to the widget is rendered, not ignored.
	got := render(t, `{{turnstileWidget "site-key" "0x4AAAREAL"}}`, nil, func(c *turnstile.Config) { c.SiteKey = "0x4AAA" })

	if want := `<div class="cf-turnstile" data-sitekey="0x4AAAREAL"></div>`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestWidgetSiteKeyNameIsLiteralInProduction(t *testing.T) {
	// B8: a test key never renders in production.
	env := map[string]string{"TURNSTILE_ENV": "production", "TURNSTILE_SITE_KEY": "0x4AAA", "TURNSTILE_SECRET_KEY": "s"}
	got := render(t, `{{turnstileWidget "site-key" "visible-passing"}}`, env)

	if want := `<div class="cf-turnstile" data-sitekey="visible-passing"></div>`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestWidgetEmptySiteKeyFallsBackToTheConfiguredOne(t *testing.T) {
	got := render(t, `{{turnstileWidget "site-key" ""}}`, nil, func(c *turnstile.Config) { c.SiteKey = "0x4AAA" })

	if want := `<div class="cf-turnstile" data-sitekey="0x4AAA"></div>`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestTemplateFunctionsRefuseBadArguments(t *testing.T) {
	tests := map[string]string{
		"odd number of arguments":   `{{turnstileWidget "class"}}`,
		"name that is not a string": `{{turnstileWidget 1 "a"}}`,
		"name with a quote":         `{{turnstileWidget "a\"onmouseover" "x"}}`,
		"empty name":                `{{turnstileScript "" "x"}}`,
		"script odd arguments":      `{{turnstileScript "async"}}`,
	}
	for name, source := range tests {
		t.Run(name, func(t *testing.T) {
			client := laraveltest.New(t, laravel.Options{
				Packages: []laravel.Package{turnstile.New()},
				Views:    fstest.MapFS{"t.html": {Data: []byte(source)}},
			}, laraveltest.Env(noEnv))

			_, err := view.Render(client.Context(), "t", nil)
			if err == nil || !strings.Contains(err.Error(), "turnstile:") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}
