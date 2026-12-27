package turnstile

import (
	"context"
	"errors"
	"fmt"
	"html"
	"html/template"
	"net/url"
	"regexp"
	"strings"

	"go.laravel.com/urls"
)

// scriptURL is the Cloudflare script that renders the widgets.
const scriptURL = "https://challenges.cloudflare.com/turnstile/v0/api.js"

// attributeName matches the names an HTML attribute may have. The template
// functions refuse any other, so a name cannot break out of the tag.
var attributeName = regexp.MustCompile(`^[A-Za-z_:][-A-Za-z0-9_:.]*$`)

// attribute is a name and a value given to a template function.
type attribute struct {
	name  string
	value any
}

// attributes reads the name and value pairs a template function receives.
func attributes(args []any) ([]attribute, error) {
	if len(args)%2 != 0 {
		return nil, errors.New("turnstile: the arguments must be name and value pairs")
	}

	pairs := make([]attribute, 0, len(args)/2)
	for i := 0; i < len(args); i += 2 {
		name, ok := args[i].(string)
		if !ok || !attributeName.MatchString(name) {
			return nil, fmt.Errorf("turnstile: %v is not a valid attribute name", args[i])
		}
		pairs = append(pairs, attribute{name, args[i+1]})
	}

	return pairs, nil
}

// render writes the attributes as ` name="value"`, escaped. A true value writes
// the bare name, and a false one writes nothing.
func render(builder *strings.Builder, pairs []attribute) {
	for _, pair := range pairs {
		switch value := pair.value.(type) {
		case bool:
			if value {
				builder.WriteString(" " + pair.name)
			}
		default:
			builder.WriteString(" " + pair.name + `="` + html.EscapeString(fmt.Sprint(value)) + `"`)
		}
	}
}

// script is the turnstileScript template function. It renders the script tag of
// Cloudflare or of the emulator, or nothing when Turnstile is disabled. The
// arguments are name and value pairs: "explicit" (bool), "onload" (callback
// name), "async" and "defer" (bool, true by default), "preconnect" (bool,
// ignored by the emulator) and "meta" (true, or the name of the meta tag, which
// carries the site key). Any other pair is an attribute of the script tag.
func (s *settings) script(ctx context.Context, args ...any) (template.HTML, error) {
	pairs, err := attributes(args)
	if err != nil {
		return "", err
	}
	if s.cfg.Disabled {
		return "", nil
	}

	async, deferred, explicit, preconnect := true, true, false, false
	onload, meta := "", ""
	var extra []attribute
	for _, pair := range pairs {
		switch pair.name {
		case "async":
			async = pair.value != false
		case "defer":
			deferred = pair.value != false
		case "explicit":
			explicit = pair.value == true
		case "preconnect":
			preconnect = pair.value == true
		case "onload":
			onload = fmt.Sprint(pair.value)
		case "meta":
			if name, isName := pair.value.(string); isName {
				meta = name
			} else if pair.value == true {
				meta = "turnstile-sitekey"
			}
		default:
			extra = append(extra, pair)
		}
	}

	// The query keeps the order render, onload, like the PHP package.
	var query []string
	if explicit {
		query = append(query, "render=explicit")
	}
	if onload != "" {
		query = append(query, "onload="+url.QueryEscape(onload))
	}
	source := scriptURL
	if s.emulates() {
		if source, err = urls.Route(ctx, emulatorScriptRoute); err != nil {
			return "", err
		}
		preconnect = false
	}
	if len(query) > 0 {
		source += "?" + strings.Join(query, "&")
	}

	var builder strings.Builder
	builder.WriteString(`<script src="` + html.EscapeString(source) + `"`)
	render(&builder, extra)
	if deferred {
		builder.WriteString(" defer")
	}
	if async {
		builder.WriteString(" async")
	}
	builder.WriteString("></script>")
	if preconnect {
		builder.WriteString("\n" + `<link rel="preconnect" href="https://challenges.cloudflare.com">`)
	}
	if meta != "" {
		builder.WriteString("\n" + `<meta name="` + html.EscapeString(meta) + `" content="` + html.EscapeString(s.siteKey()) + `" />`)
	}

	return template.HTML(builder.String()), nil
}

// widget is the turnstileWidget template function. It renders the div Cloudflare
// fills with the widget, or nothing when Turnstile is disabled. The arguments
// are name and value pairs: "site-key" (a site key, or a test key name outside
// production; the configured site key when omitted), "class" (added to
// cf-turnstile), and any attribute of the div, such as "data-action".
func (s *settings) widget(args ...any) (template.HTML, error) {
	pairs, err := attributes(args)
	if err != nil {
		return "", err
	}
	if s.cfg.Disabled {
		return "", nil
	}

	class, siteKey := "cf-turnstile", s.siteKey()
	var extra []attribute
	for _, pair := range pairs {
		switch pair.name {
		case "class":
			class += " " + fmt.Sprint(pair.value)
		case "site-key":
			if value := fmt.Sprint(pair.value); value != "" {
				siteKey = s.resolveSiteKey(value)
			}
		default:
			extra = append(extra, pair)
		}
	}

	var builder strings.Builder
	render(&builder, append([]attribute{{"class", class}, {"data-sitekey", siteKey}}, extra...))

	return template.HTML("<div" + builder.String() + "></div>"), nil
}
