# Templates and HTML

Render escaped Google reCAPTCHA v2 and v3 scripts, widgets, invisible submit buttons, and hidden token fields through MiniJinja helpers or the core HTML builders.

## MiniJinja helpers

With the default `minijinja` feature enabled, `RecaptchaServiceProvider` registers seven functions. Keyword arguments replace `_` with `-` (`data_theme="dark"` emits `data-theme="dark"`). Pass `attrs={"data-theme": "dark"}` when you want verbatim attribute names.

| Helper | PHP equivalent | Purpose |
| --- | --- | --- |
| `recaptcha_js(lang=none, callback=false, onload=none, nonce=none, attrs=none, **attrs)` | `NoCaptcha::renderJs(...)` | Renders `<script src=".../api.js?..." async defer></script>\n` |
| `recaptcha_widget(attrs=none, **attrs)` | `NoCaptcha::display(...)` / `displayWidget(...)` | Renders `<div ... data-sitekey="..." class="g-recaptcha ..."></div>` |
| `recaptcha_submit(form_id, text="submit", nonce=none, attrs=none, **attrs)` | `NoCaptcha::displaySubmit(...)` | Renders invisible reCAPTCHA `<button>` and optional submit callback `<script>` |
| `recaptcha_sitekey()` | `config('captcha.sitekey')` | Returns configured `NOCAPTCHA_SITEKEY` or undefined |
| `recaptchav3_js(locale=none, nonce=none)` | `RecaptchaV3::initJs()` | Renders `<script src="{origin}/api.js?hl=...&amp;render=..."></script>` |
| `recaptchav3_field(action, name="g-recaptcha-response", id=none, nonce=none)` | `RecaptchaV3::field(...)` | Renders hidden `<input>` and inline `grecaptcha.ready(...)` `<script>` |
| `recaptchav3_sitekey()` | `RecaptchaV3::sitekey()` | Returns configured `RECAPTCHAV3_SITEKEY` or undefined |

## reCAPTCHA v2 examples

Checkbox widget with language and dark theme:

```html
{{ recaptcha_js(lang="fr") }}

<form method="post" action="/contact">
    {{ csrf_field() }}
    {{ recaptcha_widget(data_theme="dark", class="my-captcha") }}
    <button type="submit">Send</button>
</form>
```

Explicit rendering with a custom onload callback:

```html
{{ recaptcha_js(lang="en", callback=true, onload="onRecaptchaLoaded") }}
```

Invisible reCAPTCHA submit button:

```html
<form id="newsletter-form" method="post" action="/subscribe">
    {{ csrf_field() }}
    <input type="email" name="email">
    {{ recaptcha_submit("newsletter-form", "Subscribe", data_badge="inline") }}
</form>
```

Supplying `data_callback="mySubmitHandler"` omits the auto-generated inline `<script>` tag, matching PHP:

```html
{{ recaptcha_submit("newsletter-form", "Subscribe", data_callback="mySubmitHandler") }}
```

## reCAPTCHA v3 examples

Load the v3 script in the layout head and place a field inside each form:

```html
{{ recaptchav3_js() }}

<form method="post" action="/register">
    {{ csrf_field() }}
    <input type="email" name="email">
    {{ recaptchav3_field("register") }}
    <button type="submit">Register</button>
</form>
```

Each `recaptchav3_field` call generates a random hex suffix for the element ID via `getrandom` unless you pass `id="custom-id"`.

## Content Security Policy nonces

Every `<script>` tag emitted by `recaptcha_js`, `recaptcha_submit`, `recaptchav3_js`, and `recaptchav3_field` automatically attaches `nonce="..."` from `laravel::view::csp_nonce()` when active. Pass `nonce="custom"` to override it, or `nonce=none` to omit it explicitly.

## Escaping and allowlist rules

Unlike PHP, which concatenates attributes, site keys, form IDs, button text, and actions unescaped:

- All attribute values, URLs (`&amp;`), site keys, and button text are HTML-escaped.
- Inline JavaScript string literals in `recaptcha_submit` and `recaptchav3_field` are escaped (including `\u003c` and `\u003e` to prevent `</script>` breakout).
- Event handler attributes (`on*`) and reserved attributes (`data-sitekey`, `src`, `async`, `defer`, `nonce` via generic `attrs`) return a template error.
- Callback names must match `^[A-Za-z_][A-Za-z0-9_]*$`, form IDs and element IDs must match `^[A-Za-z0-9_-]+$`, and v3 actions must match `^[A-Za-z0-9_/]+$` (matching Google's v3 action specification).
- Auto-generated v2 submit callbacks encode `_` as `__` and `-` as `_d` so distinct form IDs (`sign-up` vs `signup`) never collide on one page. Core `html::v3::Field::new` assigns a unique monotonic element ID automatically, and `recaptchav3_field` generates a random hex suffix via `getrandom`.
- Note on v3 token lifetime: matching PHP's `RecaptchaV3::field()`, `recaptchav3_field()` calls `grecaptcha.execute()` on page load. Google expires v3 tokens after two minutes, so long-lived forms should execute `grecaptcha.execute()` on submit if users spend more than two minutes filling them out.

- Calling `recaptcha_widget`, `recaptcha_submit`, `recaptchav3_js`, or `recaptchav3_field` without the matching site key configured returns a template error naming `NOCAPTCHA_SITEKEY` or `RECAPTCHAV3_SITEKEY`.

## Using HTML builders without MiniJinja

Disable default features (`default-features = false`) or use `laravel-rust-recaptcha-core` directly to render markup in Rust code:

```rust
use laravel_rust_recaptcha_core::{SiteKey, html};

let v2_key = SiteKey::new("synthetic-v2-sitekey").unwrap();
let div = html::v2::Widget::new(&v2_key)
    .attr("data-theme", "dark")
    .unwrap()
    .render();
assert!(div.contains("data-sitekey=\"synthetic-v2-sitekey\""));

let v3_key = SiteKey::new("synthetic-v3-sitekey").unwrap();
let field = html::v3::Field::new(&v3_key, "register")
    .unwrap()
    .id("register-token")
    .unwrap()
    .render();
assert!(field.contains("id=\"register-token\""));
```
