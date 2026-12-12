# Security

Understand what `laravel-rust-recaptcha` enforces against forged tokens, secret leaks, XSS, and malformed replies, and what remains the application's responsibility.

## Trust boundaries

Every value submitted in `g-recaptcha-response` is untrusted client input. Google's `siteverify` endpoint is an external network dependency that can time out, redirect, or return malformed data. The server-side secret keys (`NOCAPTCHA_SECRET`, `RECAPTCHAV3_SECRET`) and verification policy (expected v3 action, minimum v3 score, allowed hostnames) are server-side assets.

See the full [threat model](../design/threat-model.md) for detailed control mappings.

## What this package enforces

- **Fail-closed verification:** Transport errors, timeouts, redirects (`3xx` is never followed), non-200 HTTP statuses, response bodies exceeding 64 KiB, non-UTF-8 bodies, trailing JSON tokens, deeply nested JSON (>128 levels), duplicate JSON keys at any depth, non-boolean `success`, `success: true` alongside non-empty `error-codes`, and missing/non-numeric/out-of-range v3 scores all fail closed as `ErrorCode::InternalError`.
- **Secret and token hygiene:** `SecretKey` redacts `Debug`, has no `Display` or `Serialize`, and zeroes memory on drop (including rejected candidates). Encoded form bodies stay in `Zeroizing<Vec<u8>>` inside `HttpRequest` until handed to `reqwest` (whose internal request buffer has its own lifetime). Environment secrets are read as plain text before validation so boot errors never echo mistyped keys. `SiteverifyResponse::Debug`, `RecaptchaConfig::Debug` (when a site key matches a secret), and `ErrorCode::Unknown` (`Debug` and `Display`) redact sensitive or untrusted strings.
- **No cross-request replay cache:** Unlike PHP's `NoCaptcha::$verifiedResponses`, verified tokens are never cached on the singleton client.
- **Strict v3 action and score checks:** Actions always compare with exact string equality (never loose equality and never skipping `"0"`). Scores and thresholds must be finite numbers in `0.0..=1.0`.
- **Implicit validation:** Both `Captcha` and `RecaptchaV3` are implicit rules and reject missing, blank, non-string, or >2048-byte tokens locally without network calls.
- **Escaped HTML and CSP nonces:** Every rendered attribute, URL, site key, button label, and inline JS string literal is validated or escaped. Event handlers (`on*`) and reserved attributes are rejected. All script tags inherit `laravel::view::csp_nonce()`.
- **Isolated HTTP transport:** `RecaptchaClient` builds its own `reqwest::Client` (shared between v2 and v3) bound to `origin.verify_url()` with redirects and automatic retries disabled, refusing any request targeting another destination and staying isolated from application HTTP hooks or fakes.

- **Old-input protection:** `RecaptchaServiceProvider` registers `g-recaptcha-response` with `dont_flash`.
- **Production boot guards:** In `APP_ENV=production`, startup refuses missing keys, half-configured versions, `secret == sitekey`, and Google's public v2 always-pass test keys.
- **Testing fake containment:** `testing::fake()` refuses to install outside `APP_ENV=testing`.

## What the application must still do

- **Rate limit endpoints:** reCAPTCHA reduces automated abuse but does not replace IP or account rate limiting.
- **Bind actions server-side:** Never read the expected `RecaptchaV3` action from client input; hardcode a distinct action per route (`"register"`, `"login"`, `"checkout"`).
- **Restrict hostnames when needed:** Set `RECAPTCHA_HOSTNAMES` (or `.expect_hostname(...)`) if you disable Google's domain verification check or share keys across subdomains.
- **Protect custom field names with `dont_flash`:** If you pass a custom field name to `recaptchav3_field`, register it with `app.errors().dont_flash(...)`.
- **Configure trusted proxies:** `remoteip` comes from `request.ip()`, which relies on your Laravel trusted-proxy configuration.

## Reporting vulnerabilities

Report security vulnerabilities privately following [SECURITY.md](../SECURITY.md). Do not open public issues for security bugs.
