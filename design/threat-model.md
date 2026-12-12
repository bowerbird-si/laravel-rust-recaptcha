# reCAPTCHA threat model

## Trust boundaries

Browsers and HTTP clients submit arbitrary `g-recaptcha-response` values, forge tokens, replay
spent tokens, omit fields, send non-string payloads, spoof `X-Forwarded-For` headers, and submit
oversized bodies. The reCAPTCHA v2 secret key (`NOCAPTCHA_SECRET`), the v3 secret key
(`RECAPTCHAV3_SECRET`), and the verification policy (minimum v3 score, expected action, allowed
hostnames) are server-side assets. Google's `siteverify` endpoint (`https://www.google.com/recaptcha/api/siteverify`
or a configured `https://www.recaptcha.net/recaptcha/api/siteverify`) is an external network
dependency that can time out, fail transiently, redirect, or return malformed responses.

The client-side reCAPTCHA widget or script is only a browser signal. Security rests on server-side
token verification combined with the application's own rate limiting and authorization.

## Controls

### Fail-closed verification

Every one of the following fails closed and never passes:

- a transport error, disallowed endpoint, TLS failure, connection reset, or timeout (`ErrorCode::InternalError`);
- any HTTP status other than `200`, including `3xx` redirects (redirects are disabled; `ErrorCode::InternalError`);
- a response body exceeding 64 KiB (`MAX_RESPONSE_BYTES`), stopped while streaming (`ErrorCode::InternalError`);
- a response body that is not UTF-8, not a single JSON object with no trailing data, or contains
  duplicate keys at any nesting depth (including unicode-escaped duplicates; `ErrorCode::InternalError`);
- deeply nested JSON exceeding `serde_json`'s recursion depth limit (128; `ErrorCode::InternalError`);
- `success` missing or not a JSON boolean (`"true"`, `1`, `null` are rejected), or `success: true`
  paired with non-empty `error-codes` (`ErrorCode::InternalError`);
- `error-codes` that is not an array of strings, a present `score: null` or non-numeric/out-of-range
  wire `score` (validated in exact decimal before `f64` conversion so `-1e-400` and
  `1.00000000000000000001` are rejected), or any known optional field of the wrong type
  (`ErrorCode::InternalError`);
- for v3, an absent `score` (`V3RejectionKind::MissingScore`) or a rule threshold outside `0.0..=1.0`,
  `-0.0`, or `NaN` (`V3RejectionKind::InvalidThreshold`).

Unknown JSON fields are skipped safely (while still rejecting duplicate keys inside nested objects)
so future fields added by Google do not break verification.

### Bounded HTTP requests and origin restrictions

- One dedicated `reqwest::Client` is built per `RecaptchaClient` and shared between v2 and v3
  verifiers. It is isolated from the application's HTTP client so application hooks or HTTP fakes
  cannot intercept secrets or forge verdicts.
- Redirects and automatic transport retries are disabled (`redirect::Policy::none()`,
  `retry::never()`).
- Configured `connect_timeout`, `timeout`, and `total_timeout` are validated at boot and on
  `RecaptchaClient::new` (`0 < connect_timeout <= timeout <= total_timeout`).
- `Origin` requires `https://` with a host, or `http://` targeting a numeric loopback IP
  (`127.0.0.0/8` or `[::1]`) for local mock servers. DNS names such as `http://localhost` are
  refused so a host resolution mistake cannot transmit secrets in cleartext. Credentials, query
  strings, and fragments are rejected. Numeric loopback endpoints disable environment proxies
  (`no_proxy()`). `ReqwestTransport` binds itself to `origin.verify_url()` and refuses any
  `HttpRequest` targeting a different destination with `TransportError::DisallowedEndpoint`.

### Secret and token hygiene

- `SecretKey` renders as `SecretKey(<redacted>)` in `Debug`, implements neither `Display` nor
  `Serialize`, and wraps its buffer in `Zeroizing<String>`. Rejected candidate keys are zeroed
  before returning an error.
- Encoded `application/x-www-form-urlencoded` request bodies are held in `Zeroizing<Vec<u8>>` inside
  `HttpRequest` until handed to `reqwest` (whose internal request buffer has its own lifetime), and
  `HttpRequest::Debug`, `SiteverifyRequest::Debug`, `SiteverifyResponse::Debug`, and
  `RecaptchaConfig::Debug` redact secrets, tokens, untrusted wire strings, and any site key that
  matches a configured secret.
- Environment secret keys are read as plain text before validation so framework config-parse errors
  never print a mistyped secret value.
- `ErrorCode::Unknown` redacts untrusted code strings in both `Debug` (`Unknown(..)`) and `Display`
  (`unknown`); raw wire values remain accessible only via explicit accessors.
- `RecaptchaServiceProvider` registers `g-recaptcha-response` with `dont_flash` so failed form
  submissions do not echo tokens back into session flash data.
- In `APP_ENV=production`, startup validation refuses missing secrets, Google's publicly documented
  v2 always-pass test keys (`test_keys::V2_SITE_KEY` / `V2_SECRET_KEY`), and any configuration
  where a secret key equals its site key (checked in constant time).

### No cross-request token replay cache

PHP's `anhskohbo/no-captcha` caches verified tokens in an unbounded array on the singleton
(`NoCaptcha::$verifiedResponses`) using loose `in_array`. In a long-lived Rust server that would
allow indefinite replay across requests and unbounded memory growth. This port never caches
verified tokens on the verifier or client.

### Strict action and score verification (v3)

- Expected v3 actions always compare with exact string equality (`actual == Some(expected)`),
  including `"0"` and numeric-looking strings (unlike PHP's falsy `if ($action && ...)` and loose
  `!=`).
- `score` and `min_score` must be finite numbers in `0.0..=1.0`, and `score >= min_score`
  evaluates cleanly at `0.0` (unlike PHP's `$score && $score >= $minScore`).

### Implicit validation and input bounds

- Both `Captcha` and `RecaptchaV3` implement `implicit() -> true`, so missing, blank, or
  non-string values fail closed even if `required` is omitted.
- Tokens must be 1 to 2048 bytes of printable ASCII; invalid tokens fail locally without sending an
  HTTP request.
- `remoteip` is read from Laravel's `request.ip()` (which respects trusted proxies) and omitted
  when unspecified or when no HTTP request is active.

### Escaped HTML and safe inline scripts

- Every site key, URL, attribute value, and button label rendered by `html::v2` and `html::v3` is
  HTML-escaped (`&`, `<`, `>`, `"`, `'`).
- Attribute names are validated against strict per-element allowlists; `on*` event attributes and
  reserved attributes (`data-sitekey`, `src`, `async`, `defer`, `nonce`) are rejected.
- Callback names (`^[A-Za-z_][A-Za-z0-9_]*$`), form IDs (`^[A-Za-z0-9_-]+$`), v3 actions
  (`^[A-Za-z0-9_/]+$`, matching Google's v3 action specification), field names (`^[A-Za-z0-9_.-]+$`),
  and element IDs (`^[A-Za-z0-9_-]+$`) are validated before rendering, and inline JavaScript string
  literals are escaped with `escape_js_string` (including `\u003c` / `\u003e` to prevent `</script>`
  breakout).
- Auto-generated v2 submit callback names use an injective encoding (`_` -> `__`, `-` -> `_d`) so
  distinct form IDs cannot collide on the same global handler; core v3 fields receive monotonic
  unique IDs on construction so multiple fields on one page never target the same element.
- Optional CSP `nonce` attributes are supported on every rendered `<script>` tag and automatically
  inherited from the request's CSP nonce in MiniJinja template helpers when not overridden.

### Test fake containment

- `testing::fake()` installs a fake only when `APP_ENV=testing`. Outside `testing`, calling it
  returns an error so an accidental call cannot bypass verification in production or staging.
- Fake handles are tied to the fake's installation ID, so mutating a retained handle after
  `testing::restore()` is a no-op and never re-enables verification bypass. Failed fake count
  assertions report only counts, never recorded tokens or actions.


### Fuzzing

Five libFuzzer targets in `fuzz/` exercise all untrusted input parsers (`parse_reply`,
`text_inputs`, `origin`, `html_v2`, `html_v3`) with committed seed corpora.
