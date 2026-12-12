# Conformance

PHP is the oracle. The pinned PHP project in `php/` runs every case in `cases/` through both
`anhskohbo/no-captcha` 3.8.0 (`43dd871ac4e6993ffc51d81701c73fdbfa098bb7`) and
`josiasmontag/laravel-recaptchav3` 1.0.5 (`97a055fff91cd1eef0e1f0309489ea8269a487d0`) and writes
the results to `fixtures/`. Both the Rust port (`laravel-rust-recaptcha`) and the Go twin
(`laravel-go-recaptcha`) test against these shared fixtures.

| Path | What |
| --- | --- |
| `php/` | Pinned Composer project (`anhskohbo/no-captcha` 3.8.0, `josiasmontag/laravel-recaptchav3` 1.0.5, Laravel 13, Orchestra Testbench 11, PHPUnit 13) with `tests/GenerateTest.php` and `assemble.php`. |
| `cases/` | Structured case inputs (`nocaptcha_html.json`, `nocaptcha_verify.json`, `nocaptcha_laravel.json`, `v3_html.json`, `v3_verify.json`, `v3_laravel.json`), each with a unique `id` and ability ID prefixed `nocaptcha.*` or `v3.*`. |
| `fixtures/` | Generated PHP outputs plus `manifest.json` (`format_version: 1`). Never edit generated files by hand. |
| `fixtures/differences.json` | Hand-maintained list of deliberate differences shared by both ports. |
| `generate.sh` | Single deterministic regeneration command referenced by `parity.toml`. |

## Fixture count

`[fixtures] count` in `parity.toml` is the total number of cases across the six generated group
files (`nocaptcha_html.json`, `nocaptcha_verify.json`, `nocaptcha_laravel.json`, `v3_html.json`,
`v3_verify.json`, and `v3_laravel.json`), matching `case_count` in `fixtures/manifest.json`.

## Regenerate and check

```sh
scripts/kit parity regenerate
scripts/kit parity check
```

No fixture case contacts the network: every HTTP exchange uses a scripted Guzzle `MockHandler` and
synthetic keys. Test runners report the failing case `id` on failure.
