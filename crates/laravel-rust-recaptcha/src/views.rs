//! MiniJinja template helpers for reCAPTCHA v2 (`anhskohbo/no-captcha`) and reCAPTCHA v3
//! (`josiasmontag/laravel-recaptchav3`).
//!
//! Registered functions:
//! - v2: `recaptcha_js`, `recaptcha_widget`, `recaptcha_submit`, `recaptcha_sitekey`
//! - v3: `recaptchav3_js`, `recaptchav3_field`, `recaptchav3_sitekey`
//!
//! Keyword arguments convert `_` to `-` (`data_theme="dark"` becomes `data-theme="dark"`).
//! `attrs={..}` preserves attribute names verbatim. Every `<script>` tag automatically inherits
//! `laravel::view::csp_nonce()` unless `nonce` is explicitly supplied (including `nonce=none`).

use std::fmt;

use laravel::view::minijinja::value::{Kwargs, Value, ValueKind};
use laravel::view::minijinja::{Environment, Error, ErrorKind};
use laravel_rust_recaptcha_core::{Error as MarkupError, Origin, RESPONSE_FIELD, SiteKey, html};

/// Public view configuration passed into MiniJinja template helpers.
#[derive(Debug, Clone)]
pub(crate) struct ViewConfig {
    pub(crate) v2_sitekey: Option<SiteKey>,
    pub(crate) v3_sitekey: Option<SiteKey>,
    pub(crate) origin: Origin,
    pub(crate) v3_locale: String,
}

/// Registers all reCAPTCHA v2 and v3 template functions on `env`.
pub(crate) fn register(env: &mut Environment<'static>, config: &ViewConfig) {
    let origin_v2 = config.origin.clone();
    env.add_function(
        "recaptcha_js",
        move |attrs: Option<Value>, kwargs: Kwargs| -> Result<Value, Error> {
            let mut scripts = html::v2::Scripts::new().origin(origin_v2.clone());
            if let Some(language) = widget_language() {
                scripts = scripts.lang(language).map_err(markup_err)?;
            }
            let mut nonce_given = false;
            let mut explicit = false;
            let mut onload_name: Option<String> = None;

            for (name, value) in attributes(attrs, &kwargs)? {
                match name.as_str() {
                    "lang" => {
                        if let Some(lang) = text(&name, value)? {
                            scripts = scripts.lang(lang).map_err(markup_err)?;
                        }
                    }
                    "callback" => {
                        explicit = is_bool(&value, true);
                        if !is_bool(&value, true) && !left_out(&value) {
                            return Err(invalid("`callback` must be a boolean"));
                        }
                    }
                    "onload" => {
                        if let Some(cb) = text(&name, value)? {
                            onload_name = Some(cb);
                        }
                    }
                    "nonce" => {
                        nonce_given = true;
                        if let Some(nonce) = text(&name, value)? {
                            scripts = scripts.nonce(nonce);
                        }
                    }
                    other => {
                        scripts = if is_bool(&value, true) {
                            scripts.flag(other).map_err(markup_err)?
                        } else if left_out(&value) {
                            scripts
                        } else {
                            scripts.attr(other, value.to_string()).map_err(markup_err)?
                        };
                    }
                }
            }

            if let Some(cb) = onload_name {
                scripts = scripts.explicit_callback(cb).map_err(markup_err)?;
            } else if explicit {
                scripts = scripts.explicit();
            }

            if !nonce_given && let Some(nonce) = laravel::view::csp_nonce() {
                scripts = scripts.nonce(nonce);
            }
            Ok(Value::from_safe_string(scripts.render()))
        },
    );

    let v2_sitekey_widget = config.v2_sitekey.clone();
    env.add_function(
        "recaptcha_widget",
        move |attrs: Option<Value>, kwargs: Kwargs| -> Result<Value, Error> {
            let Some(sitekey) = v2_sitekey_widget.as_ref() else {
                return Err(invalid(
                    "recaptcha_widget requires a site key: set NOCAPTCHA_SITEKEY",
                ));
            };
            let mut widget = html::v2::Widget::new(sitekey);
            for (name, value) in attributes(attrs, &kwargs)? {
                if left_out(&value) {
                    continue;
                }
                if is_bool(&value, true) {
                    return Err(invalid(&format!("`{name}` requires a value")));
                }
                widget = widget.attr(name, value.to_string()).map_err(markup_err)?;
            }
            Ok(Value::from_safe_string(widget.render()))
        },
    );

    let v2_sitekey_submit = config.v2_sitekey.clone();
    env.add_function(
        "recaptcha_submit",
        move |form_id: String,
              text_arg: Option<String>,
              attrs: Option<Value>,
              kwargs: Kwargs|
              -> Result<Value, Error> {
            let Some(sitekey) = v2_sitekey_submit.as_ref() else {
                return Err(invalid(
                    "recaptcha_submit requires a site key: set NOCAPTCHA_SITEKEY",
                ));
            };
            let mut button = html::v2::SubmitButton::new(sitekey, form_id).map_err(markup_err)?;
            if let Some(label) = text_arg {
                button = button.text(label);
            }
            let mut nonce_given = false;
            for (name, value) in attributes(attrs, &kwargs)? {
                match name.as_str() {
                    "nonce" => {
                        nonce_given = true;
                        if let Some(nonce) = text(&name, value)? {
                            button = button.nonce(nonce);
                        }
                    }
                    "text" => {
                        if let Some(label) = text(&name, value)? {
                            button = button.text(label);
                        }
                    }
                    other => {
                        button = if is_bool(&value, true) {
                            button.flag(other).map_err(markup_err)?
                        } else if left_out(&value) {
                            button
                        } else {
                            button.attr(other, value.to_string()).map_err(markup_err)?
                        };
                    }
                }
            }
            if !nonce_given && let Some(nonce) = laravel::view::csp_nonce() {
                button = button.nonce(nonce);
            }
            Ok(Value::from_safe_string(button.render()))
        },
    );

    let v2_sitekey_fn = config.v2_sitekey.clone();
    env.add_function("recaptcha_sitekey", move || {
        v2_sitekey_fn
            .as_ref()
            .map(|k| Value::from(k.as_str()))
            .unwrap_or(Value::UNDEFINED)
    });

    let v3_sitekey_js = config.v3_sitekey.clone();
    let origin_v3 = config.origin.clone();
    let default_v3_locale = config.v3_locale.clone();
    env.add_function("recaptchav3_js", move |kwargs: Kwargs| -> Result<Value, Error> {
        let Some(sitekey) = v3_sitekey_js.as_ref() else {
            return Err(invalid(
                "recaptchav3_js requires a site key: set RECAPTCHAV3_SITEKEY",
            ));
        };
        let mut scripts = html::v3::Scripts::new(sitekey)
            .origin(origin_v3.clone())
            .locale(if default_v3_locale.is_empty() {
                widget_language().unwrap_or_default().to_owned()
            } else {
                default_v3_locale.clone()
            })
            .map_err(markup_err)?;

        let locale_arg: Option<Value> = kwargs.get("locale")?;
        if let Some(val) = locale_arg
            && let Some(loc) = text("locale", val)?
        {
            scripts = scripts.locale(loc).map_err(markup_err)?;
        }

        let mut nonce_given = false;
        if kwargs.has("nonce") {
            nonce_given = true;
            let nonce_val: Value = kwargs.get("nonce")?;
            if let Some(nonce) = text("nonce", nonce_val)? {
                scripts = scripts.nonce(nonce);
            }
        }
        kwargs.assert_all_used()?;

        if !nonce_given && let Some(nonce) = laravel::view::csp_nonce() {
            scripts = scripts.nonce(nonce);
        }
        Ok(Value::from_safe_string(scripts.render()))
    });

    let v3_sitekey_field = config.v3_sitekey.clone();
    env.add_function(
        "recaptchav3_field",
        move |action: String, name: Option<String>, kwargs: Kwargs| -> Result<Value, Error> {
            let Some(sitekey) = v3_sitekey_field.as_ref() else {
                return Err(invalid(
                    "recaptchav3_field requires a site key: set RECAPTCHAV3_SITEKEY",
                ));
            };
            let field_name = name.unwrap_or_else(|| RESPONSE_FIELD.to_owned());
            let mut field = html::v3::Field::new(sitekey, action)
                .map_err(markup_err)?
                .name(&field_name)
                .map_err(markup_err)?;

            let explicit_id: Option<Value> = kwargs.get("id")?;
            if let Some(val) = explicit_id
                && let Some(id) = text("id", val)?
            {
                field = field.id(id).map_err(markup_err)?;
            } else {
                let id = random_field_id(&field_name)?;
                field = field.id(id).map_err(markup_err)?;
            }

            let mut nonce_given = false;
            if kwargs.has("nonce") {
                nonce_given = true;
                let nonce_val: Value = kwargs.get("nonce")?;
                if let Some(nonce) = text("nonce", nonce_val)? {
                    field = field.nonce(nonce);
                }
            }
            kwargs.assert_all_used()?;

            if !nonce_given && let Some(nonce) = laravel::view::csp_nonce() {
                field = field.nonce(nonce);
            }
            Ok(Value::from_safe_string(field.render()))
        },
    );

    let v3_sitekey_fn = config.v3_sitekey.clone();
    env.add_function("recaptchav3_sitekey", move || {
        v3_sitekey_fn
            .as_ref()
            .map(|k| Value::from(k.as_str()))
            .unwrap_or(Value::UNDEFINED)
    });
}

fn random_field_id(field_name: &str) -> Result<String, Error> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|_| invalid("failed to generate random element id for recaptchav3_field"))?;
    let mut suffix = String::with_capacity(16);
    for b in bytes {
        suffix.push(HEX[usize::from(b >> 4)] as char);
        suffix.push(HEX[usize::from(b & 0x0f)] as char);
    }
    let prefix: String = field_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(100)
        .collect();
    Ok(format!("{prefix}-{suffix}"))
}

fn attributes(attrs: Option<Value>, kwargs: &Kwargs) -> Result<Vec<(String, Value)>, Error> {
    let mut out = Vec::new();
    let keyword: Option<Value> = kwargs.get("attrs")?;
    if attrs.is_some() && keyword.is_some() {
        return Err(invalid(
            "`attrs` was passed both positionally and as `attrs={..}`",
        ));
    }
    if let Some(pairs) = mapping(attrs)?.or(mapping(keyword)?) {
        out.extend(pairs);
    }
    for name in kwargs.args() {
        if name == "attrs" {
            continue;
        }
        out.push((name.replace('_', "-"), kwargs.get(name)?));
    }
    kwargs.assert_all_used()?;
    for (idx, (name, _)) in out.iter().enumerate() {
        if out[..idx].iter().any(|(seen, _)| seen == name) {
            return Err(markup_err(MarkupError::DuplicateAttribute));
        }
    }
    Ok(out)
}

fn mapping(attrs: Option<Value>) -> Result<Option<Vec<(String, Value)>>, Error> {
    match attrs {
        None => Ok(None),
        Some(v) if v.is_undefined() || v.is_none() => Ok(None),
        Some(v) => serde::Deserialize::deserialize(v)
            .map(|Pairs(pairs)| Some(pairs))
            .map_err(|_| invalid("`attrs` must be a mapping of attribute names to values")),
    }
}

struct Pairs(Vec<(String, Value)>);

impl<'de> serde::Deserialize<'de> for Pairs {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct InOrder;
        impl<'de> serde::de::Visitor<'de> for InOrder {
            type Value = Pairs;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a mapping of attribute names to values")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut pairs = Vec::new();
                while let Some(pair) = map.next_entry()? {
                    pairs.push(pair);
                }
                Ok(Pairs(pairs))
            }
        }
        deserializer.deserialize_map(InOrder)
    }
}

fn is_bool(value: &Value, expected: bool) -> bool {
    value.kind() == ValueKind::Bool && value.is_true() == expected
}

fn left_out(value: &Value) -> bool {
    value.is_none() || value.is_undefined() || is_bool(value, false)
}

fn text(name: &str, value: Value) -> Result<Option<String>, Error> {
    if left_out(&value) {
        Ok(None)
    } else if is_bool(&value, true) {
        Err(invalid(&format!("`{name}` requires a value, not `true`")))
    } else {
        Ok(Some(value.to_string()))
    }
}

fn invalid(msg: &str) -> Error {
    Error::new(ErrorKind::InvalidOperation, msg.to_owned())
}

fn markup_err(err: MarkupError) -> Error {
    Error::new(ErrorKind::InvalidOperation, err.to_string())
}

// https://developers.google.com/recaptcha/docs/language
fn widget_language() -> Option<&'static str> {
    const SUPPORTED: &str = "af sq am ar hy as az eu be bn bg my ca zh-HK zh-CN zh-TW hr cs da nl en-GB en et fil fi fr fr-CA gl ka de de-AT de-CH el gu iw hi hu is id ga it ja kn kk km ko ky lo lv lt mk ms ml mr mn ne no or fa pl pt pt-BR pt-PT ro ru sr si sk sl es es-419 sw sv ta te th tr uk ur uz vi cy zu";
    laravel::context::Context::current()?;
    let tag = laravel::lang::locale().replace('_', "-");
    let base = tag.split('-').next()?;
    if base.eq_ignore_ascii_case("he") {
        return Some("iw");
    }
    SUPPORTED
        .split_whitespace()
        .find(|code| code.eq_ignore_ascii_case(&tag))
        .or_else(|| {
            SUPPORTED
                .split_whitespace()
                .find(|code| code.eq_ignore_ascii_case(base))
        })
}
