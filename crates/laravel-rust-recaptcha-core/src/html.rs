//! Safe HTML and script helpers for reCAPTCHA v2 (`anhskohbo/no-captcha`) and reCAPTCHA v3
//! (`josiasmontag/laravel-recaptchav3`).
//!
//! Every site key, attribute value, URL, button label, and inline script literal is validated or
//! escaped before rendering.

use crate::{Error, MAX_IDENTIFIER_BYTES};

/// Escapes HTML text and double-quoted attribute values (`&`, `<`, `>`, `"`, `'`).
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes a string for safe inclusion inside a single-quoted JavaScript string literal within a
/// `<script>` block (also neutralizing `</script>`, `<!--`, and line separators).
#[must_use]
pub fn escape_js_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

fn validate_callback_name(name: &str) -> Result<(), Error> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_IDENTIFIER_BYTES {
        return Err(Error::InvalidCallbackName);
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(Error::InvalidCallbackName);
    }
    if !bytes[1..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') {
        return Err(Error::InvalidCallbackName);
    }
    Ok(())
}

fn validate_locale(locale: &str) -> Result<(), Error> {
    if locale.len() > 64 || !locale.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::InvalidLocale);
    }
    Ok(())
}

fn validate_form_id(form_id: &str) -> Result<(), Error> {
    let bytes = form_id.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_IDENTIFIER_BYTES
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(Error::InvalidFormId);
    }
    Ok(())
}

fn validate_action(action: &str) -> Result<(), Error> {
    let bytes = action.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_IDENTIFIER_BYTES
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'/'))
    {
        return Err(Error::InvalidAction);
    }
    Ok(())
}

fn validate_field_name(name: &str) -> Result<(), Error> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_IDENTIFIER_BYTES
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.'))
    {
        return Err(Error::InvalidFieldName);
    }
    Ok(())
}

fn validate_element_id(id: &str) -> Result<(), Error> {
    let bytes = id.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_IDENTIFIER_BYTES
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(Error::InvalidElementId);
    }
    Ok(())
}

fn is_valid_attr_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_IDENTIFIER_BYTES {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

#[derive(Clone, Copy)]
struct AttrPolicy {
    allowed: &'static [&'static str],
    reserved: &'static [&'static str],
    callback_attrs: &'static [&'static str],
    allow_data_prefix: bool,
    allow_aria_prefix: bool,
}

fn check_allowed_attr<'a>(
    policy: AttrPolicy,
    name: &str,
    value: Option<&str>,
    existing: impl Iterator<Item = &'a str>,
) -> Result<(), Error> {
    if !is_valid_attr_name(name) {
        return Err(Error::InvalidAttributeName);
    }
    if policy.reserved.contains(&name) {
        return Err(Error::ReservedAttribute);
    }
    if name.starts_with("on") {
        return Err(Error::DisallowedAttribute);
    }
    let permitted = policy.allowed.contains(&name)
        || (policy.allow_data_prefix && name.starts_with("data-") && name.len() > 5)
        || (policy.allow_aria_prefix && name.starts_with("aria-") && name.len() > 5);
    if !permitted {
        return Err(Error::DisallowedAttribute);
    }
    if existing.into_iter().any(|seen| seen == name) {
        return Err(Error::DuplicateAttribute);
    }
    if policy.callback_attrs.contains(&name) {
        let cb = value.ok_or(Error::InvalidCallbackName)?;
        validate_callback_name(cb)?;
    }
    Ok(())
}

/// reCAPTCHA v2 HTML and script helpers (`anhskohbo/no-captcha`).
pub mod v2 {
    use url::form_urlencoded;

    use super::{
        AttrPolicy, check_allowed_attr, escape_html, escape_js_string, validate_callback_name,
        validate_form_id, validate_locale,
    };
    use crate::{Error, Origin, SiteKey};

    /// The default onload callback function name. PHP: `NoCaptcha::getJsLink()` (`'onloadCallBack'`).
    pub const DEFAULT_ONLOAD_CALLBACK: &str = "onloadCallBack";

    const SCRIPT_POLICY: AttrPolicy = AttrPolicy {
        allowed: &["id", "crossorigin", "referrerpolicy", "integrity"],
        reserved: &["src", "async", "defer", "nonce"],
        callback_attrs: &[],
        allow_data_prefix: true,
        allow_aria_prefix: false,
    };

    const WIDGET_POLICY: AttrPolicy = AttrPolicy {
        allowed: &["id", "class", "title", "dir", "lang", "tabindex", "role"],
        reserved: &["data-sitekey"],
        callback_attrs: &["data-callback", "data-expired-callback", "data-error-callback"],
        allow_data_prefix: true,
        allow_aria_prefix: true,
    };

    const SUBMIT_POLICY: AttrPolicy = AttrPolicy {
        allowed: &[
            "id", "class", "name", "value", "type", "title", "dir", "lang", "tabindex", "role", "disabled",
        ],
        reserved: &["data-sitekey"],
        callback_attrs: &["data-callback", "data-expired-callback", "data-error-callback"],
        allow_data_prefix: true,
        allow_aria_prefix: true,
    };

    /// Builds the reCAPTCHA v2 script URL (`{origin}/api.js?...`).
    ///
    /// PHP: `NoCaptcha::getJsLink($lang = null, $callback = false, $onLoadClass = 'onloadCallBack')`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidCallbackName`] or [`Error::InvalidLocale`].
    pub fn js_link(
        origin: &Origin,
        lang: Option<&str>,
        explicit_callback: Option<&str>,
    ) -> Result<String, Error> {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        if let Some(callback) = explicit_callback {
            validate_callback_name(callback)?;
            ser.append_pair("render", "explicit");
            ser.append_pair("onload", callback);
        }
        if let Some(lang) = lang
            && !lang.is_empty()
        {
            validate_locale(lang)?;
            ser.append_pair("hl", lang);
        }
        let query = ser.finish();
        Ok(format!("{}?{query}", origin.script_url()))
    }

    /// Builder for the reCAPTCHA v2 `<script>` tag. PHP: `NoCaptcha::renderJs()`.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Scripts {
        origin: Origin,
        lang: Option<String>,
        explicit_callback: Option<String>,
        nonce: Option<String>,
        attrs: Vec<(String, Option<String>)>,
    }

    impl Scripts {
        /// Default `<script src="https://www.google.com/recaptcha/api.js?" async defer></script>\n`.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Sets the reCAPTCHA base origin.
        #[must_use]
        pub fn origin(mut self, origin: Origin) -> Self {
            self.origin = origin;
            self
        }

        /// Sets the `hl` language parameter. Empty strings are omitted, matching PHP.
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidLocale`] if `lang` is not valid printable ASCII.
        pub fn lang(mut self, lang: impl Into<String>) -> Result<Self, Error> {
            let lang = lang.into();
            if lang.is_empty() {
                self.lang = None;
                return Ok(self);
            }
            validate_locale(&lang)?;
            self.lang = Some(lang);
            Ok(self)
        }

        /// Enables explicit rendering (`render=explicit&onload=onloadCallBack`).
        #[must_use]
        pub fn explicit(mut self) -> Self {
            self.explicit_callback = Some(DEFAULT_ONLOAD_CALLBACK.to_owned());
            self
        }

        /// Enables explicit rendering with a custom onload callback identifier.
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidCallbackName`] if `callback` is not a valid JS identifier.
        pub fn explicit_callback(mut self, callback: impl Into<String>) -> Result<Self, Error> {
            let callback = callback.into();
            validate_callback_name(&callback)?;
            self.explicit_callback = Some(callback);
            Ok(self)
        }

        /// Sets a Content Security Policy `nonce` attribute on the `<script>` tag.
        #[must_use]
        pub fn nonce(mut self, nonce: impl Into<String>) -> Self {
            self.nonce = Some(nonce.into());
            self
        }

        /// Adds an allowlisted attribute to the `<script>` tag.
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidAttributeName`], [`Error::ReservedAttribute`],
        /// [`Error::DisallowedAttribute`], or [`Error::DuplicateAttribute`].
        pub fn attr(mut self, name: impl Into<String>, value: impl Into<String>) -> Result<Self, Error> {
            let name = name.into();
            let value = value.into();
            check_allowed_attr(
                SCRIPT_POLICY,
                &name,
                Some(&value),
                self.attrs.iter().map(|(k, _)| k.as_str()),
            )?;
            self.attrs.push((name, Some(value)));
            Ok(self)
        }

        /// Adds an allowlisted boolean attribute (no value) to the `<script>` tag.
        ///
        /// # Errors
        ///
        /// As [`attr`](Self::attr).
        pub fn flag(mut self, name: impl Into<String>) -> Result<Self, Error> {
            let name = name.into();
            check_allowed_attr(
                SCRIPT_POLICY,
                &name,
                None,
                self.attrs.iter().map(|(k, _)| k.as_str()),
            )?;
            self.attrs.push((name, None));
            Ok(self)
        }

        /// Returns the script URL without HTML escaping.
        #[must_use]
        pub fn link(&self) -> String {
            // Every field was validated when set, so building the link cannot fail.
            js_link(
                &self.origin,
                self.lang.as_deref(),
                self.explicit_callback.as_deref(),
            )
            .unwrap_or_else(|_| format!("{}?", self.origin.script_url()))
        }

        /// Renders the `<script>` tag with an HTML-escaped `src` attribute and trailing newline.
        #[must_use]
        pub fn render(&self) -> String {
            let mut out = format!("<script src=\"{}\" async defer", escape_html(&self.link()));
            if let Some(nonce) = &self.nonce {
                out.push_str(" nonce=\"");
                out.push_str(&escape_html(nonce));
                out.push('"');
            }
            for (name, value) in &self.attrs {
                out.push(' ');
                out.push_str(name);
                if let Some(value) = value {
                    out.push_str("=\"");
                    out.push_str(&escape_html(value));
                    out.push('"');
                }
            }
            out.push_str("></script>\n");
            out
        }
    }

    /// Builder for the reCAPTCHA v2 checkbox widget `<div>`.
    ///
    /// PHP: `NoCaptcha::display()` and `NoCaptcha::displayWidget()`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Widget {
        site_key: SiteKey,
        attrs: Vec<(String, Option<String>)>,
    }

    impl Widget {
        /// Creates a widget builder for `site_key`.
        #[must_use]
        pub fn new(site_key: &SiteKey) -> Self {
            Self {
                site_key: site_key.clone(),
                attrs: Vec::new(),
            }
        }

        /// Adds an allowlisted attribute (`class` is merged after `g-recaptcha`).
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidAttributeName`], [`Error::ReservedAttribute`],
        /// [`Error::DisallowedAttribute`], [`Error::DuplicateAttribute`], or
        /// [`Error::InvalidCallbackName`].
        pub fn attr(mut self, name: impl Into<String>, value: impl Into<String>) -> Result<Self, Error> {
            let name = name.into();
            let value = value.into();
            check_allowed_attr(
                WIDGET_POLICY,
                &name,
                Some(&value),
                self.attrs.iter().map(|(k, _)| k.as_str()),
            )?;
            self.attrs.push((name, Some(value)));
            Ok(self)
        }

        /// Renders `<div ...></div>` with every attribute value HTML-escaped.
        #[must_use]
        pub fn render(&self) -> String {
            let mut has_class = false;
            let mut out = String::from("<div");
            for (name, value) in &self.attrs {
                out.push(' ');
                out.push_str(name);
                if name == "class" {
                    has_class = true;
                    let merged = merge_class(value.as_deref().unwrap_or(""));
                    out.push_str("=\"");
                    out.push_str(&escape_html(&merged));
                    out.push('"');
                } else if let Some(value) = value {
                    out.push_str("=\"");
                    out.push_str(&escape_html(value));
                    out.push('"');
                }
            }
            out.push_str(" data-sitekey=\"");
            out.push_str(&escape_html(self.site_key.as_str()));
            out.push('"');
            if !has_class {
                out.push_str(" class=\"g-recaptcha\"");
            }
            out.push_str("></div>");
            out
        }
    }

    /// Builder for an invisible reCAPTCHA v2 submit `<button>` and optional submit callback
    /// `<script>`.
    ///
    /// PHP: `NoCaptcha::displaySubmit($formIdentifier, $text = 'submit', $attributes = [])`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SubmitButton {
        site_key: SiteKey,
        form_id: String,
        text: String,
        nonce: Option<String>,
        attrs: Vec<(String, Option<String>)>,
    }

    impl SubmitButton {
        /// Creates an invisible reCAPTCHA submit button targeting `form_id`.
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidFormId`] if `form_id` is empty, longer than 128 bytes, or
        /// contains characters outside `[A-Za-z0-9_-]`.
        pub fn new(site_key: &SiteKey, form_id: impl Into<String>) -> Result<Self, Error> {
            let form_id = form_id.into();
            validate_form_id(&form_id)?;
            Ok(Self {
                site_key: site_key.clone(),
                form_id,
                text: "submit".to_owned(),
                nonce: None,
                attrs: Vec::new(),
            })
        }

        /// Sets the button label inside `<span>...</span>` (HTML-escaped on render).
        #[must_use]
        pub fn text(mut self, text: impl Into<String>) -> Self {
            self.text = text.into();
            self
        }

        /// Sets a Content Security Policy `nonce` on the auto-generated inline `<script>`.
        #[must_use]
        pub fn nonce(mut self, nonce: impl Into<String>) -> Self {
            self.nonce = Some(nonce.into());
            self
        }

        /// Sets a custom `data-callback` JS identifier, omitting the auto-generated inline
        /// `<script>`.
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidCallbackName`] or [`Error::DuplicateAttribute`].
        pub fn callback(self, callback: impl Into<String>) -> Result<Self, Error> {
            self.attr("data-callback", callback)
        }

        /// Adds an allowlisted attribute (`class` is merged after `g-recaptcha`).
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidAttributeName`], [`Error::ReservedAttribute`],
        /// [`Error::DisallowedAttribute`], [`Error::DuplicateAttribute`], or
        /// [`Error::InvalidCallbackName`].
        pub fn attr(mut self, name: impl Into<String>, value: impl Into<String>) -> Result<Self, Error> {
            let name = name.into();
            let value = value.into();
            check_allowed_attr(
                SUBMIT_POLICY,
                &name,
                Some(&value),
                self.attrs.iter().map(|(k, _)| k.as_str()),
            )?;
            self.attrs.push((name, Some(value)));
            Ok(self)
        }

        /// Adds an allowlisted boolean attribute (such as `disabled`).
        ///
        /// # Errors
        ///
        /// As [`attr`](Self::attr).
        pub fn flag(mut self, name: impl Into<String>) -> Result<Self, Error> {
            let name = name.into();
            check_allowed_attr(
                SUBMIT_POLICY,
                &name,
                None,
                self.attrs.iter().map(|(k, _)| k.as_str()),
            )?;
            self.attrs.push((name, None));
            Ok(self)
        }

        /// Renders `<button ...><span>...</span></button>` plus the auto-generated `<script>`
        /// when no custom `data-callback` was supplied.
        #[must_use]
        pub fn render(&self) -> String {
            let has_custom_callback = self.attrs.iter().any(|(k, _)| k == "data-callback");
            let mut has_class = false;

            let mut out = String::from("<button");
            for (name, value) in &self.attrs {
                out.push(' ');
                out.push_str(name);
                if name == "class" {
                    has_class = true;
                    let merged = merge_class(value.as_deref().unwrap_or(""));
                    out.push_str("=\"");
                    out.push_str(&escape_html(&merged));
                    out.push('"');
                } else if let Some(value) = value {
                    out.push_str("=\"");
                    out.push_str(&escape_html(value));
                    out.push('"');
                }
            }

            let generated_fn = if has_custom_callback {
                None
            } else {
                let fn_name = submit_callback_name(&self.form_id);
                out.push_str(" data-callback=\"");
                out.push_str(&escape_html(&fn_name));
                out.push('"');
                Some(fn_name)
            };

            out.push_str(" data-sitekey=\"");
            out.push_str(&escape_html(self.site_key.as_str()));
            out.push('"');
            if !has_class {
                out.push_str(" class=\"g-recaptcha\"");
            }
            out.push_str("><span>");
            out.push_str(&escape_html(&self.text));
            out.push_str("</span></button>");

            if let Some(fn_name) = generated_fn {
                out.push_str("<script");
                if let Some(nonce) = &self.nonce {
                    out.push_str(" nonce=\"");
                    out.push_str(&escape_html(nonce));
                    out.push('"');
                }
                out.push_str(">function ");
                out.push_str(&fn_name);
                out.push_str("(){document.getElementById(\"");
                out.push_str(&escape_js_string(&self.form_id));
                out.push_str("\").submit();}</script>");
            }

            out
        }
    }

    /// Builds an injective, collision-free JavaScript callback identifier for any valid `form_id`
    /// (`[A-Za-z0-9_-]+`): `_` encodes as `__` and `-` encodes as `_d`, so `sign-up`, `signup`,
    /// and `sign_up` always produce distinct callback names while alphanumeric IDs stay
    /// `onSubmit<id>`.
    fn submit_callback_name(form_id: &str) -> String {
        let mut out = String::with_capacity("onSubmit".len() + form_id.len());
        out.push_str("onSubmit");
        for ch in form_id.chars() {
            match ch {
                '_' => out.push_str("__"),
                '-' => out.push_str("_d"),
                _ => out.push(ch),
            }
        }
        out
    }

    fn merge_class(extra: &str) -> String {
        let trimmed = extra.trim();
        if trimmed.is_empty() {
            "g-recaptcha".to_owned()
        } else {
            format!("g-recaptcha {trimmed}")
        }
    }
}

/// reCAPTCHA v3 HTML and script helpers (`josiasmontag/laravel-recaptchav3`).
pub mod v3 {
    use std::sync::atomic::{AtomicU64, Ordering};

    use url::form_urlencoded;

    static NEXT_FIELD_ID: AtomicU64 = AtomicU64::new(1);

    use super::{
        escape_html, escape_js_string, validate_action, validate_element_id, validate_field_name,
        validate_locale,
    };
    use crate::{Error, Origin, RESPONSE_FIELD, SiteKey};

    /// Builder for the reCAPTCHA v3 `<script>` tag. PHP: `RecaptchaV3::initJs()`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Scripts {
        site_key: SiteKey,
        origin: Origin,
        locale: String,
        nonce: Option<String>,
    }

    impl Scripts {
        /// Creates a v3 script builder for `site_key` using Google's default origin and empty
        /// locale.
        #[must_use]
        pub fn new(site_key: &SiteKey) -> Self {
            Self {
                site_key: site_key.clone(),
                origin: Origin::default(),
                locale: String::new(),
                nonce: None,
            }
        }

        /// Sets the reCAPTCHA base origin.
        #[must_use]
        pub fn origin(mut self, origin: Origin) -> Self {
            self.origin = origin;
            self
        }

        /// Sets the `hl` locale query parameter.
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidLocale`] if `locale` contains whitespace, control characters,
        /// non-ASCII bytes, or exceeds 64 bytes.
        pub fn locale(mut self, locale: impl Into<String>) -> Result<Self, Error> {
            let locale = locale.into();
            validate_locale(&locale)?;
            self.locale = locale;
            Ok(self)
        }

        /// Sets a Content Security Policy `nonce` attribute on the `<script>` tag.
        #[must_use]
        pub fn nonce(mut self, nonce: impl Into<String>) -> Self {
            self.nonce = Some(nonce.into());
            self
        }

        /// Returns the script URL without HTML escaping.
        #[must_use]
        pub fn link(&self) -> String {
            let mut ser = form_urlencoded::Serializer::new(String::new());
            ser.append_pair("hl", &self.locale);
            ser.append_pair("render", self.site_key.as_str());
            let query = ser.finish();
            format!("{}?{query}", self.origin.script_url())
        }

        /// Renders `<script src="..."></script>` with HTML-escaped attributes (`&amp;`).
        #[must_use]
        pub fn render(&self) -> String {
            let mut out = format!("<script src=\"{}\"", escape_html(&self.link()));
            if let Some(nonce) = &self.nonce {
                out.push_str(" nonce=\"");
                out.push_str(&escape_html(nonce));
                out.push('"');
            }
            out.push_str("></script>");
            out
        }
    }

    /// Builder for the reCAPTCHA v3 hidden `<input>` and inline token-population `<script>`.
    ///
    /// PHP: `RecaptchaV3::field($action, $name = 'g-recaptcha-response')`.
    ///
    /// Each `Field::new` call receives a unique default element ID so multiple v3 forms on one
    /// page never overwrite each other's hidden input. Call [`id`](Self::id) to supply an explicit
    /// ID.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Field {
        site_key: SiteKey,
        action: String,
        name: String,
        auto_seq: u64,
        id: Option<String>,
        nonce: Option<String>,
    }

    impl Field {
        /// Creates a v3 hidden-field builder for `site_key` and `action`.
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidAction`] if `action` is empty, exceeds 128 bytes, or contains
        /// characters outside `[A-Za-z0-9_/]` (matching Google's v3 action specification).
        pub fn new(site_key: &SiteKey, action: impl Into<String>) -> Result<Self, Error> {
            let action = action.into();
            validate_action(&action)?;
            Ok(Self {
                site_key: site_key.clone(),
                action,
                name: RESPONSE_FIELD.to_owned(),
                auto_seq: NEXT_FIELD_ID.fetch_add(1, Ordering::Relaxed),
                id: None,
                nonce: None,
            })
        }

        /// Overrides the hidden input's `name` attribute (default `g-recaptcha-response`).
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidFieldName`] if `name` is invalid.
        pub fn name(mut self, name: impl Into<String>) -> Result<Self, Error> {
            let name = name.into();
            validate_field_name(&name)?;
            self.name = name;
            Ok(self)
        }

        /// Sets the hidden input's `id` attribute explicitly (must match `^[A-Za-z0-9_-]+$`).
        ///
        /// # Errors
        ///
        /// Returns [`Error::InvalidElementId`] if `id` is invalid.
        pub fn id(mut self, id: impl Into<String>) -> Result<Self, Error> {
            let id = id.into();
            validate_element_id(&id)?;
            self.id = Some(id);
            Ok(self)
        }

        /// Sets a Content Security Policy `nonce` on the inline `<script>` tag.
        #[must_use]
        pub fn nonce(mut self, nonce: impl Into<String>) -> Self {
            self.nonce = Some(nonce.into());
            self
        }

        /// Renders the hidden `<input>` and `<script>` block with escaped HTML attributes and
        /// escaped JavaScript string literals.
        #[must_use]
        pub fn render(&self) -> String {
            let field_id = self.id.clone().unwrap_or_else(|| {
                let prefix = self.name.replace('.', "-");
                format!("{prefix}-{}", self.auto_seq)
            });
            let escaped_name = escape_html(&self.name);
            let escaped_id_html = escape_html(&field_id);
            let escaped_sitekey_js = escape_js_string(self.site_key.as_str());
            let escaped_action_js = escape_js_string(&self.action);
            let escaped_id_js = escape_js_string(&field_id);

            let mut out =
                format!("<input type=\"hidden\" name=\"{escaped_name}\" id=\"{escaped_id_html}\"><script");
            if let Some(nonce) = &self.nonce {
                out.push_str(" nonce=\"");
                out.push_str(&escape_html(nonce));
                out.push('"');
            }
            out.push_str(">\n  grecaptcha.ready(function() {\n      grecaptcha.execute('");
            out.push_str(&escaped_sitekey_js);
            out.push_str("', {action: '");
            out.push_str(&escaped_action_js);
            out.push_str("'}).then(function(token) {\n         document.getElementById('");
            out.push_str(&escaped_id_js);
            out.push_str("').value = token;\n      });\n  });\n  </script>");
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Origin, SiteKey};

    #[test]
    fn v2_js_link_and_scripts_match_expected_structure() {
        let origin = Origin::default();
        assert_eq!(
            v2::js_link(&origin, None, None).unwrap(),
            "https://www.google.com/recaptcha/api.js?"
        );
        assert_eq!(
            v2::js_link(&origin, Some("vi"), None).unwrap(),
            "https://www.google.com/recaptcha/api.js?hl=vi"
        );
        assert_eq!(
            v2::js_link(&origin, None, Some("myOnloadCallback")).unwrap(),
            "https://www.google.com/recaptcha/api.js?render=explicit&onload=myOnloadCallback"
        );
        assert_eq!(
            v2::js_link(&origin, Some("fr"), Some("recaptchaCallback")).unwrap(),
            "https://www.google.com/recaptcha/api.js?render=explicit&onload=recaptchaCallback&hl=fr"
        );

        let rendered = v2::Scripts::new()
            .explicit_callback("myOnloadCallback")
            .unwrap()
            .nonce("n1")
            .render();
        assert_eq!(
            rendered,
            "<script src=\"https://www.google.com/recaptcha/api.js?render=explicit&amp;onload=myOnloadCallback\" async defer nonce=\"n1\"></script>\n"
        );
    }

    #[test]
    fn v2_widget_and_submit_escape_and_validate() {
        let key = SiteKey::new("synthetic-v2-sitekey").unwrap();
        let w = v2::Widget::new(&key)
            .attr("data-theme", "dark\" onclick=\"alert(1)")
            .unwrap()
            .render();
        assert!(w.contains("data-theme=\"dark&quot; onclick=&quot;alert(1)\""));
        assert!(!w.contains("\" onclick=\""));

        assert_eq!(
            v2::Widget::new(&key).attr("onclick", "alert(1)"),
            Err(Error::DisallowedAttribute)
        );
        assert_eq!(
            v2::Widget::new(&key).attr("data-sitekey", "evil"),
            Err(Error::ReservedAttribute)
        );

        let submit = v2::SubmitButton::new(&key, "my-form-id")
            .unwrap()
            .text("<b>Send & Go</b>")
            .nonce("csp-1")
            .render();
        assert!(submit.contains("<span>&lt;b&gt;Send &amp; Go&lt;/b&gt;</span>"));
        assert!(submit.contains("nonce=\"csp-1\""));
        assert!(
            submit.contains(
                "function onSubmitmy_dform_did(){document.getElementById(\"my-form-id\").submit();}"
            )
        );
        // Distinct form IDs with hyphens/underscores never collide on the same global callback.
        let b_hyphen = v2::SubmitButton::new(&key, "sign-up").unwrap().render();
        let b_plain = v2::SubmitButton::new(&key, "signup").unwrap().render();
        let b_under = v2::SubmitButton::new(&key, "sign_up").unwrap().render();
        assert!(b_hyphen.contains("function onSubmitsign_dup()"));
        assert!(b_plain.contains("function onSubmitsignup()"));
        assert!(b_under.contains("function onSubmitsign__up()"));

        assert_eq!(
            v2::SubmitButton::new(&key, "f);alert(1);//"),
            Err(Error::InvalidFormId)
        );
    }

    #[test]
    fn v3_scripts_and_field_escape_and_validate() {
        let key = SiteKey::new("key'\"</script>").unwrap();
        let scripts = v3::Scripts::new(&key).locale("en").unwrap().nonce("n2").render();
        assert!(scripts.contains("&amp;render="));
        assert!(scripts.contains("nonce=\"n2\""));
        assert!(!scripts.contains("</script>\""));

        let field = v3::Field::new(&key, "auth/register_1")
            .unwrap()
            .id("tok-1")
            .unwrap()
            .nonce("n3")
            .render();
        assert!(field.contains("nonce=\"n3\""));
        assert!(field.contains("\\u003c/script\\u003e"));
        assert!(!field.contains("key'\"</script>"));

        // Google's v3 action spec forbids hyphens as well as injection characters.
        assert_eq!(v3::Field::new(&key, "sign-up"), Err(Error::InvalidAction));
        assert_eq!(
            v3::Field::new(&key, "reg'});alert(1);//"),
            Err(Error::InvalidAction)
        );

        // Two default core v3 fields never collide on the same element ID.
        let f1 = v3::Field::new(&key, "login").unwrap().render();
        let f2 = v3::Field::new(&key, "register").unwrap().render();
        let id1 = f1.split("id=\"").nth(1).unwrap().split('"').next().unwrap();
        let id2 = f2.split("id=\"").nth(1).unwrap().split('"').next().unwrap();
        assert_ne!(id1, id2);
        assert!(f1.contains(&format!("getElementById('{id1}')")));
        assert!(f2.contains(&format!("getElementById('{id2}')")));
    }
}
