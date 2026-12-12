//! The service provider.
//!
//! PHP equivalents: `NoCaptchaServiceProvider` and `RecaptchaV3ServiceProvider`.

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel_rust_recaptcha_core::RESPONSE_FIELD;

#[cfg(feature = "minijinja")]
use crate::views;
use crate::{RecaptchaClient, RecaptchaConfig};

/// Registers the `recaptcha` configuration section, the shared [`RecaptchaClient`] singleton,
/// `dont_flash` protection for `g-recaptcha-response`, and MiniJinja template helpers.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_recaptcha::RecaptchaServiceProvider;
///
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(RecaptchaServiceProvider::new());
/// });
/// ```
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct RecaptchaServiceProvider;

impl RecaptchaServiceProvider {
    /// Creates a new [`RecaptchaServiceProvider`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl ServiceProvider for RecaptchaServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|app: Container| async move {
            let config = app.config().section::<RecaptchaConfig>().clone();
            RecaptchaClient::new(config).map_err(|err| laravel::abort_with(500, err.to_string()))
        });

        app.errors().dont_flash([RESPONSE_FIELD.to_owned()]);

        #[cfg(feature = "minijinja")]
        {
            let cfg = app.config().section::<RecaptchaConfig>();
            let view_config = views::ViewConfig {
                v2_sitekey: cfg.v2_sitekey.clone(),
                v3_sitekey: cfg.v3_sitekey.clone(),
                origin: cfg.parsed_origin().unwrap_or_default(),
                v3_locale: cfg.v3_locale.clone(),
            };
            app.views()
                .minijinja(move |env| views::register(env, &view_config));
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let production = app.config().app.env.is_production();
        let config = app.config().section::<RecaptchaConfig>();
        config
            .validate(production)
            .map_err(|err| laravel::abort_with(500, err.to_string()))?;
        // Resolve the client during boot so transport construction failures surface early.
        app.resolve::<RecaptchaClient>().await?;
        Ok(())
    }
}
