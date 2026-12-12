#!/usr/bin/env sh
# Regenerates conformance/fixtures from anhskohbo/no-captcha 3.8.0 and
# josiasmontag/laravel-recaptchav3 1.0.5. Run through `scripts/kit parity regenerate`.
set -eu
cd "$(dirname "$0")/php"
composer install --no-interaction --no-progress --quiet
vendor/bin/phpunit --do-not-record-test-run-history
php assemble.php
