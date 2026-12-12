<?php

declare(strict_types=1);

namespace Conformance;

use Anhskohbo\NoCaptcha\Facades\NoCaptcha as NoCaptchaFacade;
use Anhskohbo\NoCaptcha\NoCaptcha;
use Anhskohbo\NoCaptcha\NoCaptchaServiceProvider;
use GuzzleHttp\Client;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Request as PsrRequest;
use GuzzleHttp\Psr7\Response;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Lunaweb\RecaptchaV3\Facades\RecaptchaV3 as RecaptchaV3Facade;
use Lunaweb\RecaptchaV3\Providers\RecaptchaV3ServiceProvider;
use Lunaweb\RecaptchaV3\RecaptchaV3;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use ReflectionProperty;

/**
 * Generates the shared PHP parity fixtures in conformance/fixtures from
 * anhskohbo/no-captcha 3.8.0 and josiasmontag/laravel-recaptchav3 1.0.5.
 *
 * Every HTTP call is served by a Guzzle MockHandler with a history middleware;
 * nothing contacts the network and every key is synthetic.
 */
final class GenerateTest extends TestCase
{
    private const ROOT = __DIR__.'/../..';

    public const FRAGMENTS = self::ROOT.'/fixtures/.fragments';

    public const APP_KEY = 'base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=';

    public const V2_SECRET = 'synthetic-v2-secret';

    public const V2_SITEKEY = 'synthetic-v2-sitekey';

    public const V3_SECRET = 'synthetic-v3-secret';

    public const V3_SITEKEY = 'synthetic-v3-sitekey';

    protected function getPackageProviders($app): array
    {
        return [
            NoCaptchaServiceProvider::class,
            RecaptchaV3ServiceProvider::class,
        ];
    }

    protected function getPackageAliases($app): array
    {
        return [
            'NoCaptcha' => NoCaptchaFacade::class,
            'RecaptchaV3' => RecaptchaV3Facade::class,
        ];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', self::APP_KEY);
        $app['config']->set('app.url', 'http://localhost');
        $app['config']->set('app.locale', 'en');
        $app['config']->set('app.fallback_locale', 'en');
        $app['config']->set('app.timezone', 'UTC');
        $app['config']->set('cache.default', 'array');
        $app['config']->set('session.driver', 'array');
    }

    /** @return array<string, array{string, array<string, mixed>}> */
    public static function cases(): array
    {
        $out = [];
        $files = glob(self::ROOT.'/cases/*.json') ?: [];
        sort($files);
        foreach ($files as $file) {
            $group = json_decode((string) file_get_contents($file), true, 512, JSON_THROW_ON_ERROR);
            foreach ($group['cases'] as $case) {
                $out[$group['group'].':'.$case['id']] = [$group['group'], $case];
            }
        }

        return $out;
    }

    #[DataProvider('cases')]
    public function test_case(string $group, array $case): void
    {
        $result = match ($group) {
            'nocaptcha_html' => $this->runNocaptchaHtml($case),
            'nocaptcha_verify' => $this->runNocaptchaVerify($case),
            'nocaptcha_laravel' => $this->runNocaptchaLaravel($case),
            'v3_html' => $this->runV3Html($case),
            'v3_verify' => $this->runV3Verify($case),
            'v3_laravel' => $this->runV3Laravel($case),
            default => throw new \RuntimeException("Unknown group: {$group}"),
        };

        $dir = self::FRAGMENTS.'/'.$group;
        if (! is_dir($dir)) {
            mkdir($dir, 0777, true);
        }

        $json = json_encode(
            ['case' => $case] + $result,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR
        );
        file_put_contents($dir.'/'.$case['id'].'.json', $json."\n");
        $this->assertSame($case['id'], json_decode($json, true, 512, JSON_THROW_ON_ERROR)['case']['id']);
    }

    // ---------------------------------------------------------------- helpers

    /**
     * @param list<Response|\Throwable> $queue
     * @param array<int, array<string, mixed>> $history
     */
    private function makeGuzzle(array $queue, array &$history): Client
    {
        $mock = new MockHandler($queue);
        $stack = HandlerStack::create($mock);
        $stack->push(Middleware::history($history));

        return new Client(['handler' => $stack]);
    }

    private function injectNoCaptchaHttp(NoCaptcha $captcha, Client $client): void
    {
        $prop = new ReflectionProperty(NoCaptcha::class, 'http');
        $prop->setValue($captcha, $client);
    }

    /**
     * @param array<int, array<string, mixed>> $history
     * @return list<array<string, mixed>>
     */
    private function summarizeHistory(array $history): array
    {
        $requests = [];
        foreach ($history as $entry) {
            /** @var \Psr\Http\Message\RequestInterface $req */
            $req = $entry['request'];
            $body = (string) $req->getBody();
            $parsed = [];
            parse_str($body, $parsed);
            $requests[] = [
                'method' => $req->getMethod(),
                'uri' => (string) $req->getUri(),
                'content_type' => $req->getHeaderLine('Content-Type'),
                'raw_body' => $body,
                'form_fields' => $parsed,
            ];
        }

        return $requests;
    }

    /**
     * @return list<Response|\Throwable>
     */
    private function queueForCase(array $case): array
    {
        if (($case['http_error'] ?? null) === 'connect') {
            return [new ConnectException('simulated connection failure', new PsrRequest('POST', NoCaptcha::VERIFY_URL))];
        }
        if (array_key_exists('http_status', $case)) {
            return [new Response((int) $case['http_status'], ['Content-Type' => 'application/json'], (string) ($case['http_body'] ?? ''))];
        }

        return [];
    }

    // ---------------------------------------------------------------- nocaptcha_html

    private function runNocaptchaHtml(array $case): array
    {
        $sitekey = array_key_exists('sitekey', $case) ? $case['sitekey'] : self::V2_SITEKEY;
        $captcha = new NoCaptcha(self::V2_SECRET, $sitekey);

        return match ($case['op']) {
            'constants' => [
                'output' => [
                    'client_api' => NoCaptcha::CLIENT_API,
                    'verify_url' => NoCaptcha::VERIFY_URL,
                ],
            ],
            'js_link' => [
                'output' => $this->callJsLink($captcha, $case),
            ],
            'render_js' => [
                'output' => $this->callRenderJs($captcha, $case),
            ],
            'display' => [
                'output' => $captcha->display($case['attributes'] ?? []),
            ],
            'display_widget' => [
                'output' => $captcha->displayWidget($case['attributes'] ?? []),
            ],
            'display_submit' => [
                'output' => $this->callDisplaySubmit($captcha, $case),
            ],
            default => throw new \RuntimeException("Unknown op: {$case['op']}"),
        };
    }

    private function callJsLink(NoCaptcha $captcha, array $case): string
    {
        if (array_key_exists('onload', $case)) {
            return $captcha->getJsLink($case['lang'] ?? null, (bool) ($case['callback'] ?? false), (string) $case['onload']);
        }
        if (array_key_exists('callback', $case)) {
            return $captcha->getJsLink($case['lang'] ?? null, (bool) $case['callback']);
        }
        if (array_key_exists('lang', $case)) {
            return $captcha->getJsLink($case['lang']);
        }

        return $captcha->getJsLink();
    }

    private function callRenderJs(NoCaptcha $captcha, array $case): string
    {
        if (array_key_exists('onload', $case)) {
            return $captcha->renderJs($case['lang'] ?? null, (bool) ($case['callback'] ?? false), (string) $case['onload']);
        }
        if (array_key_exists('callback', $case)) {
            return $captcha->renderJs($case['lang'] ?? null, (bool) $case['callback']);
        }
        if (array_key_exists('lang', $case)) {
            return $captcha->renderJs($case['lang']);
        }

        return $captcha->renderJs();
    }

    private function callDisplaySubmit(NoCaptcha $captcha, array $case): string
    {
        if (array_key_exists('attributes', $case)) {
            return $captcha->displaySubmit((string) $case['form_id'], (string) ($case['text'] ?? 'submit'), $case['attributes']);
        }
        if (array_key_exists('text', $case)) {
            return $captcha->displaySubmit((string) $case['form_id'], (string) $case['text']);
        }

        return $captcha->displaySubmit((string) $case['form_id']);
    }

    // ---------------------------------------------------------------- nocaptcha_verify

    private function runNocaptchaVerify(array $case): array
    {
        $secret = array_key_exists('secret', $case) ? $case['secret'] : self::V2_SECRET;
        $captcha = new NoCaptcha($secret, self::V2_SITEKEY);
        $history = [];

        if ($case['op'] === 'verify_cache') {
            $client = $this->makeGuzzle([new Response(200, ['Content-Type' => 'application/json'], '{"success":true}')], $history);
            $this->injectNoCaptchaHttp($captcha, $client);
            $first = $captcha->verifyResponse($case['token']);
            $second = $captcha->verifyResponse($case['token']);

            return [
                'output' => [
                    'first' => $first,
                    'second' => $second,
                    'http_requests' => count($history),
                ],
                'requests' => $this->summarizeHistory($history),
            ];
        }

        if ($case['op'] === 'verify_redirect') {
            $client = $this->makeGuzzle([
                new Response(302, ['Location' => 'https://example.test/redirected']),
                new Response(200, ['Content-Type' => 'application/json'], '{"success":true}'),
            ], $history);
            $this->injectNoCaptchaHttp($captcha, $client);
            $result = $captcha->verifyResponse($case['token']);

            return [
                'output' => [
                    'passed' => $result,
                    'http_requests' => count($history),
                ],
                'requests' => $this->summarizeHistory($history),
            ];
        }

        $client = $this->makeGuzzle($this->queueForCase($case), $history);
        $this->injectNoCaptchaHttp($captcha, $client);

        if ($case['op'] === 'verify_request') {
            $payload = $case['token'] === null ? [] : ['g-recaptcha-response' => $case['token']];
            $request = Request::create('/submit', 'POST', $payload, [], [], ['REMOTE_ADDR' => $case['remote_ip'] ?? '127.0.0.1']);
            $passed = $captcha->verifyRequest($request);

            return [
                'output' => [
                    'passed' => $passed,
                    'http_requests' => count($history),
                ],
                'requests' => $this->summarizeHistory($history),
            ];
        }

        try {
            $passed = $captcha->verifyResponse($case['token'], $case['remote_ip'] ?? null);

            return [
                'output' => [
                    'passed' => $passed,
                    'exception' => null,
                    'http_requests' => count($history),
                ],
                'requests' => $this->summarizeHistory($history),
            ];
        } catch (\Throwable $e) {
            return [
                'output' => [
                    'passed' => null,
                    'exception' => get_class($e),
                    'http_requests' => count($history),
                ],
                'requests' => $this->summarizeHistory($history),
            ];
        }
    }

    // ---------------------------------------------------------------- nocaptcha_laravel

    private function runNocaptchaLaravel(array $case): array
    {
        return match ($case['op']) {
            'config_defaults' => [
                'output' => config('captcha'),
            ],
            'provider_singleton' => (function (): array {
                config([
                    'captcha.secret' => self::V2_SECRET,
                    'captcha.sitekey' => self::V2_SITEKEY,
                ]);
                $first = $this->app->make('captcha');
                $second = $this->app->make('captcha');
                $facadeRoot = NoCaptchaFacade::getFacadeRoot();

                return [
                    'output' => [
                        'class' => get_class($first),
                        'same_instance' => $first === $second,
                        'facade_matches_singleton' => $facadeRoot === $first,
                    ],
                ];
            })(),
            'form_macro_absent' => [
                'output' => [
                    'form_bound' => $this->app->bound('form'),
                ],
            ],
            'rule' => (function () use ($case): array {
                config([
                    'captcha.secret' => self::V2_SECRET,
                    'captcha.sitekey' => self::V2_SITEKEY,
                ]);
                $history = [];
                $captcha = new NoCaptcha(self::V2_SECRET, self::V2_SITEKEY);
                $this->injectNoCaptchaHttp($captcha, $this->makeGuzzle($this->queueForCase($case), $history));
                $this->app->instance('captcha', $captcha);

                $v = Validator::make(
                    $case['input'],
                    ['g-recaptcha-response' => $case['rules']],
                    $case['messages'] ?? []
                );

                return [
                    'output' => [
                        'passes' => $v->passes(),
                        'errors' => $v->errors()->toArray(),
                        'http_requests' => count($history),
                    ],
                    'requests' => $this->summarizeHistory($history),
                ];
            })(),
            'facade_mock' => (function () use ($case): array {
                NoCaptchaFacade::shouldReceive('verifyResponse')
                    ->once()
                    ->with('mocked-v2-token', '127.0.0.1')
                    ->andReturn((bool) $case['mock_return']);

                $v = Validator::make(
                    ['g-recaptcha-response' => 'mocked-v2-token'],
                    ['g-recaptcha-response' => 'required|captcha']
                );

                return [
                    'output' => [
                        'passes' => $v->passes(),
                        'errors' => $v->errors()->toArray(),
                    ],
                ];
            })(),
            default => throw new \RuntimeException("Unknown op: {$case['op']}"),
        };
    }

    // ---------------------------------------------------------------- v3_html

    private function runV3Html(array $case): array
    {
        if (array_key_exists('app_locale', $case)) {
            $this->app->setLocale((string) $case['app_locale']);
        }
        config([
            'recaptchav3.origin' => array_key_exists('origin', $case) ? $case['origin'] : 'https://www.google.com/recaptcha',
            'recaptchav3.sitekey' => array_key_exists('sitekey', $case) ? $case['sitekey'] : self::V3_SITEKEY,
            'recaptchav3.secret' => self::V3_SECRET,
            'recaptchav3.locale' => array_key_exists('locale', $case) ? $case['locale'] : '',
        ]);
        $this->app->forgetInstance(RecaptchaV3::class);
        RecaptchaV3Facade::clearResolvedInstances();

        /** @var RecaptchaV3 $v3 */
        $v3 = $this->app->make(RecaptchaV3::class);

        if ($case['op'] === 'sitekey') {
            return ['output' => $v3->sitekey()];
        }
        if ($case['op'] === 'init_js') {
            return ['output' => $v3->initJs()];
        }
        if ($case['op'] === 'field') {
            $name = $case['name'] ?? 'g-recaptcha-response';
            $raw = array_key_exists('name', $case)
                ? $v3->field((string) $case['action'], (string) $case['name'])
                : $v3->field((string) $case['action']);

            // Normalize uniqid() deterministically while verifying prefix and consistency.
            $prefix = $name.'-';
            $quoted = preg_quote($prefix, '/');
            $matched = preg_match('/id="('.$quoted.'[0-9a-f]{13})"/', $raw, $m);
            $this->assertSame(1, $matched, 'field() must emit uniqid id with expected prefix');
            $generatedId = $m[1];
            $normalized = str_replace($generatedId, $name.'-<UNIQID>', $raw);

            return [
                'output' => [
                    'field_name' => $name,
                    'id_prefix' => $prefix,
                    'id_in_script_matches_input' => str_contains($raw, "document.getElementById('{$generatedId}').value = token;"),
                    'html_normalized' => $normalized,
                ],
            ];
        }

        throw new \RuntimeException("Unknown op: {$case['op']}");
    }

    // ---------------------------------------------------------------- v3_verify

    private function runV3Verify(array $case): array
    {
        config([
            'recaptchav3.origin' => $case['origin'] ?? 'https://www.google.com/recaptcha',
            'recaptchav3.sitekey' => self::V3_SITEKEY,
            'recaptchav3.secret' => array_key_exists('secret', $case) ? $case['secret'] : self::V3_SECRET,
            'recaptchav3.locale' => '',
        ]);
        $this->app->forgetInstance(RecaptchaV3::class);
        RecaptchaV3Facade::clearResolvedInstances();

        $history = [];
        if ($case['op'] === 'verify_redirect') {
            $client = $this->makeGuzzle([
                new Response(302, ['Location' => 'https://example.test/redirected']),
                new Response(200, ['Content-Type' => 'application/json'], '{"success":true,"score":0.9,"action":"register"}'),
            ], $history);
            $this->app->instance(Client::class, $client);
            $res = RecaptchaV3Facade::verify($case['token'], $case['action'] ?? null);

            return [
                'output' => [
                    'result' => $res,
                    'result_type' => get_debug_type($res),
                    'http_requests' => count($history),
                ],
                'requests' => $this->summarizeHistory($history),
            ];
        }

        $client = $this->makeGuzzle($this->queueForCase($case), $history);
        $this->app->instance(Client::class, $client);

        try {
            $res = array_key_exists('action', $case)
                ? RecaptchaV3Facade::verify($case['token'], $case['action'])
                : RecaptchaV3Facade::verify($case['token']);

            return [
                'output' => [
                    'result' => $res,
                    'result_type' => get_debug_type($res),
                    'exception' => null,
                    'http_requests' => count($history),
                ],
                'requests' => $this->summarizeHistory($history),
            ];
        } catch (\Throwable $e) {
            return [
                'output' => [
                    'result' => null,
                    'result_type' => null,
                    'exception' => get_class($e),
                    'http_requests' => count($history),
                ],
                'requests' => $this->summarizeHistory($history),
            ];
        }
    }

    // ---------------------------------------------------------------- v3_laravel

    private function runV3Laravel(array $case): array
    {
        return match ($case['op']) {
            'config_defaults' => [
                'output' => config('recaptchav3'),
            ],
            'provider_singleton' => (function (): array {
                config([
                    'recaptchav3.secret' => self::V3_SECRET,
                    'recaptchav3.sitekey' => self::V3_SITEKEY,
                ]);
                $this->app->forgetInstance(RecaptchaV3::class);
                RecaptchaV3Facade::clearResolvedInstances();
                $first = $this->app->make(RecaptchaV3::class);
                $second = $this->app->make(RecaptchaV3::class);
                $facadeRoot = RecaptchaV3Facade::getFacadeRoot();

                return [
                    'output' => [
                        'class' => get_class($first),
                        'same_instance' => $first === $second,
                        'facade_matches_singleton' => $facadeRoot === $first,
                    ],
                ];
            })(),
            'rule' => (function () use ($case): array {
                config([
                    'recaptchav3.origin' => 'https://www.google.com/recaptcha',
                    'recaptchav3.secret' => self::V3_SECRET,
                    'recaptchav3.sitekey' => self::V3_SITEKEY,
                    'recaptchav3.locale' => '',
                ]);
                $this->app->forgetInstance(RecaptchaV3::class);
                RecaptchaV3Facade::clearResolvedInstances();

                $history = [];
                $this->app->instance(Client::class, $this->makeGuzzle($this->queueForCase($case), $history));

                $v = Validator::make(
                    $case['input'],
                    ['g-recaptcha-response' => $case['rules']],
                    $case['messages'] ?? []
                );

                return [
                    'output' => [
                        'passes' => $v->passes(),
                        'errors' => $v->errors()->toArray(),
                        'http_requests' => count($history),
                    ],
                    'requests' => $this->summarizeHistory($history),
                ];
            })(),
            'facade_mock' => (function () use ($case): array {
                RecaptchaV3Facade::shouldReceive('verify')
                    ->once()
                    ->with('mocked-v3-token', (string) $case['action'])
                    ->andReturn($case['mock_return']);

                $rule = 'required|recaptchav3:'.$case['action'].','.$case['min_score'];
                $v = Validator::make(
                    ['g-recaptcha-response' => 'mocked-v3-token'],
                    ['g-recaptcha-response' => $rule]
                );

                return [
                    'output' => [
                        'passes' => $v->passes(),
                        'errors' => $v->errors()->toArray(),
                    ],
                ];
            })(),
            default => throw new \RuntimeException("Unknown op: {$case['op']}"),
        };
    }
}
