<?php

/**
 * Standalone zero-dependency PHP 8.1-8.4 test suite for Paymos Crypto Payments (Omeka S 4.x).
 *
 * Covers:
 * - All 20/20 canonical conformance vectors from tests/fixtures/contract.json (plus tampered-body rejection)
 * - Canonical catalog invariants (4 stablecoins + gold-backed XAUT, 13/11 networks, 9 statuses, 18 events, 45 fiats)
 * - HMAC-SHA256 request signing, RFC 3986 path/query validation, active-secret leak prevention, & redaction
 * - Hosted Checkout URL strict allowlist & SSRF base URL validation
 * - Full Paymos Merchant API v1 client live wire contracts, retries, cursor pagination, & RFC 9457 ProblemDetails
 * - Constant-time X-Webhook-Signature verification, dual-secret rotation, replay window, RFC 9112 TE ordering,
 *   & Nginx+PHP-FPM raw header hygiene
 * - Bounded flock-backed FileDedupStore (private per-install dir, symlink/inode TOCTOU protection, no-op dup write)
 * - Isolated subprocess C-1/L-1 check (Module.php + config/module.config.php install/uninstall with ZERO src/ autoloader)
 * - Omeka S Module lifecycle, FormElementManager Csrf initializer order, plugin('messenger') dispatch,
 *   canonical subdirectory webhook URL, WebhookController EventManager + dedup release, & PaymosCheckoutBlock
 *
 * Run with: php tests/run_tests.php
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
    if (!(error_reporting() & $severity)) {
        return false;
    }
    throw new ErrorException($message, 0, $severity, $file, $line);
});

require_once __DIR__ . '/Stubs/OmekaLaminasStubs.php';

spl_autoload_register(static function (string $class): void {
    $prefix = 'PaymosPayments\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    if ($relative === 'Module') {
        $file = dirname(__DIR__) . '/Module.php';
    } else {
        $file = dirname(__DIR__) . '/src/' . str_replace('\\', '/', $relative) . '.php';
    }
    if (is_file($file)) {
        require_once $file;
    }
});

use Laminas\EventManager\Event;
use Laminas\EventManager\EventManager;
use Laminas\EventManager\SharedEventManager;
use Laminas\Form\Element;
use Laminas\Http\PhpEnvironment\Request as PhpEnvironmentRequest;
use Laminas\Http\Request as LaminasRequest;
use Laminas\Mvc\Controller\AbstractController;
use Laminas\Mvc\MvcEvent;
use Laminas\ServiceManager\ServiceLocatorInterface;
use Laminas\View\Renderer\PhpRenderer;
use Omeka\Api\Representation\SitePageBlockRepresentation;
use Omeka\Api\Representation\SitePageRepresentation;
use Omeka\Api\Representation\SiteRepresentation;
use Omeka\Entity\SitePageBlock;
use Omeka\Stdlib\ErrorStore;
use PaymosPayments\Controller\WebhookController;
use PaymosPayments\Form\ConfigForm;
use PaymosPayments\Module;
use PaymosPayments\Paymos\ApiException;
use PaymosPayments\Paymos\Catalog;
use PaymosPayments\Paymos\Client;
use PaymosPayments\Paymos\FileDedupStore;
use PaymosPayments\Paymos\ProblemDetails;
use PaymosPayments\Paymos\Security;
use PaymosPayments\Paymos\Signer;
use PaymosPayments\Paymos\WebhookVerifier;
use PaymosPayments\Service\ConfigFormFactory;
use PaymosPayments\Service\PaymosCheckoutBlockFactory;
use PaymosPayments\Service\PaymosClientFactory;
use PaymosPayments\Service\WebhookControllerFactory;
use PaymosPayments\Service\WebhookVerifierFactory;
use PaymosPayments\Site\BlockLayout\PaymosCheckoutBlock;

final class InMemoryOmekaSettings
{
    /** @var array<string, mixed> */
    public array $values = [];

    public function get(string $id, mixed $default = null): mixed
    {
        return array_key_exists($id, $this->values) ? $this->values[$id] : $default;
    }

    public function set(string $id, mixed $value): void
    {
        $this->values[$id] = $value;
    }

    public function delete(string $id): void
    {
        unset($this->values[$id]);
    }
}

final class InMemoryOmekaAcl
{
    /** @var list<string> */
    public array $resources = [];

    /** @var list<array{role:mixed, resources:mixed, privileges:mixed}> */
    public array $allowedRules = [];

    public function hasResource(string $resource): bool
    {
        return in_array($resource, $this->resources, true);
    }

    public function addResource(string $resource): void
    {
        if (!$this->hasResource($resource)) {
            $this->resources[] = $resource;
        }
    }

    public function allow(mixed $role, mixed $resources = null, mixed $privileges = null): void
    {
        $this->allowedRules[] = [
            'role'       => $role,
            'resources'  => $resources,
            'privileges' => $privileges,
        ];
    }
}

final class InMemoryServiceLocator implements ServiceLocatorInterface
{
    /** @var array<string, mixed> */
    private array $services;

    /** @param array<string, mixed> $services */
    public function __construct(array $services = [])
    {
        $this->services = $services;
    }

    public function set(string $id, mixed $service): void
    {
        $this->services[$id] = $service;
    }

    public function get(string $id)
    {
        if (!array_key_exists($id, $this->services)) {
            throw new RuntimeException("Service not found: {$id}");
        }

        return $this->services[$id];
    }

    public function has(string $id): bool
    {
        return array_key_exists($id, $this->services);
    }
}

final class MockFormElementManager
{
    private ConfigForm $form;

    public function __construct(ConfigForm $form)
    {
        $this->form = $form;
    }

    public function get(string $name): ConfigForm
    {
        return $this->form;
    }
}

final class MockMessenger
{
    /** @var list<string> */
    public array $errors = [];
    public int $formErrorCalls = 0;

    public function addError(string $message): void
    {
        $this->errors[] = $message;
    }

    public function addFormErrors(object $form): void
    {
        // Mirrors Omeka\Mvc\Controller\Plugin\Messenger::addFormErrors expecting non-null labels.
        foreach ($form->getMessages() as $elementName => $messages) {
            if ($form->has($elementName)) {
                $label = $form->get($elementName)->getOption('label');
                if (!is_string($label) || trim($label) === '') {
                    throw new RuntimeException("Form element {$elementName} is missing a non-empty label for Messenger::addFormErrors().");
                }
            }
        }
        $this->formErrorCalls++;
    }
}

final class MockAdminController extends AbstractController
{
}

final class NonCliTestableWebhookController extends WebhookController
{
    /** @var array<string, mixed> */
    public array $mockServer = [];

    /** @var array<string, string>|null */
    public ?array $mockAllHeaders = null;

    public string $mockSapi = 'fpm-fcgi';
    public string $mockBody = '';

    protected function isCliSapi(): bool
    {
        return false;
    }

    protected function collectServerRequestHeaders(): array
    {
        return WebhookVerifier::collectRequestHeaders($this->mockServer, $this->mockAllHeaders, $this->mockSapi);
    }

    protected function readRawBodyFromRequest(mixed $request): string
    {
        return $this->mockBody;
    }
}

final class ThrowingHeadersRequest extends LaminasRequest
{
    public function getHeaders(): \Laminas\Http\Headers
    {
        throw new \InvalidArgumentException('Invalid header value with CR/LF control characters.');
    }
}

$passed = 0;
$failed = 0;

function assertTrue(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException('Assertion failed: ' . $message);
    }
}

function assertFalse(bool $condition, string $message): void
{
    if ($condition) {
        throw new RuntimeException('Assertion failed (expected false): ' . $message);
    }
}

function assertSame(mixed $expected, mixed $actual, string $message): void
{
    if ($expected !== $actual) {
        throw new RuntimeException(
            'Assertion failed: ' . $message
            . ' | expected=' . var_export($expected, true)
            . ' actual=' . var_export($actual, true)
        );
    }
}

function assertThrows(string $exceptionClass, callable $fn, string $message): Throwable
{
    try {
        $fn();
    } catch (Throwable $e) {
        if ($e instanceof $exceptionClass) {
            return $e;
        }
        throw new RuntimeException(
            "Assertion failed ({$message}): expected {$exceptionClass}, got " . $e::class . ': ' . $e->getMessage()
        );
    }
    throw new RuntimeException("Assertion failed ({$message}): expected {$exceptionClass} to be thrown.");
}

function runTest(string $name, callable $fn): void
{
    global $passed, $failed;
    try {
        $fn();
        $passed++;
        echo "[PASS] {$name}\n";
    } catch (Throwable $e) {
        $failed++;
        fwrite(STDERR, "[FAIL] {$name}: {$e->getMessage()}\n");
    }
}

/**
 * Run an isolated PHP CLI subprocess and return [exitCode, combinedOutput].
 *
 * @return array{0:int, 1:string}
 */
function runPhpSubprocess(string $code): array
{
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $proc = proc_open([PHP_BINARY, '-d', 'error_reporting=E_ALL'], $descriptors, $pipes);
    if (!is_resource($proc)) {
        throw new RuntimeException('Failed to spawn PHP subprocess.');
    }
    fwrite($pipes[0], "<?php\n" . $code);
    fclose($pipes[0]);
    $stdout = (string) stream_get_contents($pipes[1]);
    $stderr = (string) stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $exitCode = proc_close($proc);

    return [$exitCode, trim($stdout . ($stderr !== '' ? "\n" . $stderr : ''))];
}

/**
 * @param array<string, mixed> $root
 * @param list<string>         $path
 */
function digPath(array $root, array $path): mixed
{
    $cur = $root;
    foreach ($path as $segment) {
        assertTrue(is_array($cur) && array_key_exists($segment, $cur), 'Missing JSON path segment: ' . $segment);
        $cur = $cur[$segment];
    }

    return $cur;
}

/** @var array<string, mixed> $contract */
$contract = json_decode(
    (string) file_get_contents(__DIR__ . '/fixtures/contract.json'),
    true,
    64,
    JSON_THROW_ON_ERROR
);

// =============================================================================
// 1. All 20/20 Canonical Conformance Vectors from tests/fixtures/contract.json
// =============================================================================

runTest('conformance_vectors_20_of_20', static function () use ($contract): void {
    $vectors = $contract['vectors'];

    // Vector 1: post_signing
    $v1 = $vectors['post_signing'];
    assertSame($v1['body_sha256'], Signer::hashBody($v1['body']), 'post_signing body_sha256');
    assertSame(
        $v1['signature'],
        Signer::sign($v1['api_secret'], $v1['timestamp'], $v1['method'], $v1['path'], $v1['query'], $v1['body']),
        'post_signing signature'
    );
    assertSame(
        $v1['authorization'],
        Signer::authorizationHeader($v1['api_key'], $v1['api_secret'], $v1['timestamp'], $v1['method'], $v1['path'], $v1['query'], $v1['body']),
        'post_signing authorization'
    );
    $headers = Signer::buildSignedHeaders($v1['api_key'], $v1['api_secret'], $v1['timestamp'], $v1['method'], $v1['path'], $v1['query'], $v1['body']);
    assertSame($v1['authorization'], $headers['Authorization'], 'post_signing Authorization header');
    assertSame($v1['timestamp'], $headers['X-Request-Timestamp'], 'post_signing X-Request-Timestamp header');

    // Vector 2: post_empty_body_signing (body_hash MUST be "", NEVER sha256(""))
    $v2 = $vectors['post_empty_body_signing'];
    assertSame('', Signer::hashBody($v2['body']), 'post_empty_body_signing hashBody is empty string');
    assertSame(
        $v2['signature'],
        Signer::sign($v2['api_secret'], $v2['timestamp'], $v2['method'], $v2['path'], $v2['query'], $v2['body']),
        'post_empty_body_signing signature'
    );
    assertSame(
        $v2['authorization'],
        Signer::authorizationHeader($v2['api_key'], $v2['api_secret'], $v2['timestamp'], $v2['method'], $v2['path'], $v2['query'], $v2['body']),
        'post_empty_body_signing authorization'
    );

    // Vector 3: get_query_signing (RFC 3986 sorted keys & repeated values)
    $v3 = $vectors['get_query_signing'];
    $builtQuery = Signer::buildCanonicalQuery([
        'status'     => ['paid_over', 'paid'],
        'project_id' => 'prj/a',
        'limit'      => 50,
    ]);
    assertSame($v3['query'], $builtQuery, 'get_query_signing canonical query');
    assertSame(
        $v3['signature'],
        Signer::sign($v3['api_secret'], $v3['timestamp'], $v3['method'], $v3['path'], $builtQuery, $v3['body']),
        'get_query_signing signature'
    );

    // Vector 4: canonical multi-v1 webhook vector + tampered body rejection
    $wh = $vectors['webhook'];
    assertTrue(
        WebhookVerifier::verify($wh['raw_body'], $wh['header'], $wh['secret'], null, $wh['tolerance_seconds'], $wh['now']),
        'canonical webhook vector verifies'
    );
    $decodedWh = WebhookVerifier::verifyAndDecode($wh['raw_body'], $wh['header'], $wh['secret'], null, $wh['tolerance_seconds'], $wh['now']);
    assertSame('evt_123', $decodedWh['event_id'], 'canonical webhook event_id');
    assertSame('invoice.paid', $decodedWh['event_type'], 'canonical webhook event_type');
    assertFalse(
        WebhookVerifier::verify($wh['raw_body'] . ' ', $wh['header'], $wh['secret'], null, $wh['tolerance_seconds'], $wh['now']),
        'tampered canonical webhook body must fail'
    );

    // Vectors 5..20: all 16 TON webhook vectors (raw, friendly, v1, v2)
    $ton = $vectors['ton_webhooks'];
    assertSame(16, count($ton['vectors']), '16 TON webhook vectors present');
    foreach ($ton['vectors'] as $tv) {
        $verified = WebhookVerifier::verifyAndDecode(
            $tv['raw_body'],
            $tv['header'],
            $ton['secret'],
            null,
            WebhookVerifier::DEFAULT_TOLERANCE_SECONDS,
            $ton['now']
        );
        assertSame($tv['event_id'], $verified['event_id'], "TON {$tv['name']} event_id");
        assertSame($tv['event_type'], $verified['event_type'], "TON {$tv['name']} event_type");
        assertSame($tv['version'], $verified['version'], "TON {$tv['name']} version");
        foreach ($tv['expect'] as $check) {
            assertSame($check['value'], digPath($verified['data'], $check['path']), "TON {$tv['name']} " . implode('.', $check['path']));
        }
        assertFalse(
            WebhookVerifier::verify($tv['raw_body'] . 'x', $tv['header'], $ton['secret'], null, 300, $ton['now']),
            "TON {$tv['name']} tampered body rejected"
        );
    }
});

// =============================================================================
// 2. C-1 & L-1 Regression: Isolated Subprocess Install/Uninstall WITHOUT src/ Autoloader
// =============================================================================

runTest('c1_l1_isolated_install_uninstall_without_src_autoloader', static function (): void {
    $stubsPath = var_export(__DIR__ . '/Stubs/OmekaLaminasStubs.php', true);
    $modulePath = var_export(dirname(__DIR__) . '/Module.php', true);

    $code = <<<PHP
declare(strict_types=1);
require_once {$stubsPath};
require_once {$modulePath};

\$settings = new class {
    public array \$data = [];
    public function get(string \$k, mixed \$d = null): mixed { return \$this->data[\$k] ?? \$d; }
    public function set(string \$k, mixed \$v): void { \$this->data[\$k] = \$v; }
    public function delete(string \$k): void { unset(\$this->data[\$k]); }
};
\$locator = new class(\$settings) implements \\Laminas\\ServiceManager\\ServiceLocatorInterface {
    public function __construct(private object \$settings) {}
    public function get(string \$id) { return \$this->settings; }
    public function has(string \$id): bool { return \$id === 'Omeka\\Settings'; }
};

\$module = new \\PaymosPayments\\Module();
\$cfg = \$module->getConfig();
if ((\$cfg['paymos_payments']['config']['paymos_payments_base_url'] ?? null) !== 'https://api.paymos.io') {
    fwrite(STDERR, "Bad config base_url\\n");
    exit(2);
}
\$module->install(\$locator);
if (\$settings->get(\\PaymosPayments\\Module::SETTING_BASE_URL) !== 'https://api.paymos.io') {
    fwrite(STDERR, "install failed to seed base_url\\n");
    exit(3);
}
if (\$settings->get(\\PaymosPayments\\Module::SETTING_WEBHOOK_TOLERANCE) !== 300) {
    fwrite(STDERR, "install failed to seed tolerance\\n");
    exit(4);
}
if (\$settings->get(\\PaymosPayments\\Module::SETTING_DEDUP_TTL) !== 86400) {
    fwrite(STDERR, "install failed to seed dedup_ttl\\n");
    exit(5);
}
\$module->uninstall(\$locator);
if (\$settings->data !== []) {
    fwrite(STDERR, "uninstall left settings behind\\n");
    exit(6);
}
foreach (get_declared_classes() as \$cls) {
    if (str_starts_with(\$cls, 'PaymosPayments\\\\Paymos\\\\')) {
        fwrite(STDERR, "Unexpected src/ class loaded during install: {\$cls}\\n");
        exit(7);
    }
}
echo "ISOLATED_INSTALL_OK";
PHP;

    [$exitCode, $output] = runPhpSubprocess($code);
    assertSame(0, $exitCode, "Isolated Module::install/uninstall subprocess failed: {$output}");
    assertSame('ISOLATED_INSTALL_OK', $output, 'Isolated subprocess completed with zero src/ autoloading');
});

// =============================================================================
// 3. Canonical Catalog Invariants
// =============================================================================

runTest('catalog_canonical_counts_and_separation', static function (): void {
    assertSame('https://api.paymos.io', Catalog::DEFAULT_BASE_URL, 'single shared API host');
    assertTrue(str_starts_with(Catalog::userAgent(), 'paymos-'), 'user agent starts with paymos-');

    assertSame(['USDT', 'USDC', 'USD1', 'DAI'], Catalog::STABLECOIN_ASSETS, '4 stablecoins');
    assertSame(['XAUT'], Catalog::GOLD_BACKED_ASSETS, 'gold-backed XAUT separate');
    assertSame(5, count(Catalog::SUPPORTED_ASSETS), '5 total supported assets');
    assertFalse(Catalog::isStablecoin('XAUT'), 'XAUT is never classified as a stablecoin');
    assertTrue(Catalog::isGoldBackedAsset('XAUT'), 'XAUT is gold-backed');
    assertSame(2, Catalog::getCurrencyDecimals('USDT'), 'USDT 2dp');
    assertSame(6, Catalog::getCurrencyDecimals('XAUT'), 'XAUT 6dp');

    assertSame(13, count(Catalog::DEPOSIT_NETWORKS), '13 deposit networks');
    assertSame(11, count(Catalog::WITHDRAWAL_NETWORKS), '11 withdrawal networks');
    assertSame(['NEAR', 'SUI'], Catalog::DEPOSIT_ONLY_NETWORKS, 'NEAR & SUI deposit-only');
    assertTrue(Catalog::isSupportedDepositNetwork('NEAR'), 'NEAR deposit supported');
    assertTrue(Catalog::isSupportedDepositNetwork('SUI'), 'SUI deposit supported');
    assertFalse(Catalog::isSupportedWithdrawalNetwork('NEAR'), 'NEAR withdrawal not supported');
    assertFalse(Catalog::isSupportedWithdrawalNetwork('SUI'), 'SUI withdrawal not supported');

    assertSame(45, count(Catalog::FIAT_CURRENCIES), '45 supported fiat currencies');
    $zeroDp = array_keys(array_filter(Catalog::FIAT_CURRENCIES, static fn(int $d): bool => $d === 0));
    $threeDp = array_keys(array_filter(Catalog::FIAT_CURRENCIES, static fn(int $d): bool => $d === 3));
    $twoDp = array_keys(array_filter(Catalog::FIAT_CURRENCIES, static fn(int $d): bool => $d === 2));
    assertSame(['JPY', 'KRW', 'VND', 'CLP'], $zeroDp, '4 zero-decimal fiats');
    assertSame(['BHD', 'KWD'], $threeDp, '2 three-decimal fiats');
    assertSame(39, count($twoDp), '39 two-decimal fiats');

    assertSame(9, count(Catalog::INVOICE_STATUSES), '9 invoice statuses');
    assertSame(18, count(Catalog::WEBHOOK_EVENTS), '18 webhook events');
});

// =============================================================================
// 4. Hosted Checkout URL Allowlist, Base URL SSRF, Signer & Secret Redaction
// =============================================================================

runTest('checkout_url_and_base_url_security', static function (): void {
    assertTrue(Security::isSafeCheckoutUrl('https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX'), 'checkout.paymos.io allowed');
    assertTrue(Security::isSafeCheckoutUrl('https://pay.paymos.io/i/inv_prod_1'), 'pay.paymos.io/i allowed');
    assertSame('https://checkout.paymos.io/invoice/inv_123', Security::buildCheckoutUrl('inv_123'), 'buildCheckoutUrl');

    $badCheckoutUrls = [
        'http://checkout.paymos.io/invoice/inv_1',
        'https://checkout.paymos.io:443/invoice/inv_1',
        'https://checkout.paymos.io./invoice/inv_1',
        'https://pay.paymos.io:443/i/inv_1',
        'https://pay.paymos.io./i/inv_1',
        'https://checkout.paymos.io/invoice/inv_1?redirect=https://evil.example',
        'https://checkout.paymos.io/invoice/inv_1#frag',
        'https://checkout.paymos.io/invoice/../other',
        'https://checkout.paymos.io/invoice/inv_1/extra',
        'https://checkout.paymos.io/invoice/inv%2f1',
        'https://' . 'paymos.io/pay/inv_1',
        'https://' . 'paymos.io/i/inv_1',
        'https://evil.example/invoice/inv_1',
        'javascript:alert(1)',
        'https://checkout.paymos.io/invoice/sk_test_leak',
    ];
    foreach ($badCheckoutUrls as $url) {
        assertFalse(Security::isSafeCheckoutUrl($url), 'Rejected unsafe checkout URL: ' . $url);
    }

    assertSame('https://api.paymos.io', Security::validateBaseUrl(''), 'empty defaults to canonical host');
    assertSame('https://api.paymos.io', Security::validateBaseUrl('https://api.paymos.io/'), 'single trailing slash normalized');
    assertSame('http://127.0.0.1:8080', Security::validateBaseUrl('http://127.0.0.1:8080', true), 'loopback allowed only when opted-in');

    $badBaseUrls = [
        'http://api.paymos.io',
        'https://api.paymos.io///',
        'https://api.paymos.io/v1',
        'https://api.paymos.io:',
        'https://api.paymos.io:99999',
        'https://api.paymos.io.',
        'https://127.0.0.1',
        'https://localhost',
        'https://169.254.169.254',
        'https://10.0.0.1',
        'https://2130706433',
        'https://0x7f000001',
        'https://service.internal',
        'https://user:pass@api.paymos.io',
    ];
    foreach ($badBaseUrls as $bad) {
        assertThrows(InvalidArgumentException::class, static fn() => Security::validateBaseUrl($bad, false), 'Reject base URL: ' . $bad);
    }
});

runTest('signer_path_query_and_secret_redaction', static function (): void {
    assertFalse(Security::containsSecretPrefix('orders_test_123'), 'orders_test_ allowed');
    assertFalse(Security::containsSecretPrefix('users_live_456'), 'users_live_ allowed');
    assertFalse(Security::containsSecretPrefix('Park_test_789'), 'Park_test_ allowed');
    assertTrue(Security::containsSecretPrefix('pk_test_123'), 'pk_test_ detected');
    assertTrue(Security::containsSecretPrefix('whsec_abc'), 'whsec_ detected');
    assertTrue(Security::containsSecretPrefix('wgt_abc'), 'wgt_ detected');

    assertThrows(
        InvalidArgumentException::class,
        static fn() => Signer::sign('my_super_secret_val', '1700000000', 'GET', '/v1/invoices/my_super_secret_val', '', ''),
        'active secret in path rejected'
    );
    assertThrows(
        InvalidArgumentException::class,
        static fn() => Signer::sign('my_super_secret_val', '1700000000', 'GET', '/v1/invoices', '?q=' . rawurlencode('my_super_secret_val'), ''),
        'encoded active secret in query rejected'
    );
    assertThrows(
        InvalidArgumentException::class,
        static fn() => Signer::validatePath('/v1/invoices/../secrets'),
        'path traversal rejected'
    );

    $raw = 'Authorization: HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak= '
        . 'X-Webhook-Signature: t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b '
        . '{"api_secret":"topsecret_999","note":"orders_test_ok"}';
    $redacted = Security::redactSecrets($raw, ['topsecret_999']);
    assertFalse(str_contains($redacted, 'pk_test_key'), 'api key redacted');
    assertFalse(str_contains($redacted, 'AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak='), 'hmac sig redacted');
    assertFalse(str_contains($redacted, '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b'), 'webhook v1 redacted');
    assertFalse(str_contains($redacted, 'topsecret_999'), 'explicit secret redacted');
    assertTrue(str_contains($redacted, 'orders_test_ok'), 'benign identifier preserved');
});

// =============================================================================
// 5. Full Merchant API v1 Client & Live Wire Contracts (incl. H-4, H-5, M-1, L-3)
// =============================================================================

runTest('client_wire_contracts_all_resources', static function () use ($contract): void {
    $captured = [];
    $paymentClient = new Client(
        'pk_test_key',
        'sk_test_secret',
        'prj_1',
        Catalog::DEFAULT_BASE_URL,
        15,
        static function (string $method, string $url, array $headers, string $body, array $curlOpts) use (&$captured, $contract): array {
            $captured[] = compact('method', 'url', 'headers', 'body', 'curlOpts');
            $path = (string) parse_url($url, PHP_URL_PATH);

            if ($method === 'GET' && $path === '/v1/time') {
                return ['status' => 200, 'body' => '{"server_time":1700000000}'];
            }
            if ($method === 'POST' && $path === '/v1/invoices') {
                $req = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
                if (($req['external_order_id'] ?? '') === 'order-product-single') {
                    return ['status' => 201, 'body' => json_encode($contract['vectors']['invoices']['create_single_product']['response'], JSON_THROW_ON_ERROR)];
                }
                if (($req['external_order_id'] ?? '') === 'order-product-multi') {
                    return ['status' => 201, 'body' => json_encode($contract['vectors']['invoices']['create_multi_product']['response'], JSON_THROW_ON_ERROR)];
                }

                return ['status' => 201, 'body' => json_encode($contract['vectors']['invoices']['legacy_without_products']['response'], JSON_THROW_ON_ERROR)];
            }
            if ($method === 'POST' && str_ends_with($path, '/cancel')) {
                $req = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
                assertTrue(isset($req['reason']) && is_string($req['reason']) && $req['reason'] !== '', 'cancel sends non-empty reason');

                return ['status' => 200, 'body' => '{"invoice_id":"inv_1","status":"cancelled"}'];
            }
            if ($method === 'POST' && str_ends_with($path, '/confirm-payment')) {
                $req = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
                assertSame('USDT', $req['currency'], 'confirm-payment currency');
                assertSame('TRC20', $req['network'], 'confirm-payment network');

                return ['status' => 200, 'body' => '{"invoice_id":"inv_1","status":"awaiting_payment","payment_url":"https://checkout.paymos.io/invoice/inv_1"}'];
            }
            if ($method === 'POST' && $path === '/v1/sandbox/invoices/inv_1234/simulate-payment') {
                $req = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
                assertSame(['stage' => 'overpaid'], $req, 'M-1 simulateInvoicePayment sends exact stage payload');

                return ['status' => 200, 'body' => '{"invoice_id":"inv_1234","status":"paid_over"}'];
            }
            if ($method === 'POST' && $path === '/v1/refunds') {
                return ['status' => 201, 'body' => '{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_1","mode":"full","amount":"10.00","currency":"USDT","network":"TON","status":"created","first_sender":"0:abc","created_at":1700000000,"type":"refund","project_id":"prj_1"}'];
            }
            if ($method === 'POST' && $path === '/v1/sandbox/refunds/wdr_ref_1/simulate') {
                return ['status' => 200, 'body' => '{"withdrawal_id":"wdr_ref_1","status":"completed"}'];
            }
            if ($method === 'POST' && $path === '/v1/payment-channels') {
                $req = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
                assertSame(['project_id' => 'prj_1', 'external_id' => 'archive-donor-7'], $req, 'H-4 createPaymentChannel sends ONLY project_id & external_id');

                return ['status' => 201, 'body' => '{"id":"pch_1","project_id":"prj_1","external_id":"archive-donor-7"}'];
            }
            if ($method === 'POST' && $path === '/v1/payment-channels/pch_1/block') {
                assertSame('', $body, 'H-4 blockPaymentChannel sends empty body');
                assertSame('0', $headers['Content-Length'] ?? null, 'H-4 blockPaymentChannel sends Content-Length: 0');

                return ['status' => 200, 'body' => '{"id":"pch_1","status":"blocked"}'];
            }
            if ($method === 'POST' && $path === '/v1/sandbox/payment-channels/pch_1/simulate-deposit') {
                $req = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
                assertSame([
                    'amount'   => '10.00',
                    'currency' => 'USDT',
                    'network'  => 'TRC20',
                    'stage'    => 'confirmed',
                ], $req, 'M-1 simulatePaymentChannelDeposit sends validated wire payload');

                return ['status' => 200, 'body' => '{"id":"pcd_1","status":"confirmed"}'];
            }

            return ['status' => 200, 'body' => '{"ok":true,"items":[]}'];
        },
        static fn(): int => 1700000000,
        false,
        2,
        0,
        static function (int $ms): void {}
    );

    // GET /v1/time -> {"server_time": <int64>}
    $time = $paymentClient->getTime();
    assertSame(1700000000, $time['server_time'], 'GET /v1/time returns server_time');
    assertFalse(isset($captured[0]['headers']['Authorization']), 'GET /v1/time is unauthenticated');

    // L-3: case-insensitive wgt_ prefix rejected on external_order_id
    foreach (['wgt_123', 'WGT_123', 'Wgt_abc'] as $badWidgetOrder) {
        assertThrows(
            InvalidArgumentException::class,
            static fn() => $paymentClient->createInvoice(['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => $badWidgetOrder]),
            "L-3 rejects {$badWidgetOrder} external_order_id"
        );
    }

    // Invoices: single product, multi product, legacy, null products
    $invSingle = $paymentClient->createInvoice($contract['vectors']['invoices']['create_single_product']['body']);
    assertSame('inv_prod_1', $invSingle['invoice_id'], 'single product invoice');
    $invMulti = $paymentClient->createInvoice($contract['vectors']['invoices']['create_multi_product']['body']);
    assertSame('inv_prod_2', $invMulti['invoice_id'], 'multi product invoice');
    $invNull = $paymentClient->createInvoice($contract['vectors']['invoices']['null_products']['body']);
    assertSame('inv_legacy_1', $invNull['invoice_id'], 'null products invoice');

    // Cancel & confirm-payment
    $cancelled = $paymentClient->cancelInvoice('inv_1234', 'Customer requested cancellation');
    assertSame('cancelled', $cancelled['status'], 'cancelInvoice works');
    assertThrows(InvalidArgumentException::class, static fn() => $paymentClient->cancelInvoice('inv_1234', '   '), 'cancel rejects blank reason');
    assertThrows(InvalidArgumentException::class, static fn() => $paymentClient->cancelInvoice('inv_1234', str_repeat('a', 501)), 'cancel rejects >500 chars');

    $confirmed = $paymentClient->confirmInvoicePayment('inv_1234', 'usdt', 'trc20');
    assertSame('awaiting_payment', $confirmed['status'], 'confirmInvoicePayment works');

    // M-1: simulateInvoicePayment validates stage strictly
    assertThrows(InvalidArgumentException::class, static fn() => $paymentClient->simulateInvoicePayment('inv_1234', 'invalid_stage'), 'M-1 rejects invalid invoice simulation stage');
    $simInv = $paymentClient->simulateInvoicePayment('inv_1234', 'overpaid');
    assertSame('paid_over', $simInv['status'], 'M-1 simulateInvoicePayment works');

    // Refunds: forbidden fields rejected, valid modes accepted
    foreach ($contract['vectors']['refunds']['create']['rejected_fields'] as $forbiddenField) {
        assertThrows(
            InvalidArgumentException::class,
            static fn() => $paymentClient->createRefund('inv_1234', 'full', 'ref-1', [$forbiddenField => '1']),
            "createRefund rejects forbidden field {$forbiddenField}"
        );
    }
    $ref = $paymentClient->createRefund('inv_1234', 'full', 'refund-order-1');
    assertSame('wdr_ref_1', $ref['withdrawal_id'], 'createRefund returns withdrawal_id');
    $simRef = $paymentClient->simulateRefund('wdr_ref_1', 'completed');
    assertSame('completed', $simRef['status'], 'simulateRefund works');

    // H-4: createPaymentChannel strictly requires project_id + external_id ONLY; blockPaymentChannel is body-less
    assertThrows(
        InvalidArgumentException::class,
        static fn() => $paymentClient->createPaymentChannel(['currency' => 'USDC', 'network' => 'BASE']),
        'H-4 createPaymentChannel rejects missing external_id'
    );
    assertThrows(
        InvalidArgumentException::class,
        static fn() => $paymentClient->createPaymentChannel(['external_id' => 'pk_test_secret']),
        'H-4 createPaymentChannel rejects secret-prefixed external_id'
    );
    $ch = $paymentClient->createPaymentChannel([
        'external_id' => 'archive-donor-7',
        'currency'    => 'USDC', // ignored — live contract accepts only project_id + external_id
        'network'     => 'BASE',
    ]);
    assertSame('pch_1', $ch['id'], 'H-4 createPaymentChannel works');
    $paymentClient->getPaymentChannel('pch_1');
    $paymentClient->listPaymentChannels(['limit' => 20]);
    $paymentClient->blockPaymentChannel('pch_1');
    $paymentClient->unblockPaymentChannel('pch_1');

    // M-1: simulatePaymentChannelDeposit validates amount, currency, network, and stage
    assertThrows(
        InvalidArgumentException::class,
        static fn() => $paymentClient->simulatePaymentChannelDeposit('pch_1', ['amount' => '10.00']),
        'M-1 simulatePaymentChannelDeposit rejects missing currency/network'
    );
    assertThrows(
        InvalidArgumentException::class,
        static fn() => $paymentClient->simulatePaymentChannelDeposit('pch_1', [
            'amount'   => '10.00',
            'currency' => 'USDT',
            'network'  => 'TRC20',
            'stage'    => 'bogus',
        ]),
        'M-1 simulatePaymentChannelDeposit rejects invalid stage'
    );
    $paymentClient->simulatePaymentChannelDeposit('pch_1', [
        'amount'   => '10.00',
        'currency' => 'usdt',
        'network'  => 'trc20',
        'stage'    => 'confirmed',
    ]);
    $paymentClient->listPaymentChannelDeposits(['limit' => 10]);
    $paymentClient->getPaymentChannelDeposit('pcd_1');

    // Balances require rk_* key (pk_* fails with 403)
    $balErr = assertThrows(ApiException::class, static fn() => $paymentClient->getBalances(), 'pk_* rejected on /v1/balances');
    assertSame(403, $balErr->getHttpStatus(), '403 for wrong key scope on balances');

    // H-5: Payout key client: GET /v1/balances & POST /v1/withdrawals requiring exact 5 fields
    $payoutClient = new Client(
        'rk_test_payout',
        'rs_test_secret',
        '',
        Catalog::DEFAULT_BASE_URL,
        15,
        static function (string $method, string $url, array $headers, string $body): array {
            $path = (string) parse_url($url, PHP_URL_PATH);
            if ($method === 'GET' && $path === '/v1/balances') {
                return ['status' => 200, 'body' => '[{"currency":"USDT","available":"150.25"},{"currency":"XAUT","available":"0.050000"}]'];
            }
            if ($method === 'POST' && $path === '/v1/withdrawals') {
                $req = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
                assertSame([
                    'destination_address' => 'TXYZ123456789',
                    'network'             => 'TRC20',
                    'currency'            => 'USDT',
                    'amount'              => '10.00',
                    'external_order_id'   => 'payout-ord-100',
                ], $req, 'H-5 createWithdrawal sends exact 5 live contract fields');

                return ['status' => 201, 'body' => '{"withdrawal_id":"wdr_100","status":"created"}'];
            }
            if ($method === 'POST' && $path === '/v1/withdrawals/wdr_100/cancel') {
                $req = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
                assertSame('Mistaken address', $req['reason'], 'withdrawal cancel reason');

                return ['status' => 200, 'body' => '{"withdrawal_id":"wdr_100","status":"cancelled"}'];
            }

            return ['status' => 200, 'body' => '{"withdrawal_id":"wdr_100","status":"completed"}'];
        },
        static fn(): int => 1700000000,
        false,
        0
    );

    $balances = $payoutClient->getBalances();
    assertSame(2, count($balances), 'GET /v1/balances returns top-level list');
    assertSame('USDT', $balances[0]['currency'], 'balances[0] currency');
    assertSame('150.25', $balances[0]['available'], 'balances[0] available');

    // H-5: Missing external_order_id rejected; deposit-only NEAR & SUI rejected
    assertThrows(
        InvalidArgumentException::class,
        static fn() => $payoutClient->createWithdrawal([
            'currency'            => 'USDT',
            'network'             => 'TRC20',
            'amount'              => '10.00',
            'destination_address' => 'TXYZ123456789',
        ]),
        'H-5 createWithdrawal requires external_order_id'
    );
    assertThrows(
        InvalidArgumentException::class,
        static fn() => $payoutClient->createWithdrawal([
            'currency'            => 'USDT',
            'network'             => 'NEAR',
            'amount'              => '10.00',
            'destination_address' => 'alice.near',
            'external_order_id'   => 'payout-near-1',
        ]),
        'NEAR withdrawal rejected'
    );
    assertThrows(
        InvalidArgumentException::class,
        static fn() => $payoutClient->createWithdrawal([
            'currency'            => 'USDC',
            'network'             => 'SUI',
            'amount'              => '10.00',
            'destination_address' => '0xabc',
            'external_order_id'   => 'payout-sui-1',
        ]),
        'SUI withdrawal rejected'
    );

    $wdr = $payoutClient->createWithdrawal([
        'currency'            => 'USDT',
        'network'             => 'TRC20',
        'amount'              => '10.00',
        'destination_address' => 'TXYZ123456789',
        'external_order_id'   => 'payout-ord-100',
        'client_request_id'   => 'ignored_nonexistent',
        'memo'                => 'ignored_nonexistent',
        'tag'                 => 'ignored_nonexistent',
    ]);
    assertSame('wdr_100', $wdr['withdrawal_id'], 'H-5 createWithdrawal works');
    $wdrCancel = $payoutClient->cancelWithdrawal('wdr_100', 'Mistaken address');
    assertSame('cancelled', $wdrCancel['status'], 'cancelWithdrawal sends JSON reason');
    $payoutClient->getWithdrawal('wdr_100');
    $payoutClient->listWithdrawals(['limit' => 25]);
    $payoutClient->simulateWithdrawalCompletion('wdr_100');
});

runTest('client_retry_pagination_and_problem_details', static function () use ($contract): void {
    $attempts = 0;
    $slept = [];
    $retryClient = new Client(
        'pk_test_key',
        'sk_test_secret',
        'prj_1',
        Catalog::DEFAULT_BASE_URL,
        15,
        static function (string $method, string $url) use (&$attempts): array {
            $attempts++;
            if ($attempts === 1) {
                return ['status' => 429, 'body' => '{"code":"rate_limit","detail":"Slow down"}', 'headers' => ['Retry-After' => '1']];
            }

            return ['status' => 201, 'body' => '{"invoice_id":"inv_retry_ok","payment_url":"https://checkout.paymos.io/invoice/inv_retry_ok"}'];
        },
        static fn(): int => 1700000000,
        false,
        2,
        150,
        static function (int $ms) use (&$slept): void {
            $slept[] = $ms;
        }
    );

    $inv = $retryClient->createInvoice(['amount' => '12.50', 'currency' => 'USD']);
    assertSame('inv_retry_ok', $inv['invoice_id'], 'POST retried after 429');
    assertSame(2, $attempts, '2 attempts executed');
    assertSame([1000], $slept, 'Retry-After honored in ms');

    $flatJson = json_encode($contract['vectors']['problem_details']['flat'], JSON_THROW_ON_ERROR);
    $flatPd = ProblemDetails::fromUpstream(409, $flatJson);
    assertSame(409, $flatPd->getStatus(), 'flat ProblemDetails status');
    assertSame('conflict', $flatPd->getCode(), 'flat ProblemDetails code');
    assertSame('client_request_id', $flatPd->getField(), 'flat ProblemDetails field');
    assertSame('https://paymos.io/docs/errors/codes#conflict', $flatPd->getType(), 'flat ProblemDetails canonical type');

    $multiJson = json_encode($contract['vectors']['problem_details']['multi'], JSON_THROW_ON_ERROR);
    $multiPd = ProblemDetails::fromUpstream(400, $multiJson);
    assertSame(1, count($multiPd->getErrors()), 'multi ProblemDetails errors count');
    assertSame('field_required', $multiPd->getErrors()[0]['code'], 'multi ProblemDetails error code');

    $evilUrlClient = new Client(
        'pk_test_key',
        'sk_test_secret',
        'prj_1',
        Catalog::DEFAULT_BASE_URL,
        15,
        static fn(): array => ['status' => 201, 'body' => '{"invoice_id":"inv_1","payment_url":"https://evil.example/phish"}'],
        static fn(): int => 1700000000,
        false,
        0
    );
    $untrustedEx = assertThrows(ApiException::class, static fn() => $evilUrlClient->createInvoice(['amount' => '10.00', 'currency' => 'USD']), 'untrusted checkout URL rejected');
    assertSame(502, $untrustedEx->getHttpStatus(), 'untrusted checkout URL returns 502');

    $pageCalls = 0;
    $pages = $retryClient->iteratePages(static function (array $filters) use (&$pageCalls): array {
        $pageCalls++;
        if ($pageCalls === 1) {
            return ['items' => [['id' => '1']], 'next_cursor' => 'cur_a'];
        }

        return ['items' => [['id' => '2']], 'next_cursor' => 'cur_a'];
    });
    assertThrows(ApiException::class, static function () use ($pages): void {
        foreach ($pages as $_page) {
            // iterate until repeated cursor throws
        }
    }, 'repeated cursor rejected');
});

// =============================================================================
// 6. WebhookVerifier, Dual-Secret Rotation, M-2 TE Ordering & Nginx+PHP-FPM
// =============================================================================

runTest('webhook_rotation_replay_te_ordering_and_nginx_fpm_headers', static function (): void {
    $body = '{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
    $oldSecret = 'whsec_old_secret_1';
    $newSecret = 'whsec_new_secret_2';
    $oldSig = WebhookVerifier::sign($body, $oldSecret, 1700000000);
    $newSig = WebhookVerifier::sign($body, $newSecret, 1700000000);

    assertTrue(WebhookVerifier::verify($body, $oldSig, $newSecret, $oldSecret, 300, 1700000100), 'previous secret accepted during rotation');
    assertTrue(WebhookVerifier::verify($body, $newSig, $newSecret, $oldSecret, 300, 1700000100), 'primary secret accepted during rotation');
    assertFalse(WebhookVerifier::verify($body, $oldSig, $newSecret, null, 300, 1700000100), 'old secret rejected after rotation cleared');

    assertFalse(WebhookVerifier::verify($body, $newSig, $newSecret, null, 300, 1700000301), 'expired timestamp rejected');
    assertFalse(WebhookVerifier::verify($body, $newSig, $newSecret, null, 300, 1699999699), 'future timestamp beyond tolerance rejected');
    assertFalse(WebhookVerifier::verify($body, $newSig, $newSecret, null, 0, 1700000000), 'zero tolerance rejected');
    assertFalse(WebhookVerifier::verify($body, $newSig, $newSecret, null, 86401, 1700000000), '>86400 tolerance rejected');
    assertFalse(WebhookVerifier::verify($body, $newSig, $newSecret, null, 300, 0), 'now=0 rejected');

    $aliasHeader = 'X-' . 'Paymos' . '-Signature';
    assertSame(null, WebhookVerifier::extractSignatureHeader([$aliasHeader => $newSig]), 'non-canonical alias ignored');
    assertSame($newSig, WebhookVerifier::extractSignatureHeader(['x-webhook-signature' => $newSig]), 'canonical header extracted');
    assertSame(null, WebhookVerifier::extractSignatureHeader(['X-Webhook-Signature' => [$newSig, $oldSig]]), 'duplicate signature rejected');
    assertSame(null, WebhookVerifier::parseHeader('t=01700000000,v1=' . str_repeat('a', 64)), 'leading zero timestamp rejected');
    assertSame(null, WebhookVerifier::parseHeader('t=1700000000,v1=' . str_repeat('A', 64)), 'uppercase hex signature rejected');

    // M-2: RFC 9112 §6.3 Transfer-Encoding strict ordering & duplicate-chunked checks
    assertSame(null, WebhookVerifier::validateRequestFraming(['Transfer-Encoding' => 'chunked']), 'M-2 chunked alone valid');
    assertSame(null, WebhookVerifier::validateRequestFraming(['Transfer-Encoding' => 'gzip, chunked']), 'M-2 gzip, chunked valid');
    foreach ([
        'gzip (no chunked)'      => ['Transfer-Encoding' => 'gzip'],
        'chunked, gzip (order)'  => ['Transfer-Encoding' => 'chunked, gzip'],
        'chunked, chunked (dup)' => ['Transfer-Encoding' => 'chunked, chunked'],
        'multi header dup'       => ['Transfer-Encoding' => ['chunked', 'chunked']],
    ] as $label => $teHeaders) {
        $p = WebhookVerifier::validateRequestFraming($teHeaders);
        assertTrue($p instanceof ProblemDetails && $p->getStatus() === 400 && $p->getCode() === 'invalid_request_headers', "M-2 rejects {$label}");
    }

    // Nginx + PHP-FPM synthetic empty CONTENT_LENGTH = '' ignored cleanly
    $fpmServer = [
        'CONTENT_LENGTH'           => '',
        'CONTENT_TYPE'             => 'application/json; charset=utf-8',
        'HTTP_X_WEBHOOK_SIGNATURE' => $newSig,
    ];
    $fpmGetAll = [
        'Content-Length'      => '',
        'Content-Type'        => 'application/json; charset=utf-8',
        'X-Webhook-Signature' => $newSig,
    ];
    $collected = WebhookVerifier::collectRequestHeaders($fpmServer, $fpmGetAll, 'fpm-fcgi');
    assertFalse(array_key_exists('Content-Length', $collected) || array_key_exists('content-length', $collected), 'synthetic empty FPM CONTENT_LENGTH ignored');
    assertSame(null, WebhookVerifier::validateRequestFraming($collected), 'FPM collected headers pass framing validation');
    assertTrue(WebhookVerifier::hasValidJsonContentType($collected), 'FPM Content-Type valid');

    // Real conflicting Content-Length values STILL caught!
    $conflictServer = [
        'CONTENT_LENGTH'      => '120',
        'HTTP_CONTENT_LENGTH' => '150',
        'CONTENT_TYPE'        => 'application/json',
    ];
    $conflictHeaders = WebhookVerifier::collectRequestHeaders($conflictServer, null, 'fpm-fcgi');
    $conflictProblem = WebhookVerifier::validateRequestFraming($conflictHeaders);
    assertTrue($conflictProblem instanceof ProblemDetails && $conflictProblem->getStatus() === 400, 'conflicting Content-Length rejected with 400');
});

// =============================================================================
// 7. H-3 FileDedupStore: Private Per-Install Dir, Symlink Rejection, No-Op Dup Write
// =============================================================================

runTest('h3_file_dedup_store_security_and_bounds', static function (): void {
    $privDir = FileDedupStore::defaultPrivateDirectory('/var/www/omeka-archive');
    assertTrue(str_contains($privDir, 'paymos-omeka-s-'), 'H-3 uses per-install private directory');
    assertFalse(str_ends_with(FileDedupStore::defaultPrivateFilePath('/var/www/a'), 'paymos-omeka-s-webhook-dedup.json'), 'H-3 no global predictable /tmp file');
    assertTrue(
        FileDedupStore::defaultPrivateDirectory('/var/www/site-a') !== FileDedupStore::defaultPrivateDirectory('/var/www/site-b'),
        'H-3 different installs map to distinct private dirs'
    );

    $tmpDir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'paymos-omeka-h3-' . bin2hex(random_bytes(6));
    $tmpFile = $tmpDir . DIRECTORY_SEPARATOR . 'webhook-dedup.json';
    $symlinkTarget = $tmpDir . DIRECTORY_SEPARATOR . 'real-target.json';
    $symlinkPath = $tmpDir . DIRECTORY_SEPARATOR . 'symlink-dedup.json';
    $dirSymlink = $tmpDir . DIRECTORY_SEPARATOR . 'symlink-dir';

    try {
        FileDedupStore::ensurePrivateDirectory($tmpDir);
        $store = new FileDedupStore($tmpFile, 120, 10);
        assertTrue($store->acquire('evt_alpha', 1700000000), 'first acquire succeeds');

        // Verify duplicate acquire does NOT rewrite the backing file!
        $pastTime = time() - 120;
        touch($tmpFile, $pastTime);
        clearstatcache(true, $tmpFile);
        $mtimeBefore = filemtime($tmpFile);
        assertFalse($store->acquire('evt_alpha', 1700000050), 'duplicate acquire returns false');
        clearstatcache(true, $tmpFile);
        assertSame($mtimeBefore, filemtime($tmpFile), 'H-3 duplicate acquire skips rewriting backing file');

        assertTrue($store->has('evt_alpha', 1700000050), 'has() returns true within TTL');
        $rawDisk = (string) file_get_contents($tmpFile);
        assertFalse(str_contains($rawDisk, 'evt_alpha'), 'raw event_id not stored verbatim');

        // Release frees lock immediately for retry
        $store->release('evt_alpha');
        assertFalse($store->has('evt_alpha', 1700000050), 'has() false after release');
        assertTrue($store->acquire('evt_alpha', 1700000051), 'acquire succeeds after release');

        // TTL expiration allows re-acquire
        assertTrue($store->acquire('evt_alpha', 1700000200), 'acquire succeeds after TTL expires');

        // Max entries eviction keeps store bounded at 10
        $store->clear();
        for ($i = 1; $i <= 15; $i++) {
            assertTrue($store->acquire('evt_item_' . $i, 1700000000 + $i), "acquire item {$i}");
        }
        assertSame(10, $store->count(1700000020), 'store strictly bounded at maxEntries=10');
        assertFalse($store->has('evt_item_1', 1700000020), 'oldest entry evicted');
        assertTrue($store->has('evt_item_15', 1700000020), 'newest entry retained');

        // H-3 symlink rejection on POSIX systems (tested across PHP 8.1-8.4 Linux Docker)
        if (DIRECTORY_SEPARATOR === '/') {
            file_put_contents($symlinkTarget, '{}');
            symlink($symlinkTarget, $symlinkPath);
            $symStore = new FileDedupStore($symlinkPath, 120, 10);
            assertThrows(RuntimeException::class, static fn() => $symStore->acquire('evt_sym', 1700000000), 'H-3 symlink backing file rejected');

            symlink($tmpDir, $dirSymlink);
            assertThrows(RuntimeException::class, static fn() => FileDedupStore::ensurePrivateDirectory($dirSymlink), 'H-3 symlink private dir rejected');
        }
    } finally {
        foreach ([$symlinkPath, $dirSymlink, $symlinkTarget, $tmpFile] as $p) {
            if (is_link($p) || is_file($p)) {
                @unlink($p);
            }
        }
        if (is_dir($tmpDir)) {
            @rmdir($tmpDir);
        }
    }
});

// =============================================================================
// 8. H-1, H-2, L-2 Omeka S Module, FormElementManager Csrf, Messenger Plugin & Factories
// =============================================================================

runTest('h1_h2_l2_omeka_module_csrf_initializer_messenger_and_factories', static function (): void {
    $ini = parse_ini_file(dirname(__DIR__) . '/config/module.ini', true, INI_SCANNER_TYPED);
    assertTrue(is_array($ini) && isset($ini['info']), 'module.ini has [info]');
    $info = $ini['info'];
    assertSame('Paymos Crypto Payments', $info['name'], 'module.ini name');
    assertSame('1.0.0', $info['version'], 'module.ini version');
    assertSame('Paymos Labs', $info['author'], 'module.ini author');
    assertSame('https://paymos.io', $info['author_link'], 'module.ini author_link');
    assertSame('https://paymos.io/docs/overview', $info['module_link'], 'module.ini module_link');
    assertSame('https://github.com/Paymos-labs/omeka-s-paymos/issues', $info['support_link'], 'module.ini support_link');
    assertSame(true, $info['configurable'], 'module.ini configurable');
    assertSame('^4.0.0', $info['omeka_version_constraint'], 'module.ini omeka_version_constraint');
    assertSame('MIT', $info['license'], 'module.ini license');

    $settings = new InMemoryOmekaSettings();
    $acl = new InMemoryOmekaAcl();
    $sharedEvents = new SharedEventManager();
    $eventManager = new EventManager($sharedEvents);
    $container = new InMemoryServiceLocator([
        'Omeka\Settings'     => $settings,
        'Omeka\Acl'          => $acl,
        'SharedEventManager' => $sharedEvents,
        'EventManager'       => $eventManager,
    ]);

    // H-2: Simulate real Omeka S FormElementManager initializer sequence:
    // 1. ConfigFormFactory returns uninitialized form (NO premature init()).
    // 2. Omeka\Form\Initializer\Csrf attaches 'csrf' Element\Csrf (with no label).
    // 3. FormElementManager calls $form->init().
    $configFormFactory = new ConfigFormFactory();
    $omekaForm = $configFormFactory($container, ConfigForm::class);
    assertSame([], $omekaForm->getElements(), 'H-2 ConfigFormFactory does NOT call init() prematurely');
    $omekaForm->add([
        'name' => 'csrf',
        'type' => Element\Csrf::class,
    ]);
    $omekaForm->init();

    $csrfElements = array_values(array_filter(
        $omekaForm->getElements(),
        static fn(object $el): bool => $el instanceof Element\Csrf
    ));
    assertSame(1, count($csrfElements), 'H-2 exactly ONE Csrf element present (no duplicate paymos_config_csrf)');
    assertSame('csrf', $csrfElements[0]->getName(), 'H-2 preserves Omeka initializer csrf element');
    assertSame('CSRF', $csrfElements[0]->getOption('label'), 'H-1 Csrf element always has non-empty label');

    // Also verify standalone fallback when no pre-attached csrf exists:
    $standaloneForm = $configFormFactory($container, ConfigForm::class);
    $standaloneForm->init();
    assertTrue($standaloneForm->has(ConfigForm::CSRF_ELEMENT_NAME), 'H-2 fallback adds paymos_config_csrf when absent');
    assertSame('CSRF', $standaloneForm->get(ConfigForm::CSRF_ELEMENT_NAME)->getOption('label'), 'H-1 fallback Csrf has label');

    $container->set('FormElementManager', new MockFormElementManager($omekaForm));

    $module = new Module();
    $moduleConfig = $module->getConfig();
    assertSame('/paymos/webhook', $moduleConfig['router']['routes']['paymos-webhook']['options']['route'], 'webhook route registered');
    assertSame(WebhookController::class, $moduleConfig['router']['routes']['paymos-webhook']['options']['defaults']['controller'], 'webhook controller registered');
    assertSame(PaymosCheckoutBlockFactory::class, $moduleConfig['block_layouts']['factories']['paymosCheckout'], 'checkout block registered');
    $container->set('Config', $moduleConfig);

    $module->install($container);
    assertSame('https://api.paymos.io', $settings->get(Module::SETTING_BASE_URL), 'install seeds default base URL');
    assertSame(300, $settings->get(Module::SETTING_WEBHOOK_TOLERANCE), 'install seeds tolerance');

    $module->onBootstrap(new MvcEvent($container));
    assertTrue($acl->hasResource(WebhookController::class), 'onBootstrap registers WebhookController ACL resource');
    assertSame(1, count($acl->allowedRules), 'onBootstrap allows anonymous webhook access');
    assertSame(null, $acl->allowedRules[0]['role'], 'anonymous role allowed');
    assertSame(['receive'], $acl->allowedRules[0]['privileges'], 'receive action allowed');

    $settings->set(Module::SETTING_API_KEY, 'pk_test_demo123');
    $settings->set(Module::SETTING_API_SECRET, 'sk_test_never_echo_me');
    $settings->set(Module::SETTING_WEBHOOK_SECRET, 'whsec_never_echo_primary');
    $settings->set(Module::SETTING_PREVIOUS_WEBHOOK_SECRET, 'whsec_never_echo_prev');
    $settings->set(Module::SETTING_PROJECT_ID, 'prj_archive_1');

    // L-2: Subdirectory canonical webhook URL rendered & HTML-escaped; fallback '/paymos/webhook' works when url() fails
    $subdirRenderer = new PhpRenderer('', 'https://archive.example/omeka-s');
    $formHtml = $module->getConfigForm($subdirRenderer);
    assertTrue(str_contains($formHtml, 'https://archive.example/omeka-s/paymos/webhook'), 'L-2 canonical subdirectory webhook URL shown');
    assertTrue(str_contains($formHtml, 'pk_test_demo123'), 'public key rendered in config form');
    assertFalse(str_contains($formHtml, 'sk_test_never_echo_me'), 'API secret NEVER echoed in config form');
    assertFalse(str_contains($formHtml, 'whsec_never_echo_primary'), 'primary webhook secret NEVER echoed');
    assertFalse(str_contains($formHtml, 'whsec_never_echo_prev'), 'previous webhook secret NEVER echoed');
    assertTrue(str_contains($formHtml, 'Status: Configured'), 'safe Configured status shown');

    $fallbackRenderer = new PhpRenderer();
    $fallbackHtml = $module->getConfigForm($fallbackRenderer);
    assertTrue(str_contains($fallbackHtml, '<code>/paymos/webhook</code>'), 'L-2 safe fallback webhook path shown');

    // H-1: Real Omeka S AbstractController does NOT define method messenger(); must dispatch via plugin('messenger')!
    $adminController = new MockAdminController();
    assertFalse(method_exists($adminController, 'messenger'), 'H-1 stub faithfully omits direct messenger() method');

    // First test when messenger plugin is NOT registered (must NOT crash!)
    $adminController->setPostData(['api_key' => 'pk_live_attacker']);
    assertFalse($module->handleConfigForm($adminController), 'H-1 missing CSRF fails gracefully without messenger plugin');

    // Now register messenger controller plugin and confirm BOTH addFormErrors and addError fire!
    $messenger = new MockMessenger();
    $adminController->setPlugin('messenger', $messenger);
    assertFalse($module->handleConfigForm($adminController), 'H-1 missing CSRF rejected');
    assertSame(1, $messenger->formErrorCalls, 'H-1 addFormErrors called via plugin("messenger")');
    assertSame('pk_test_demo123', $settings->get(Module::SETTING_API_KEY), 'settings unchanged on CSRF failure');

    $csrfToken = (string) $omekaForm->get('csrf')->getValue();
    $adminController->setPostData([
        'csrf'     => $csrfToken,
        'api_key'  => 'not_a_valid_key',
        'base_url' => 'https://api.paymos.io',
    ]);
    assertFalse($module->handleConfigForm($adminController), 'H-1 invalid api_key rejected');
    assertSame(1, count($messenger->errors), 'H-1 addError called via plugin("messenger")');

    // Valid CSRF submit preserves blank secrets, clears checked secret, saves non-secrets
    $adminController->setPostData([
        'csrf'                          => $csrfToken,
        'api_key'                       => 'pk_test_updated',
        'api_secret'                    => '',
        'clear_api_secret'              => '0',
        'project_id'                    => 'prj_museum_42',
        'webhook_secret'                => '',
        'clear_webhook_secret'          => '0',
        'previous_webhook_secret'       => '',
        'clear_previous_webhook_secret' => '1',
        'base_url'                      => 'https://api.paymos.io',
        'webhook_tolerance'             => '600',
        'dedup_ttl'                     => '43200',
        'default_currency'              => 'EUR',
        'button_label'                  => 'Donate with Crypto',
    ]);
    assertTrue($module->handleConfigForm($adminController), 'valid CSRF config submit succeeds');
    assertSame('pk_test_updated', $settings->get(Module::SETTING_API_KEY), 'api_key updated');
    assertSame('sk_test_never_echo_me', $settings->get(Module::SETTING_API_SECRET), 'blank api_secret preserved');
    assertSame('whsec_never_echo_primary', $settings->get(Module::SETTING_WEBHOOK_SECRET), 'blank webhook_secret preserved');
    assertSame('', $settings->get(Module::SETTING_PREVIOUS_WEBHOOK_SECRET), 'clear_previous_webhook_secret cleared');
    assertSame(600, $settings->get(Module::SETTING_WEBHOOK_TOLERANCE), 'tolerance saved');
    assertSame('EUR', $settings->get(Module::SETTING_DEFAULT_CURRENCY), 'currency saved');

    // All 5 Service factories instantiate cleanly from container (including H-3 private dedup dir)
    $clientFactory = new PaymosClientFactory();
    $client = $clientFactory($container, Client::class);
    assertTrue($client->hasCredentials() && $client->isSandbox(), 'PaymosClientFactory builds sandbox client');

    $verifierFactory = new WebhookVerifierFactory();
    $verifier = $verifierFactory($container, WebhookVerifier::class);
    assertTrue($verifier->hasPrimarySecret() && $verifier->getToleranceSeconds() === 600, 'WebhookVerifierFactory builds configured verifier');
    assertSame('pk_test_updated', $verifier->getApiKey(), 'WebhookVerifierFactory wires api_key setting');
    $container->set(WebhookVerifier::class, $verifier);

    $controllerFactory = new WebhookControllerFactory();
    $webhookController = $controllerFactory($container, WebhookController::class);
    assertTrue($webhookController instanceof WebhookController, 'WebhookControllerFactory builds controller with private dedup dir');

    $blockFactory = new PaymosCheckoutBlockFactory();
    $blockLayout = $blockFactory($container, 'paymosCheckout');
    assertSame('Paymos Crypto Checkout', $blockLayout->getLabel(), 'PaymosCheckoutBlockFactory builds block layout');

    $module->uninstall($container);
    foreach (Module::ALL_SETTINGS as $settingKey) {
        assertSame(null, $settings->get($settingKey, null), "uninstall deletes {$settingKey}");
    }
});

// =============================================================================
// 9. C-2 WebhookController: Live PhpEnvironment Headers, Throw Safety, Identical Dups, Events & Dedup Release
// =============================================================================

runTest('c2_webhook_controller_header_hardening_events_and_dedup_release', static function (): void {
    $dedupDir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'paymos-omeka-ctrl-' . bin2hex(random_bytes(6));
    $dedupFile = $dedupDir . DIRECTORY_SEPARATOR . 'webhook-dedup.json';
    try {
        FileDedupStore::ensurePrivateDirectory($dedupDir);
        $secret = 'whsec_ctrl_secret_1';
        $verifier = new WebhookVerifier($secret, null, 300);
        $dedup = new FileDedupStore($dedupFile, 86400, 1000);
        $shared = new SharedEventManager();
        $em = new EventManager($shared);

        $controller = new WebhookController($verifier, $dedup, static fn(): int => 1700000000);
        $controller->setEventManager($em);

        // 1. GET -> RFC 9457 405 Method Not Allowed with Allow: POST
        $getRes = $controller->processRequest('GET', '', []);
        assertSame(405, $getRes['status'], 'GET returns 405');
        assertSame('POST', $getRes['headers']['Allow'], '405 includes Allow: POST');
        assertSame(ProblemDetails::CONTENT_TYPE, $getRes['headers']['Content-Type'], '405 uses application/problem+json');
        assertSame('nosniff', $getRes['headers']['X-Content-Type-Options'], 'nosniff header set');
        assertSame('no-store', $getRes['headers']['Cache-Control'], 'no-store header set');

        // 2. C-2 Case A: Throwing Laminas header container (e.g. control chars) fails closed with RFC 9457 400
        $throwReq = new ThrowingHeadersRequest();
        $throwReq->setMethod('POST');
        $controller->setRequest($throwReq);
        $throwResp = $controller->receiveAction();
        assertSame(400, $throwResp->getStatusCode(), 'C-2 throwing getHeaders() returns RFC 9457 400');
        assertSame(ProblemDetails::CONTENT_TYPE, $throwResp->getHeaders()->get('Content-Type')?->getFieldValue(), 'C-2 400 uses problem+json');
        assertFalse(str_contains($throwResp->getContent(), 'CR/LF'), 'C-2 throwing header raw message not leaked');

        // 3. C-2 Case B: Repeated identical Content-Length in synthetic Request promoted to list -> 400
        $dupClReq = new LaminasRequest();
        $dupClReq->setMethod('POST');
        $dupClReq->getHeaders()->addHeaderLine('Content-Type', 'application/json');
        $dupClReq->getHeaders()->addHeaderLine('Content-Length', '100');
        $dupClReq->getHeaders()->addHeaderLine('Content-Length', '100');
        $controller->setRequest($dupClReq);
        $dupClResp = $controller->receiveAction();
        assertSame(400, $dupClResp->getStatusCode(), 'C-2 repeated identical Content-Length rejected with 400');

        // 4. C-2 Case C: Repeated identical X-Webhook-Signature in synthetic Request promoted to list -> 401
        $body = '{"event_id":"evt_ctrl_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_55"}}';
        $validSig = WebhookVerifier::sign($body, $secret, 1700000000);
        $dupSigReq = new LaminasRequest();
        $dupSigReq->setMethod('POST');
        $dupSigReq->getHeaders()->addHeaderLine('Content-Type', 'application/json');
        $dupSigReq->getHeaders()->addHeaderLine('X-Webhook-Signature', $validSig);
        $dupSigReq->getHeaders()->addHeaderLine('X-Webhook-Signature', $validSig);
        $dupSigReq->setContent($body);
        $controller->setRequest($dupSigReq);
        $dupSigResp = $controller->receiveAction();
        assertSame(401, $dupSigResp->getStatusCode(), 'C-2 repeated identical X-Webhook-Signature rejected with 401');

        // 5. C-2 Case D: Live non-CLI PhpEnvironment\Request reads raw $_SERVER (bypassing Laminas normalization)
        $liveCtrl = new NonCliTestableWebhookController($verifier, $dedup, static fn(): int => 1700000000);
        $liveCtrl->setEventManager($em);
        $phpEnvReq = new PhpEnvironmentRequest();
        $phpEnvReq->setMethod('POST');
        $liveCtrl->setRequest($phpEnvReq);
        $liveCtrl->mockBody = $body;

        // D1: Empty HTTP_TRANSFER_ENCODING -> 400 (NOT silently dropped!)
        $liveCtrl->mockServer = [
            'CONTENT_TYPE'             => 'application/json',
            'HTTP_TRANSFER_ENCODING'   => '',
            'HTTP_X_WEBHOOK_SIGNATURE' => $validSig,
        ];
        assertSame(400, $liveCtrl->receiveAction()->getStatusCode(), 'C-2 live empty HTTP_TRANSFER_ENCODING returns 400');

        // D2: Empty HTTP_CONTENT_LENGTH -> 400 (NOT silently dropped!)
        $liveCtrl->mockServer = [
            'CONTENT_TYPE'             => 'application/json',
            'HTTP_CONTENT_LENGTH'      => '',
            'HTTP_X_WEBHOOK_SIGNATURE' => $validSig,
        ];
        assertSame(400, $liveCtrl->receiveAction()->getStatusCode(), 'C-2 live empty HTTP_CONTENT_LENGTH returns 400');

        // D3: Conflicting CONTENT_LENGTH vs HTTP_CONTENT_LENGTH -> 400
        $liveCtrl->mockServer = [
            'CONTENT_TYPE'             => 'application/json',
            'CONTENT_LENGTH'           => '100',
            'HTTP_CONTENT_LENGTH'      => '120',
            'HTTP_X_WEBHOOK_SIGNATURE' => $validSig,
        ];
        assertSame(400, $liveCtrl->receiveAction()->getStatusCode(), 'C-2 live conflicting CL returns 400');

        // 6. Standard RFC 9457 error responses (415, 413, zero-oracle 401)
        $ctRes = $controller->processRequest('POST', '{}', ['Content-Type' => 'text/plain']);
        assertSame(415, $ctRes['status'], 'non-JSON returns 415');
        $bigRes = $controller->processRequest('POST', '{}', ['Content-Type' => 'application/json', 'Content-Length' => '2000000']);
        assertSame(413, $bigRes['status'], 'oversized CL returns 413');
        $missingSigRes = $controller->processRequest('POST', $body, ['Content-Type' => 'application/json'], 1700000000);
        $wrongSigRes = $controller->processRequest('POST', $body, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => WebhookVerifier::sign($body, 'whsec_wrong_secret', 1700000000),
        ], 1700000000);
        assertSame(401, $missingSigRes['status'], 'missing sig returns 401');
        assertSame($missingSigRes['body'], $wrongSigRes['body'], 'zero-oracle identical 401 payload');

        // 7. Listener exception releases dedup lock and returns sanitized RFC 9457 500
        $shouldFail = true;
        $receivedEvents = [];
        $shared->attach('PaymosPayments', 'paymos.webhook', static function (Event $e) use (&$receivedEvents): void {
            $receivedEvents[] = ['hook' => $e->getName(), 'id' => $e->getParam('event_id')];
        });
        $shared->attach('PaymosPayments', 'paymos.webhook.invoice.paid', static function (Event $e) use (&$shouldFail, &$receivedEvents): void {
            if ($shouldFail) {
                throw new RuntimeException('SQLSTATE[28000] secret_db_pw_12345');
            }
            $receivedEvents[] = ['hook' => $e->getName(), 'id' => $e->getParam('event_id')];
        });

        $validHeaders = [
            'Content-Type'        => 'application/json; charset=utf-8',
            'X-Webhook-Signature' => $validSig,
        ];

        $failRes = $controller->processRequest('POST', $body, $validHeaders, 1700000000);
        assertSame(500, $failRes['status'], 'listener throw returns 500');
        assertSame(ProblemDetails::CONTENT_TYPE, $failRes['headers']['Content-Type'], '500 uses problem+json');
        assertFalse(str_contains($failRes['body'], 'SQLSTATE'), 'raw exception NEVER leaked');
        assertFalse(str_contains($failRes['body'], 'secret_db_pw_12345'), 'exception secret NEVER leaked');
        assertFalse($dedup->has('evt_ctrl_1', 1700000000), 'dedup lock released on listener throw');

        // 8. Retry succeeds and dispatches BOTH events via receiveAction()!
        $shouldFail = false;
        $receivedEvents = [];
        $laminasReq = new LaminasRequest();
        $laminasReq->setMethod('POST');
        $laminasReq->getHeaders()->addHeaderLine('Content-Type', 'application/json; charset=utf-8');
        $laminasReq->getHeaders()->addHeaderLine('X-Webhook-Signature', $validSig);
        $laminasReq->setContent($body);
        $controller->setRequest($laminasReq);

        $httpResp = $controller->receiveAction();
        assertSame(200, $httpResp->getStatusCode(), 'receiveAction returns 200 on retry');
        $okBody = json_decode($httpResp->getContent(), true, 16, JSON_THROW_ON_ERROR);
        assertSame(true, $okBody['received'], 'received=true');
        assertSame(false, $okBody['duplicate'], 'duplicate=false');
        assertSame(2, count($receivedEvents), 'both generic and typed events fired');
        assertSame('paymos.webhook', $receivedEvents[0]['hook'], 'generic event fired');
        assertSame('paymos.webhook.invoice.paid', $receivedEvents[1]['hook'], 'typed event fired');

        // 9. Duplicate delivery returns 200 duplicate=true WITHOUT re-firing listeners
        $receivedEvents = [];
        $dupResp = $controller->receiveAction();
        assertSame(200, $dupResp->getStatusCode(), 'duplicate returns 200');
        $dupBody = json_decode($dupResp->getContent(), true, 16, JSON_THROW_ON_ERROR);
        assertSame(true, $dupBody['duplicate'], 'duplicate=true');
        assertSame(0, count($receivedEvents), 'listeners NOT re-fired for duplicate event');
    } finally {
        if (is_file($dedupFile)) {
            @unlink($dedupFile);
        }
        if (is_dir($dedupDir)) {
            @rmdir($dedupDir);
        }
    }
});

// =============================================================================
// 10. Site Page Block Layout (PaymosCheckoutBlock): Validation, XSS, Allowlist
// =============================================================================

runTest('site_page_block_layout_validation_and_xss_safety', static function (): void {
    $blockLayout = new PaymosCheckoutBlock('USD', 'Pay with Paymos');
    $renderer = new PhpRenderer();
    $blockLayout->prepareRender($renderer);
    assertSame(['/modules/PaymosPayments/asset/css/paymos-checkout.css'], $renderer->stylesheets, 'prepareRender registers stylesheet');

    $entity = new SitePageBlock([
        'title'        => 'Digitization Fund',
        'description'  => 'Support archival preservation.',
        'invoice_id'   => 'inv_archive_2026',
        'checkout_url' => '',
        'amount'       => '0.125000',
        'currency'     => 'XAUT',
        'button_label' => 'Contribute with Paymos',
    ]);
    $errors = new ErrorStore();
    $blockLayout->onHydrate($entity, $errors);
    assertFalse($errors->hasErrors(), 'valid XAUT 6dp block hydrates cleanly');

    $badEntity = new SitePageBlock([
        'checkout_url' => 'https://checkout.paymos.io:443/invoice/inv_1?x=1',
        'amount'       => '100.50',
        'currency'     => 'JPY',
    ]);
    $badErrors = new ErrorStore();
    $blockLayout->onHydrate($badEntity, $badErrors);
    assertTrue($badErrors->hasErrors(), 'unsafe URL and JPY fractional amount rejected');

    $xssBlock = new SitePageBlockRepresentation([
        'title'        => '<script>alert(1)</script>Archive',
        'description'  => 'Donate "now" & <b>help</b>',
        'checkout_url' => 'https://pay.paymos.io/i/inv_safe_77',
        'amount'       => '15.00',
        'currency'     => 'USD',
        'button_label' => 'Pay "Crypto" <svg>',
    ]);
    $rendered = $blockLayout->render($renderer, $xssBlock);
    assertTrue(str_contains($rendered, 'href="https://pay.paymos.io/i/inv_safe_77"'), 'allowlisted checkout href rendered');
    assertTrue(str_contains($rendered, 'target="_blank"') && str_contains($rendered, 'rel="noopener noreferrer"'), 'safe link attrs');
    assertFalse(str_contains($rendered, '<script>'), 'XSS script tag escaped');
    assertFalse(str_contains($rendered, '<svg>'), 'XSS svg tag escaped');
    assertTrue(str_contains($rendered, '&lt;script&gt;alert(1)&lt;/script&gt;Archive'), 'title escaped cleanly');
    assertTrue(str_contains($rendered, '15.00') && str_contains($rendered, 'USD'), 'display amount and currency rendered');

    $tamperedBlock = new SitePageBlockRepresentation([
        'checkout_url' => 'https://evil.example/invoice/inv_1',
    ]);
    assertSame('', $blockLayout->render($renderer, $tamperedBlock), 'tampered non-allowlisted URL renders empty string');

    $formHtml = $blockLayout->form($renderer, new SiteRepresentation(), new SitePageRepresentation(), $xssBlock);
    assertTrue(str_contains($formHtml, 'o:block[__blockIndex__][o:data][invoice_id]'), 'form includes invoice_id field');
    assertTrue(str_contains($formHtml, 'o:block[__blockIndex__][o:data][checkout_url]'), 'form includes checkout_url field');
    assertFalse(str_contains($formHtml, '<script>'), 'admin block form escapes XSS');
});

// =============================================================================
// 11. L-4 CI Workflow Verification (phtml linting & dynamic version)
// =============================================================================

runTest('l4_ci_workflow_lints_phtml_and_dynamic_version', static function (): void {
    $ci = (string) file_get_contents(dirname(__DIR__) . '/.github/workflows/ci.yml');
    assertTrue(str_contains($ci, "*.phtml"), 'L-4 CI workflow lints .phtml view templates');
    assertTrue(str_contains($ci, 'PaymosPayments-{$version}.zip'), 'L-4 CI workflow reads version dynamically from module.ini');
    assertFalse(str_contains($ci, 'dist/PaymosPayments-1.0.0.zip'), 'L-4 CI workflow does not hardcode 1.0.0 archive filename');
});

// =============================================================================
// 12. R10-A4-07 / PC-07 Webhook Environment Parity (403 never swallowed as 400)
// =============================================================================

runTest('r10_a4_07_webhook_environment_parity_before_dedup_and_events', static function (): void {
    $dedupDir = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'paymos-omeka-env-' . bin2hex(random_bytes(6));
    $dedupFile = $dedupDir . DIRECTORY_SEPARATOR . 'webhook-dedup.json';
    try {
        FileDedupStore::ensurePrivateDirectory($dedupDir);
        $now = 1700000000;
        $dedup = new FileDedupStore($dedupFile, 86400, 1000);
        $shared = new SharedEventManager();
        $em = new EventManager($shared);

        $received = [];
        $shared->attach('PaymosPayments', 'paymos.webhook', static function (Event $e) use (&$received): void {
            $received[] = $e->getParam('event_id');
        });

        $verifier = new WebhookVerifier('whsec_live_omeka_primary', 'whsec_test_omeka_conflict', 300, 'pk_live_omeka_key');
        $controller = new WebhookController($verifier, $dedup, static fn(): int => $now, 'pk_live_omeka_key');
        $controller->setEventManager($em);

        // 1. Live controller rejects sandbox, missing, null, string, and int data.is_test with 403 environment_mismatch (NEVER 400!)
        $badPayloads = [
            'sandbox_bool' => '{"event_id":"evt_oenv_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}',
            'missing_flag' => '{"event_id":"evt_oenv_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_2"}}',
            'null_flag'    => '{"event_id":"evt_oenv_3","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_3","is_test":null}}',
            'string_flag'  => '{"event_id":"evt_oenv_4","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_4","is_test":"false"}}',
            'int_flag'     => '{"event_id":"evt_oenv_5","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_5","is_test":0}}',
        ];

        foreach ($badPayloads as $case => $body) {
            $res = $controller->processRequest('POST', $body, [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => WebhookVerifier::sign($body, 'whsec_live_omeka_primary', $now),
            ], $now);
            assertSame(403, $res['status'], "Omeka S {$case} must return HTTP 403 (not 400)");
            assertSame(ProblemDetails::CONTENT_TYPE, $res['headers']['Content-Type'], "Omeka S {$case} problem+json");
            assertSame('nosniff', $res['headers']['X-Content-Type-Options'], "Omeka S {$case} nosniff");
            assertSame('no-store', $res['headers']['Cache-Control'], "Omeka S {$case} no-store");
            $problem = json_decode($res['body'], true, 16, JSON_THROW_ON_ERROR);
            assertSame('environment_mismatch', $problem['code'] ?? null, "Omeka S {$case} code=environment_mismatch");
        }

        // 2. Conflicting matched whsec_test_* secret against pk_live_* fails closed with 403 even with is_test=false
        $liveBody = '{"event_id":"evt_oenv_6","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_6","is_test":false}}';
        $conflictRes = $controller->processRequest('POST', $liveBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => WebhookVerifier::sign($liveBody, 'whsec_test_omeka_conflict', $now),
        ], $now);
        assertSame(403, $conflictRes['status'], 'conflicting whsec_test_* returns 403');
        $conflictProblem = json_decode($conflictRes['body'], true, 16, JSON_THROW_ON_ERROR);
        assertSame('environment_mismatch', $conflictProblem['code'] ?? null, 'conflicting secret returns environment_mismatch');
        assertSame(0, count($received), 'no event dispatched on rejected webhooks');
        assertFalse($dedup->has('evt_oenv_6', $now), 'dedup NOT acquired on rejected webhook');

        // 3. Matching live delivery (pk_live_* + whsec_live_* + is_test=false) succeeds -> 200
        $okRes = $controller->processRequest('POST', $liveBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => WebhookVerifier::sign($liveBody, 'whsec_live_omeka_primary', $now),
        ], $now);
        assertSame(200, $okRes['status'], 'matching live webhook returns 200');
        assertSame(['evt_oenv_6'], $received, 'matching live webhook dispatches event');
        assertTrue($dedup->has('evt_oenv_6', $now), 'matching live webhook recorded in dedup store');

        // 4. Factory wiring end-to-end (WebhookVerifierFactory + WebhookControllerFactory wire SETTING_API_KEY)
        $settings = new InMemoryOmekaSettings();
        $settings->set(Module::SETTING_API_KEY, 'pk_test_factory_key');
        $settings->set(Module::SETTING_WEBHOOK_SECRET, 'whsec_test_factory_secret');
        $settings->set(Module::SETTING_WEBHOOK_TOLERANCE, 300);
        $settings->set(Module::SETTING_DEDUP_TTL, 3600);
        $factoryContainer = new InMemoryServiceLocator([
            'Omeka\Settings' => $settings,
            'EventManager'   => $em,
            'Config'         => [
                'paymos_payments' => [
                    'config' => [
                        'paymos_payments_dedup_file_path' => $dedupDir . DIRECTORY_SEPARATOR . 'factory-dedup.json',
                    ],
                ],
            ],
        ]);
        $factoryVerifier = (new WebhookVerifierFactory())($factoryContainer, WebhookVerifier::class);
        $factoryContainer->set(WebhookVerifier::class, $factoryVerifier);
        $factoryCtrl = (new WebhookControllerFactory())($factoryContainer, WebhookController::class);

        $liveToSandboxRes = $factoryCtrl->processRequest('POST', $liveBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => WebhookVerifier::sign($liveBody, 'whsec_test_factory_secret', $now),
        ], $now);
        assertSame(403, $liveToSandboxRes['status'], 'factory-wired sandbox controller rejects is_test=false with 403');

        $sandboxBody = '{"event_id":"evt_oenv_7","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_7","is_test":true}}';
        $sandboxOkRes = $factoryCtrl->processRequest('POST', $sandboxBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => WebhookVerifier::sign($sandboxBody, 'whsec_test_factory_secret', $now),
        ], $now);
        assertSame(200, $sandboxOkRes['status'], 'factory-wired sandbox controller accepts is_test=true with 200');
    } finally {
        foreach ([$dedupFile, $dedupDir . DIRECTORY_SEPARATOR . 'factory-dedup.json'] as $f) {
            if (is_file($f)) {
                @unlink($f);
            }
        }
        if (is_dir($dedupDir)) {
            @rmdir($dedupDir);
        }
    }
});

echo "\nSummary: {$passed} passed, {$failed} failed (PHP " . PHP_VERSION . ")\n";
exit($failed === 0 ? 0 : 1);
