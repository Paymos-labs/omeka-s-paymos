<?php

/**
 * Paymos Crypto Payments module for Omeka S 4.x.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace PaymosPayments;

use Laminas\Mvc\Controller\AbstractController;
use Laminas\Mvc\MvcEvent;
use Laminas\ServiceManager\ServiceLocatorInterface;
use Laminas\View\Renderer\PhpRenderer;
use Omeka\Module\AbstractModule;
use PaymosPayments\Form\ConfigForm;
use PaymosPayments\Paymos\Catalog;
use PaymosPayments\Paymos\FileDedupStore;
use PaymosPayments\Paymos\Security;
use PaymosPayments\Paymos\WebhookVerifier;

/**
 * Omeka S 4.x Module bootstrap for Paymos Crypto Payments.
 *
 * - Keeps install() and uninstall() completely self-contained (zero src/ class loading)
 *   because Omeka\Module\Manager::install() invokes install() before getAutoloaderConfig().
 * - Registers stateless public ACL permission on /paymos/webhook (WebhookController::receive).
 * - Renders and validates a CSRF-protected Laminas ConfigForm without ever echoing raw secrets.
 * - Cleans up all Paymos module settings on uninstall().
 */
class Module extends AbstractModule
{
    public const SETTING_API_KEY = 'paymos_payments_api_key';
    public const SETTING_API_SECRET = 'paymos_payments_api_secret';
    public const SETTING_PROJECT_ID = 'paymos_payments_project_id';
    public const SETTING_WEBHOOK_SECRET = 'paymos_payments_webhook_secret';
    public const SETTING_PREVIOUS_WEBHOOK_SECRET = 'paymos_payments_previous_webhook_secret';
    public const SETTING_BASE_URL = 'paymos_payments_base_url';
    public const SETTING_WEBHOOK_TOLERANCE = 'paymos_payments_webhook_tolerance';
    public const SETTING_DEFAULT_CURRENCY = 'paymos_payments_default_currency';
    public const SETTING_BUTTON_LABEL = 'paymos_payments_button_label';
    public const SETTING_DEDUP_TTL = 'paymos_payments_dedup_ttl';

    // Scalar defaults kept directly on Module so install() never autoloads src/ classes.
    public const DEFAULT_BASE_URL = 'https://api.paymos.io';
    public const DEFAULT_WEBHOOK_TOLERANCE = 300;
    public const DEFAULT_DEDUP_TTL = 86400;
    public const DEFAULT_CURRENCY = 'USD';
    public const DEFAULT_BUTTON_LABEL = 'Pay with Paymos';

    /** @var list<string> */
    public const ALL_SETTINGS = [
        self::SETTING_API_KEY,
        self::SETTING_API_SECRET,
        self::SETTING_PROJECT_ID,
        self::SETTING_WEBHOOK_SECRET,
        self::SETTING_PREVIOUS_WEBHOOK_SECRET,
        self::SETTING_BASE_URL,
        self::SETTING_WEBHOOK_TOLERANCE,
        self::SETTING_DEFAULT_CURRENCY,
        self::SETTING_BUTTON_LABEL,
        self::SETTING_DEDUP_TTL,
    ];

    /**
     * @return array<string, mixed>
     */
    public function getConfig()
    {
        return require __DIR__ . '/config/module.config.php';
    }

    /**
     * Bootstrap the module and allow unauthenticated POST access to the stateless webhook controller.
     */
    public function onBootstrap(MvcEvent $event)
    {
        parent::onBootstrap($event);

        $services = $this->getServiceLocator();
        if ($services !== null && $services->has('Omeka\Acl')) {
            $acl = $services->get('Omeka\Acl');
            if (is_object($acl)) {
                if (
                    method_exists($acl, 'hasResource')
                    && !$acl->hasResource(Controller\WebhookController::class)
                    && method_exists($acl, 'addResource')
                ) {
                    $acl->addResource(Controller\WebhookController::class);
                }
                if (method_exists($acl, 'allow')) {
                    $acl->allow(null, [Controller\WebhookController::class], ['receive']);
                }
            }
        }
    }

    /**
     * Seed safe non-secret default settings when installing the module.
     *
     * Uses only scalar constants on Module (zero src/ autoload references) because
     * Omeka\Module\Manager::install() executes before getAutoloaderConfig() is registered.
     */
    public function install(ServiceLocatorInterface $serviceLocator)
    {
        $settings = $serviceLocator->get('Omeka\Settings');
        $defaults = [
            self::SETTING_BASE_URL          => self::DEFAULT_BASE_URL,
            self::SETTING_WEBHOOK_TOLERANCE => self::DEFAULT_WEBHOOK_TOLERANCE,
            self::SETTING_DEFAULT_CURRENCY  => self::DEFAULT_CURRENCY,
            self::SETTING_BUTTON_LABEL      => self::DEFAULT_BUTTON_LABEL,
            self::SETTING_DEDUP_TTL         => self::DEFAULT_DEDUP_TTL,
        ];

        foreach ($defaults as $key => $value) {
            $existing = $settings->get($key, null);
            if ($existing === null || $existing === '') {
                $settings->set($key, $value);
            }
        }
    }

    /**
     * Remove all Paymos module settings cleanly on uninstall.
     */
    public function uninstall(ServiceLocatorInterface $serviceLocator)
    {
        $settings = $serviceLocator->get('Omeka\Settings');
        foreach (self::ALL_SETTINGS as $key) {
            $settings->delete($key);
        }
    }

    /**
     * Render the module configuration form inside Omeka S admin.
     *
     * Raw secrets (API secret, primary webhook secret, previous webhook secret) are NEVER
     * echoed back into HTML form values; only safe boolean status indicators are shown.
     */
    public function getConfigForm(PhpRenderer $renderer)
    {
        $services = $this->getServiceLocator();
        $settings = $services->get('Omeka\Settings');
        $formElementManager = $services->get('FormElementManager');

        /** @var ConfigForm $form */
        $form = $formElementManager->get(ConfigForm::class);
        if ($form->getElements() === []) {
            $form->init();
        }

        $hasApiSecret = trim((string) $settings->get(self::SETTING_API_SECRET, '')) !== '';
        $hasWebhookSecret = trim((string) $settings->get(self::SETTING_WEBHOOK_SECRET, '')) !== '';
        $hasPreviousWebhookSecret = trim((string) $settings->get(self::SETTING_PREVIOUS_WEBHOOK_SECRET, '')) !== '';

        $form->setSecretStatus($hasApiSecret, $hasWebhookSecret, $hasPreviousWebhookSecret);

        $defaultCurrency = strtoupper(trim((string) $settings->get(self::SETTING_DEFAULT_CURRENCY, self::DEFAULT_CURRENCY)));
        if (!Catalog::isSupportedPricingCurrency($defaultCurrency)) {
            $defaultCurrency = self::DEFAULT_CURRENCY;
        }

        $form->setData([
            'api_key'                       => trim((string) $settings->get(self::SETTING_API_KEY, '')),
            'api_secret'                    => '',
            'clear_api_secret'              => '0',
            'project_id'                    => trim((string) $settings->get(self::SETTING_PROJECT_ID, '')),
            'webhook_secret'                => '',
            'clear_webhook_secret'          => '0',
            'previous_webhook_secret'       => '',
            'clear_previous_webhook_secret' => '0',
            'base_url'                      => trim((string) $settings->get(self::SETTING_BASE_URL, self::DEFAULT_BASE_URL)) ?: self::DEFAULT_BASE_URL,
            'webhook_tolerance'             => (string) ((int) $settings->get(self::SETTING_WEBHOOK_TOLERANCE, self::DEFAULT_WEBHOOK_TOLERANCE)),
            'dedup_ttl'                     => (string) ((int) $settings->get(self::SETTING_DEDUP_TTL, self::DEFAULT_DEDUP_TTL)),
            'default_currency'              => $defaultCurrency,
            'button_label'                  => trim((string) $settings->get(self::SETTING_BUTTON_LABEL, self::DEFAULT_BUTTON_LABEL)) ?: self::DEFAULT_BUTTON_LABEL,
        ]);
        $form->prepare();

        $webhookUrl = $this->resolveCanonicalWebhookUrl($renderer);
        $safeWebhookUrl = Security::escapeHtml($webhookUrl);

        $banner = '<div class="paymos-config-intro">'
            . '<p><strong>Paymos Crypto Payments</strong> &mdash; '
            . 'Accept 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT across 13 mainnet networks. '
            . 'Production (<code>pk_live_*</code> / <code>rk_live_*</code>) and Sandbox (<code>pk_test_*</code> / <code>rk_test_*</code>) '
            . 'both connect to <code>https://api.paymos.io</code>. '
            . 'Configure your webhook endpoint URL in the Paymos dashboard as <code>' . $safeWebhookUrl . '</code>. '
            . '<a href="https://paymos.io/docs/overview" target="_blank" rel="noopener noreferrer">Documentation</a></p>'
            . '</div>';

        return $banner . $renderer->formCollection($form, false);
    }

    /**
     * Validate CSRF token and inputs via Laminas Form, then persist updated settings safely.
     */
    public function handleConfigForm(AbstractController $controller)
    {
        $services = $this->getServiceLocator();
        $settings = $services->get('Omeka\Settings');
        $formElementManager = $services->get('FormElementManager');

        /** @var ConfigForm $form */
        $form = $formElementManager->get(ConfigForm::class);
        if ($form->getElements() === []) {
            $form->init();
        }

        $postData = $controller->params()->fromPost();
        if (!is_array($postData)) {
            $postData = [];
        }

        $form->setData($postData);
        if (!$form->isValid()) {
            $this->addControllerFormErrors($controller, $form);

            return false;
        }

        $data = $form->getData();
        if (!is_array($data)) {
            return false;
        }

        $apiKey = isset($data['api_key']) && is_string($data['api_key']) ? trim($data['api_key']) : '';
        if ($apiKey !== '' && (Security::hasUnsafeControlChars($apiKey) || !Catalog::isValidApiKeyFormat($apiKey))) {
            $this->addControllerError($controller, 'Invalid Paymos API key format. Expected pk_live_*, pk_test_*, rk_live_*, or rk_test_*.');

            return false;
        }

        $projectId = isset($data['project_id']) && is_string($data['project_id']) ? trim($data['project_id']) : '';
        if (
            $projectId !== ''
            && (preg_match('/\A[A-Za-z0-9_-]{4,128}\z/', $projectId) !== 1 || Security::containsSecretPrefix($projectId))
        ) {
            $this->addControllerError($controller, 'Invalid Paymos project ID format.');

            return false;
        }

        $rawBaseUrl = isset($data['base_url']) && is_string($data['base_url']) ? trim($data['base_url']) : '';
        try {
            $validatedBaseUrl = Security::validateBaseUrl($rawBaseUrl, false);
        } catch (\InvalidArgumentException) {
            $this->addControllerError($controller, 'Invalid API Base URL. Use an HTTPS public origin such as https://api.paymos.io.');

            return false;
        }

        $tolerance = filter_var(
            $data['webhook_tolerance'] ?? WebhookVerifier::DEFAULT_TOLERANCE_SECONDS,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1, 'max_range' => WebhookVerifier::MAX_TOLERANCE_SECONDS]]
        );
        if (!is_int($tolerance)) {
            $this->addControllerError($controller, 'Webhook timestamp tolerance must be between 1 and 86400 seconds.');

            return false;
        }

        $dedupTtl = filter_var(
            $data['dedup_ttl'] ?? FileDedupStore::DEFAULT_TTL_SECONDS,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => FileDedupStore::MIN_TTL_SECONDS, 'max_range' => FileDedupStore::MAX_TTL_SECONDS]]
        );
        if (!is_int($dedupTtl)) {
            $this->addControllerError($controller, 'Webhook deduplication TTL must be between 60 and 604800 seconds.');

            return false;
        }

        $defaultCurrency = isset($data['default_currency']) && is_string($data['default_currency'])
            ? strtoupper(trim($data['default_currency']))
            : self::DEFAULT_CURRENCY;
        if (!Catalog::isSupportedPricingCurrency($defaultCurrency)) {
            $this->addControllerError($controller, 'Unsupported default pricing currency.');

            return false;
        }

        $rawButtonLabel = isset($data['button_label']) && is_string($data['button_label'])
            ? $data['button_label']
            : self::DEFAULT_BUTTON_LABEL;
        $buttonLabel = Security::safeSubstr(trim(Security::stripUnsafeControlChars($rawButtonLabel)), 80);
        if ($buttonLabel === '') {
            $buttonLabel = self::DEFAULT_BUTTON_LABEL;
        }

        $secretMap = [
            'api_secret'              => [self::SETTING_API_SECRET, 'clear_api_secret'],
            'webhook_secret'          => [self::SETTING_WEBHOOK_SECRET, 'clear_webhook_secret'],
            'previous_webhook_secret' => [self::SETTING_PREVIOUS_WEBHOOK_SECRET, 'clear_previous_webhook_secret'],
        ];

        $resolvedSecrets = [];
        foreach ($secretMap as $formField => [$settingKey, $clearField]) {
            $clearRequested = !empty($data[$clearField]) && (string) $data[$clearField] === '1';
            $submitted = isset($data[$formField]) && is_string($data[$formField]) ? trim($data[$formField]) : '';

            if ($clearRequested) {
                $resolvedSecrets[$settingKey] = '';
            } elseif ($submitted !== '') {
                if (Security::hasUnsafeControlChars($submitted) || preg_match('/\s/', $submitted) === 1) {
                    $this->addControllerError($controller, 'Secret values must not contain whitespace or control characters.');

                    return false;
                }
                $resolvedSecrets[$settingKey] = $submitted;
            } else {
                $resolvedSecrets[$settingKey] = trim((string) $settings->get($settingKey, ''));
            }
        }

        $settings->set(self::SETTING_API_KEY, $apiKey);
        $settings->set(self::SETTING_API_SECRET, $resolvedSecrets[self::SETTING_API_SECRET]);
        $settings->set(self::SETTING_PROJECT_ID, $projectId);
        $settings->set(self::SETTING_WEBHOOK_SECRET, $resolvedSecrets[self::SETTING_WEBHOOK_SECRET]);
        $settings->set(self::SETTING_PREVIOUS_WEBHOOK_SECRET, $resolvedSecrets[self::SETTING_PREVIOUS_WEBHOOK_SECRET]);
        $settings->set(self::SETTING_BASE_URL, $validatedBaseUrl);
        $settings->set(self::SETTING_WEBHOOK_TOLERANCE, $tolerance);
        $settings->set(self::SETTING_DEDUP_TTL, $dedupTtl);
        $settings->set(self::SETTING_DEFAULT_CURRENCY, $defaultCurrency);
        $settings->set(self::SETTING_BUTTON_LABEL, $buttonLabel);

        return true;
    }

    private function resolveCanonicalWebhookUrl(PhpRenderer $renderer): string
    {
        try {
            $url = $renderer->url('paymos-webhook', [], ['force_canonical' => true]);
            if (is_string($url) && trim($url) !== '' && !Security::hasUnsafeControlChars($url)) {
                return trim($url);
            }
        } catch (\Throwable) {
            // Fall back cleanly when router/url helper is unavailable.
        }

        return '/paymos/webhook';
    }

    private function resolveMessenger(AbstractController $controller): ?object
    {
        if (method_exists($controller, 'plugin')) {
            try {
                $messenger = $controller->plugin('messenger');
                if (is_object($messenger)) {
                    return $messenger;
                }
            } catch (\Throwable) {
                // Messenger controller plugin not registered; fall through safely.
            }
        }

        if (method_exists($controller, 'messenger')) {
            try {
                $messenger = $controller->messenger();
                if (is_object($messenger)) {
                    return $messenger;
                }
            } catch (\Throwable) {
                return null;
            }
        }

        return null;
    }

    private function addControllerFormErrors(AbstractController $controller, ConfigForm $form): void
    {
        $messenger = $this->resolveMessenger($controller);
        if ($messenger !== null && method_exists($messenger, 'addFormErrors')) {
            $messenger->addFormErrors($form);
        }
    }

    private function addControllerError(AbstractController $controller, string $message): void
    {
        $messenger = $this->resolveMessenger($controller);
        if ($messenger !== null && method_exists($messenger, 'addError')) {
            $messenger->addError($message);
        }
    }
}
