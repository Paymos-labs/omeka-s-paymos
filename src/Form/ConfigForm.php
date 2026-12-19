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

namespace PaymosPayments\Form;

use Laminas\Form\Element;
use Laminas\Form\Form;
use PaymosPayments\Paymos\Catalog;
use PaymosPayments\Paymos\FileDedupStore;
use PaymosPayments\Paymos\WebhookVerifier;

/**
 * CSRF-protected Laminas Form for Omeka S Paymos module configuration.
 *
 * Secret inputs (api_secret, webhook_secret, previous_webhook_secret) always render with
 * empty values and autocomplete="new-password" so raw secrets are never echoed into HTML.
 */
class ConfigForm extends Form
{
    public const CSRF_ELEMENT_NAME = 'paymos_config_csrf';

    private bool $initialized = false;

    public function init(): void
    {
        if ($this->initialized) {
            return;
        }
        $this->initialized = true;

        // Avoid duplicate CSRF inputs when Omeka\Form\Initializer\Csrf already attached one.
        $existingCsrf = $this->findCsrfElement();
        if ($existingCsrf !== null) {
            $existingLabel = $existingCsrf->getOption('label');
            if (!is_string($existingLabel) || trim($existingLabel) === '') {
                $existingCsrf->setOption('label', 'CSRF');
            }
        } else {
            $this->add([
                'name'    => self::CSRF_ELEMENT_NAME,
                'type'    => Element\Csrf::class,
                'options' => [
                    'label'        => 'CSRF',
                    'csrf_options' => [
                        'timeout' => 3600,
                    ],
                ],
            ]);
        }

        $this->add([
            'name'    => 'api_key',
            'type'    => Element\Text::class,
            'options' => [
                'label' => 'Paymos API Key (Public Key)',
                'info'  => 'Payment key (pk_live_* for Production or pk_test_* for Sandbox) or payout key (rk_live_* / rk_test_*).',
            ],
            'attributes' => [
                'id'           => 'paymos-api-key',
                'autocomplete' => 'off',
                'spellcheck'   => 'false',
                'placeholder'  => 'pk_live_... / pk_test_...',
            ],
        ]);

        $this->add([
            'name'    => 'api_secret',
            'type'    => Element\Password::class,
            'options' => [
                'label' => 'Paymos API Secret',
                'info'  => 'Status: Not configured. Used to sign HMAC-SHA256 API requests. Never echoed back into this form.',
            ],
            'attributes' => [
                'id'           => 'paymos-api-secret',
                'value'        => '',
                'autocomplete' => 'new-password',
                'placeholder'  => 'Leave blank to keep existing secret',
            ],
        ]);

        $this->add([
            'name'    => 'clear_api_secret',
            'type'    => Element\Checkbox::class,
            'options' => [
                'label'              => 'Clear stored API Secret',
                'use_hidden_element' => true,
                'checked_value'      => '1',
                'unchecked_value'    => '0',
            ],
            'attributes' => [
                'id' => 'paymos-clear-api-secret',
            ],
        ]);

        $this->add([
            'name'    => 'project_id',
            'type'    => Element\Text::class,
            'options' => [
                'label' => 'Default Project ID',
                'info'  => 'Default Paymos project identifier used when creating invoices (e.g. prj_...).',
            ],
            'attributes' => [
                'id'           => 'paymos-project-id',
                'autocomplete' => 'off',
                'spellcheck'   => 'false',
                'placeholder'  => 'prj_...',
            ],
        ]);

        $this->add([
            'name'    => 'webhook_secret',
            'type'    => Element\Password::class,
            'options' => [
                'label' => 'Primary Webhook Secret',
                'info'  => 'Status: Not configured. Signing secret (whsec_...) used to verify X-Webhook-Signature headers. Never echoed back.',
            ],
            'attributes' => [
                'id'           => 'paymos-webhook-secret',
                'value'        => '',
                'autocomplete' => 'new-password',
                'placeholder'  => 'Leave blank to keep existing secret',
            ],
        ]);

        $this->add([
            'name'    => 'clear_webhook_secret',
            'type'    => Element\Checkbox::class,
            'options' => [
                'label'              => 'Clear stored Primary Webhook Secret',
                'use_hidden_element' => true,
                'checked_value'      => '1',
                'unchecked_value'    => '0',
            ],
            'attributes' => [
                'id' => 'paymos-clear-webhook-secret',
            ],
        ]);

        $this->add([
            'name'    => 'previous_webhook_secret',
            'type'    => Element\Password::class,
            'options' => [
                'label' => 'Previous Webhook Secret (Rotation)',
                'info'  => 'Status: Not configured. Optional previous secret accepted during zero-downtime secret rotation. Never echoed back.',
            ],
            'attributes' => [
                'id'           => 'paymos-previous-webhook-secret',
                'value'        => '',
                'autocomplete' => 'new-password',
                'placeholder'  => 'Leave blank to keep existing secret',
            ],
        ]);

        $this->add([
            'name'    => 'clear_previous_webhook_secret',
            'type'    => Element\Checkbox::class,
            'options' => [
                'label'              => 'Clear stored Previous Webhook Secret',
                'use_hidden_element' => true,
                'checked_value'      => '1',
                'unchecked_value'    => '0',
            ],
            'attributes' => [
                'id' => 'paymos-clear-previous-webhook-secret',
            ],
        ]);

        $this->add([
            'name'    => 'base_url',
            'type'    => Element\Url::class,
            'options' => [
                'label' => 'API Base URL',
                'info'  => 'Canonical shared host: https://api.paymos.io (HTTPS required; private and loopback targets are blocked).',
            ],
            'attributes' => [
                'id'           => 'paymos-base-url',
                'autocomplete' => 'off',
                'spellcheck'   => 'false',
                'value'        => Catalog::DEFAULT_BASE_URL,
            ],
        ]);

        $this->add([
            'name'    => 'webhook_tolerance',
            'type'    => Element\Number::class,
            'options' => [
                'label' => 'Webhook Replay Tolerance (seconds)',
                'info'  => 'Allowed clock skew window for X-Webhook-Signature timestamps (1 to 86400 seconds; default 300).',
            ],
            'attributes' => [
                'id'    => 'paymos-webhook-tolerance',
                'min'   => 1,
                'max'   => WebhookVerifier::MAX_TOLERANCE_SECONDS,
                'step'  => 1,
                'value' => WebhookVerifier::DEFAULT_TOLERANCE_SECONDS,
            ],
        ]);

        $this->add([
            'name'    => 'dedup_ttl',
            'type'    => Element\Number::class,
            'options' => [
                'label' => 'Webhook Deduplication TTL (seconds)',
                'info'  => 'Retention window for processed webhook event IDs (60 to 604800 seconds; default 86400).',
            ],
            'attributes' => [
                'id'    => 'paymos-dedup-ttl',
                'min'   => FileDedupStore::MIN_TTL_SECONDS,
                'max'   => FileDedupStore::MAX_TTL_SECONDS,
                'step'  => 1,
                'value' => FileDedupStore::DEFAULT_TTL_SECONDS,
            ],
        ]);

        $this->add([
            'name'    => 'default_currency',
            'type'    => Element\Select::class,
            'options' => [
                'label'         => 'Default Pricing Currency',
                'info'          => 'Supported pricing currencies: 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), and gold-backed XAUT.',
                'value_options' => Catalog::getCurrencySelectValueOptions(),
            ],
            'attributes' => [
                'id'    => 'paymos-default-currency',
                'value' => 'USD',
            ],
        ]);

        $this->add([
            'name'    => 'button_label',
            'type'    => Element\Text::class,
            'options' => [
                'label' => 'Default Checkout Button Label',
                'info'  => 'Fallback button text used by Paymos Checkout site page blocks (max 80 characters).',
            ],
            'attributes' => [
                'id'        => 'paymos-button-label',
                'maxlength' => 80,
                'value'     => 'Pay with Paymos',
            ],
        ]);

        $inputFilter = $this->getInputFilter();
        $optionalFields = [
            'api_key',
            'api_secret',
            'clear_api_secret',
            'project_id',
            'webhook_secret',
            'clear_webhook_secret',
            'previous_webhook_secret',
            'clear_previous_webhook_secret',
            'base_url',
            'webhook_tolerance',
            'dedup_ttl',
            'default_currency',
            'button_label',
        ];
        foreach ($optionalFields as $fieldName) {
            $inputFilter->add([
                'name'     => $fieldName,
                'required' => false,
            ]);
        }
    }

    /**
     * Update non-sensitive status indicators on secret fields without ever exposing secret values.
     */
    public function setSecretStatus(bool $hasApiSecret, bool $hasWebhookSecret, bool $hasPreviousWebhookSecret): void
    {
        $this->updateSecretFieldInfo(
            'api_secret',
            $hasApiSecret,
            'Used to sign HMAC-SHA256 API requests. Never echoed back into this form.'
        );
        $this->updateSecretFieldInfo(
            'webhook_secret',
            $hasWebhookSecret,
            'Signing secret (whsec_...) used to verify X-Webhook-Signature headers. Never echoed back.'
        );
        $this->updateSecretFieldInfo(
            'previous_webhook_secret',
            $hasPreviousWebhookSecret,
            'Optional previous secret accepted during zero-downtime secret rotation. Never echoed back.'
        );
    }

    private function findCsrfElement(): ?Element\Csrf
    {
        foreach ($this->getElements() as $element) {
            if ($element instanceof Element\Csrf) {
                return $element;
            }
        }

        return null;
    }

    private function updateSecretFieldInfo(string $elementName, bool $isConfigured, string $suffix): void
    {
        if (!$this->has($elementName)) {
            return;
        }
        $element = $this->get($elementName);
        $statusText = $isConfigured ? 'Configured (leave blank to keep existing secret).' : 'Not configured.';
        $element->setOption('info', 'Status: ' . $statusText . ' ' . $suffix);
        $element->setValue('');
    }
}
