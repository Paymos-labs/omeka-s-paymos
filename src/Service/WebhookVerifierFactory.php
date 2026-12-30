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

namespace PaymosPayments\Service;

use Laminas\ServiceManager\Factory\FactoryInterface;
use PaymosPayments\Module;
use PaymosPayments\Paymos\WebhookVerifier;
use Psr\Container\ContainerInterface;

/**
 * Service factory for PaymosPayments\Paymos\WebhookVerifier configured from Omeka\Settings.
 */
class WebhookVerifierFactory implements FactoryInterface
{
    public function __invoke(ContainerInterface $services, $requestedName, ?array $options = null): WebhookVerifier
    {
        $settings = $services->get('Omeka\Settings');

        $primarySecret = trim((string) $settings->get(Module::SETTING_WEBHOOK_SECRET, ''));
        $previousSecret = trim((string) $settings->get(Module::SETTING_PREVIOUS_WEBHOOK_SECRET, ''));
        $apiKey = trim((string) $settings->get(Module::SETTING_API_KEY, ''));
        $rawTolerance = $settings->get(Module::SETTING_WEBHOOK_TOLERANCE, WebhookVerifier::DEFAULT_TOLERANCE_SECONDS);

        $tolerance = filter_var(
            $rawTolerance,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1, 'max_range' => WebhookVerifier::MAX_TOLERANCE_SECONDS]]
        );

        return new WebhookVerifier(
            $primarySecret,
            $previousSecret !== '' ? $previousSecret : null,
            is_int($tolerance) ? $tolerance : WebhookVerifier::DEFAULT_TOLERANCE_SECONDS,
            $apiKey
        );
    }
}
