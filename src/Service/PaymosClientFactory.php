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
use PaymosPayments\Paymos\Catalog;
use PaymosPayments\Paymos\Client;
use PaymosPayments\Paymos\Security;
use Psr\Container\ContainerInterface;

/**
 * Service factory for PaymosPayments\Paymos\Client configured from Omeka\Settings.
 */
class PaymosClientFactory implements FactoryInterface
{
    public function __invoke(ContainerInterface $services, $requestedName, ?array $options = null): Client
    {
        $settings = $services->get('Omeka\Settings');

        $apiKey = trim((string) $settings->get(Module::SETTING_API_KEY, ''));
        $apiSecret = trim((string) $settings->get(Module::SETTING_API_SECRET, ''));
        $projectId = trim((string) $settings->get(Module::SETTING_PROJECT_ID, ''));
        $rawBaseUrl = trim((string) $settings->get(Module::SETTING_BASE_URL, Catalog::DEFAULT_BASE_URL));

        if ($apiKey !== '' && !Catalog::isValidApiKeyFormat($apiKey)) {
            $apiKey = '';
        }

        try {
            $baseUrl = Security::validateBaseUrl($rawBaseUrl, false);
        } catch (\InvalidArgumentException) {
            $baseUrl = Catalog::DEFAULT_BASE_URL;
        }

        return new Client(
            $apiKey,
            $apiSecret,
            $projectId,
            $baseUrl
        );
    }
}
