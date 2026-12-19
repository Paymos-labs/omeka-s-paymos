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
use PaymosPayments\Site\BlockLayout\PaymosCheckoutBlock;
use Psr\Container\ContainerInterface;

/**
 * Service factory for PaymosPayments\Site\BlockLayout\PaymosCheckoutBlock.
 */
class PaymosCheckoutBlockFactory implements FactoryInterface
{
    public function __invoke(ContainerInterface $services, $requestedName, ?array $options = null): PaymosCheckoutBlock
    {
        $settings = $services->get('Omeka\Settings');

        $defaultCurrency = trim((string) $settings->get(Module::SETTING_DEFAULT_CURRENCY, 'USD'));
        $defaultButtonLabel = trim((string) $settings->get(Module::SETTING_BUTTON_LABEL, 'Pay with Paymos'));

        return new PaymosCheckoutBlock(
            $defaultCurrency !== '' ? $defaultCurrency : 'USD',
            $defaultButtonLabel !== '' ? $defaultButtonLabel : 'Pay with Paymos'
        );
    }
}
