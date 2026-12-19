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
use PaymosPayments\Form\ConfigForm;
use Psr\Container\ContainerInterface;

/**
 * Service factory for PaymosPayments\Form\ConfigForm.
 *
 * Intentionally does NOT invoke $form->init() prematurely so Laminas FormElementManager
 * executes initializers in canonical order (injectFactory -> Omeka Csrf initializer -> callElementInit).
 */
class ConfigFormFactory implements FactoryInterface
{
    public function __invoke(ContainerInterface $services, $requestedName, ?array $options = null): ConfigForm
    {
        return new ConfigForm(null, $options ?? []);
    }
}
