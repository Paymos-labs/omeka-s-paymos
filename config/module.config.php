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

use Laminas\Router\Http\Literal;

return [
    'controllers' => [
        'factories' => [
            Controller\WebhookController::class => Service\WebhookControllerFactory::class,
        ],
    ],
    'form_elements' => [
        'factories' => [
            Form\ConfigForm::class => Service\ConfigFormFactory::class,
        ],
    ],
    'block_layouts' => [
        'factories' => [
            'paymosCheckout' => Service\PaymosCheckoutBlockFactory::class,
        ],
    ],
    'service_manager' => [
        'factories' => [
            Paymos\Client::class          => Service\PaymosClientFactory::class,
            Paymos\WebhookVerifier::class => Service\WebhookVerifierFactory::class,
        ],
        'aliases' => [
            'PaymosPayments\PaymosClient'    => Paymos\Client::class,
            'PaymosPayments\WebhookVerifier' => Paymos\WebhookVerifier::class,
        ],
    ],
    'router' => [
        'routes' => [
            'paymos-webhook' => [
                'type'    => Literal::class,
                'options' => [
                    'route'    => '/paymos/webhook',
                    'defaults' => [
                        'controller' => Controller\WebhookController::class,
                        'action'     => 'receive',
                    ],
                ],
            ],
        ],
    ],
    'view_manager' => [
        'template_path_stack' => [
            dirname(__DIR__) . '/view',
        ],
    ],
    'paymos_payments' => [
        'config' => [
            'paymos_payments_api_key'                 => '',
            'paymos_payments_api_secret'              => '',
            'paymos_payments_project_id'              => '',
            'paymos_payments_webhook_secret'          => '',
            'paymos_payments_previous_webhook_secret' => '',
            'paymos_payments_base_url'                => 'https://api.paymos.io',
            'paymos_payments_webhook_tolerance'       => 300,
            'paymos_payments_default_currency'        => 'USD',
            'paymos_payments_button_label'            => 'Pay with Paymos',
            'paymos_payments_dedup_ttl'               => 86400,
            'paymos_payments_dedup_max_entries'       => 10000,
            'paymos_payments_dedup_file_path'         => '',
        ],
    ],
];
