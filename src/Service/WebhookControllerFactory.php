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
use PaymosPayments\Controller\WebhookController;
use PaymosPayments\Module;
use PaymosPayments\Paymos\FileDedupStore;
use PaymosPayments\Paymos\WebhookVerifier;
use Psr\Container\ContainerInterface;

/**
 * Service factory for PaymosPayments\Controller\WebhookController.
 */
class WebhookControllerFactory implements FactoryInterface
{
    public function __invoke(ContainerInterface $services, $requestedName, ?array $options = null): WebhookController
    {
        /** @var WebhookVerifier $verifier */
        $verifier = $services->get(WebhookVerifier::class);
        $settings = $services->get('Omeka\Settings');

        $rawTtl = $settings->get(Module::SETTING_DEDUP_TTL, FileDedupStore::DEFAULT_TTL_SECONDS);
        $ttl = filter_var(
            $rawTtl,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => FileDedupStore::MIN_TTL_SECONDS, 'max_range' => FileDedupStore::MAX_TTL_SECONDS]]
        );

        $dedupPath = null;
        $maxEntries = FileDedupStore::DEFAULT_MAX_ENTRIES;
        if ($services->has('Config')) {
            $config = $services->get('Config');
            if (is_array($config) && isset($config['paymos_payments']['config']) && is_array($config['paymos_payments']['config'])) {
                $cfg = $config['paymos_payments']['config'];
                if (isset($cfg['paymos_payments_dedup_file_path']) && is_string($cfg['paymos_payments_dedup_file_path']) && trim($cfg['paymos_payments_dedup_file_path']) !== '') {
                    $dedupPath = trim($cfg['paymos_payments_dedup_file_path']);
                }
                if (isset($cfg['paymos_payments_dedup_max_entries']) && is_int($cfg['paymos_payments_dedup_max_entries'])) {
                    $maxEntries = $cfg['paymos_payments_dedup_max_entries'];
                }
            }
        }

        if ($dedupPath === null) {
            $privateDir = FileDedupStore::ensurePrivateDirectory(FileDedupStore::defaultPrivateDirectory());
            $dedupPath = $privateDir . DIRECTORY_SEPARATOR . 'webhook-dedup.json';
        }

        $dedupStore = new FileDedupStore(
            $dedupPath,
            is_int($ttl) ? $ttl : FileDedupStore::DEFAULT_TTL_SECONDS,
            $maxEntries
        );

        $apiKey = trim((string) $settings->get(Module::SETTING_API_KEY, ''));
        $controller = new WebhookController($verifier, $dedupStore, null, $apiKey);
        if ($services->has('EventManager')) {
            $eventManager = $services->get('EventManager');
            if (is_object($eventManager)) {
                $controller->setEventManager($eventManager);
            }
        }

        return $controller;
    }
}
