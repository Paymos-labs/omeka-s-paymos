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

namespace PaymosPayments\Paymos;

/**
 * Canonical Paymos catalog constants: supported settlement assets, mainnet
 * networks, invoice statuses, webhook event types, and ISO 4217 fiat minor units.
 */
final class Catalog
{
    public const MODULE_VERSION = '1.0.0';
    public const DEFAULT_BASE_URL = 'https://api.paymos.io';
    public const USER_AGENT_PREFIX = 'paymos-omeka-s/';
    public const PROBLEM_TYPE_BASE = 'https://paymos.io/docs/errors/codes#';

    /**
     * 4 supported stablecoins (2 invoice decimal places).
     *
     * @var list<string>
     */
    public const STABLECOIN_ASSETS = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
    ];

    /**
     * 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
     *
     * @var list<string>
     */
    public const GOLD_BACKED_ASSETS = [
        'XAUT',
    ];

    /**
     * All 5 supported settlement assets: 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT.
     *
     * @var list<string>
     */
    public const SUPPORTED_ASSETS = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
        'XAUT',
    ];

    /**
     * Invoice decimal precision per supported settlement asset.
     *
     * @var array<string, int>
     */
    public const ASSET_DECIMALS = [
        'USDT' => 2,
        'USDC' => 2,
        'USD1' => 2,
        'DAI'  => 2,
        'XAUT' => 6,
    ];

    /**
     * 13 mainnet networks supported for incoming deposits.
     *
     * @var list<string>
     */
    public const DEPOSIT_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'NEAR',
        'SUI',
        'PLASMA',
    ];

    /**
     * 11 mainnet networks supported for outgoing withdrawals (NEAR and SUI are deposit-only).
     *
     * @var list<string>
     */
    public const WITHDRAWAL_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'PLASMA',
    ];

    /**
     * Deposit-only mainnet networks (not available for withdrawals).
     *
     * @var list<string>
     */
    public const DEPOSIT_ONLY_NETWORKS = [
        'NEAR',
        'SUI',
    ];

    /**
     * All 9 canonical Paymos invoice statuses.
     *
     * @var list<string>
     */
    public const INVOICE_STATUSES = [
        'awaiting_client',
        'awaiting_payment',
        'confirming',
        'underpaid_waiting',
        'paid',
        'paid_over',
        'underpaid',
        'expired',
        'cancelled',
    ];

    /**
     * Terminal invoice statuses.
     *
     * @var list<string>
     */
    public const TERMINAL_INVOICE_STATUSES = [
        'paid',
        'paid_over',
        'underpaid',
        'expired',
        'cancelled',
    ];

    /**
     * Settled paid invoice statuses.
     *
     * @var list<string>
     */
    public const PAID_INVOICE_STATUSES = [
        'paid',
        'paid_over',
    ];

    /**
     * All 18 canonical Paymos webhook event types:
     * 9 invoice events, 6 withdrawal events, and 3 payment-channel events.
     *
     * @var list<string>
     */
    public const WEBHOOK_EVENTS = [
        // Invoice events (9)
        'invoice.awaiting_payment',
        'invoice.confirming',
        'invoice.underpaid_waiting',
        'invoice.paid',
        'invoice.paid_over',
        'invoice.underpaid',
        'invoice.expired',
        'invoice.cancelled',
        'invoice.paid_late',
        // Withdrawal events (6; invoice refunds emit withdrawal.* with data.type = "refund")
        'withdrawal.created',
        'withdrawal.processing',
        'withdrawal.completed',
        'withdrawal.failed',
        'withdrawal.cancelled',
        'withdrawal.completion_rewound',
        // Payment channel events (3)
        'payment_channel.deposit.confirming',
        'payment_channel.deposit.reorged',
        'payment_channel.deposit.confirmed',
    ];

    /**
     * Exact 45 ISO 4217 fiat currencies supported by Paymos and their decimal minor units:
     * 4 zero-decimal, 2 three-decimal, and 39 two-decimal currencies.
     *
     * @var array<string, int>
     */
    public const FIAT_CURRENCIES = [
        // 0 decimal places (4)
        'JPY' => 0,
        'KRW' => 0,
        'VND' => 0,
        'CLP' => 0,
        // 3 decimal places (2)
        'BHD' => 3,
        'KWD' => 3,
        // 2 decimal places (39)
        'USD' => 2,
        'EUR' => 2,
        'GBP' => 2,
        'CHF' => 2,
        'CAD' => 2,
        'AUD' => 2,
        'NZD' => 2,
        'PLN' => 2,
        'CZK' => 2,
        'DKK' => 2,
        'SEK' => 2,
        'NOK' => 2,
        'HUF' => 2,
        'RUB' => 2,
        'UAH' => 2,
        'GEL' => 2,
        'CNY' => 2,
        'HKD' => 2,
        'INR' => 2,
        'IDR' => 2,
        'MYR' => 2,
        'PHP' => 2,
        'THB' => 2,
        'PKR' => 2,
        'SGD' => 2,
        'BRL' => 2,
        'MXN' => 2,
        'ARS' => 2,
        'TRY' => 2,
        'AED' => 2,
        'ILS' => 2,
        'NGN' => 2,
        'ZAR' => 2,
        'BDT' => 2,
        'BMD' => 2,
        'LKR' => 2,
        'MMK' => 2,
        'SAR' => 2,
        'TWD' => 2,
    ];

    /**
     * Supported server-calculated refund modes for POST /v1/refunds.
     *
     * @var list<string>
     */
    public const REFUND_MODES = [
        'full',
        'overpayment',
    ];

    /**
     * Supported sandbox refund simulation statuses.
     *
     * @var list<string>
     */
    public const SANDBOX_REFUND_STATUSES = [
        'completed',
        'failed',
        'cancelled',
    ];

    /**
     * Supported sandbox invoice payment simulation stages.
     *
     * @var list<string>
     */
    public const SANDBOX_INVOICE_STAGES = [
        'paid',
        'overpaid',
        'underpay',
        'cancel',
    ];

    /**
     * Supported sandbox payment channel deposit simulation stages.
     *
     * @var list<string>
     */
    public const SANDBOX_CHANNEL_DEPOSIT_STAGES = [
        'confirming',
        'reorged',
        'confirmed',
    ];

    public static function userAgent(): string
    {
        return self::USER_AGENT_PREFIX . self::MODULE_VERSION;
    }

    public static function isStablecoin(string $symbol): bool
    {
        return in_array(strtoupper(trim($symbol)), self::STABLECOIN_ASSETS, true);
    }

    public static function isGoldBackedAsset(string $symbol): bool
    {
        return in_array(strtoupper(trim($symbol)), self::GOLD_BACKED_ASSETS, true);
    }

    public static function isSupportedAsset(string $symbol): bool
    {
        return in_array(strtoupper(trim($symbol)), self::SUPPORTED_ASSETS, true);
    }

    public static function isSupportedDepositNetwork(string $network): bool
    {
        return in_array(strtoupper(trim($network)), self::DEPOSIT_NETWORKS, true);
    }

    public static function isSupportedWithdrawalNetwork(string $network): bool
    {
        return in_array(strtoupper(trim($network)), self::WITHDRAWAL_NETWORKS, true);
    }

    public static function isSupportedFiatCurrency(string $currency): bool
    {
        return array_key_exists(strtoupper(trim($currency)), self::FIAT_CURRENCIES);
    }

    public static function isSupportedPricingCurrency(string $currency): bool
    {
        return self::isSupportedFiatCurrency($currency) || self::isSupportedAsset($currency);
    }

    public static function getCurrencyDecimals(string $currency): ?int
    {
        $upper = strtoupper(trim($currency));
        if (array_key_exists($upper, self::FIAT_CURRENCIES)) {
            return self::FIAT_CURRENCIES[$upper];
        }
        if (array_key_exists($upper, self::ASSET_DECIMALS)) {
            return self::ASSET_DECIMALS[$upper];
        }

        return null;
    }

    public static function isInvoiceStatus(string $status): bool
    {
        return in_array(trim($status), self::INVOICE_STATUSES, true);
    }

    public static function isWebhookEvent(string $eventType): bool
    {
        return in_array(trim($eventType), self::WEBHOOK_EVENTS, true);
    }

    public static function isPaymentApiKey(string $apiKey): bool
    {
        return preg_match('/\Apk_(?:live|test)_[A-Za-z0-9._-]{1,128}\z/', $apiKey) === 1;
    }

    public static function isPayoutApiKey(string $apiKey): bool
    {
        return preg_match('/\Ark_(?:live|test)_[A-Za-z0-9._-]{1,128}\z/', $apiKey) === 1;
    }

    public static function isValidApiKeyFormat(string $apiKey): bool
    {
        return self::isPaymentApiKey($apiKey) || self::isPayoutApiKey($apiKey);
    }

    public static function isSandboxApiKey(string $apiKey): bool
    {
        return preg_match('/\A(?:pk|rk)_test_[A-Za-z0-9._-]{1,128}\z/', $apiKey) === 1;
    }

    public static function isProductionApiKey(string $apiKey): bool
    {
        return preg_match('/\A(?:pk|rk)_live_[A-Za-z0-9._-]{1,128}\z/', $apiKey) === 1;
    }

    /**
     * Return labeled currency select options grouped cleanly for Omeka S forms.
     *
     * @return array<string, array{label:string, options:array<string, string>}>
     */
    public static function getCurrencySelectValueOptions(): array
    {
        $fiatOptions = [];
        foreach (array_keys(self::FIAT_CURRENCIES) as $code) {
            $fiatOptions[$code] = $code;
        }

        $stablecoinOptions = [];
        foreach (self::STABLECOIN_ASSETS as $asset) {
            $stablecoinOptions[$asset] = $asset;
        }

        $goldOptions = [];
        foreach (self::GOLD_BACKED_ASSETS as $asset) {
            $goldOptions[$asset] = $asset . ' (Gold-backed)';
        }

        return [
            'fiat' => [
                'label'   => 'Fiat Currencies (45 ISO 4217)',
                'options' => $fiatOptions,
            ],
            'stablecoins' => [
                'label'   => 'Stablecoins (4)',
                'options' => $stablecoinOptions,
            ],
            'gold' => [
                'label'   => 'Gold-Backed Asset (1)',
                'options' => $goldOptions,
            ],
        ];
    }
}
