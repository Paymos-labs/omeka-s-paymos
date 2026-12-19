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

use InvalidArgumentException;

/**
 * Zero-dependency PHP 8.1-8.4 Paymos Merchant API v1 client for Omeka S.
 *
 * Security & wire-contract invariants:
 * - Single shared API host https://api.paymos.io (Production vs Sandbox selected by key prefix).
 * - Signs requests with Authorization: HMAC-SHA256 {api_key}:{base64} and X-Request-Timestamp.
 * - Body-less requests sign empty string "" for body_hash (NEVER sha256("")).
 * - Enforces HTTPS on non-loopback hosts, TLS 1.2+, strict SSRF checks, and blocks HTTP redirects.
 * - Validates returned Hosted Checkout payment_url strictly against checkout.paymos.io & pay.paymos.io.
 * - Redacts secrets from all upstream RFC 9457 ProblemDetails error payloads before throwing ApiException.
 */
final class Client
{
    public const DEFAULT_TIMEOUT_SECONDS = 15;
    public const MIN_TIMEOUT_SECONDS = 5;
    public const MAX_TIMEOUT_SECONDS = 60;
    public const DEFAULT_MAX_RETRIES = 2;
    public const DEFAULT_BASE_DELAY_MS = 150;
    public const DEFAULT_MAX_PAGES = 100;
    public const MAX_RESPONSE_BYTES = 4194304; // 4 MiB
    public const MAX_JSON_DEPTH = 32;
    public const STRICT_DECIMAL_PATTERN = '/\A(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\z/';

    /** @var list<string> */
    private const REFUND_FORBIDDEN_FIELDS = [
        'amount',
        'currency',
        'network',
        'destination_address',
        'address',
        'parts',
    ];

    /** @var list<string> */
    private const IDEMPOTENT_RETRY_METHODS = ['GET', 'HEAD', 'OPTIONS'];

    /** @var list<string> */
    private const RATE_LIMIT_RETRY_METHODS = ['GET', 'HEAD', 'OPTIONS', 'POST'];

    private string $apiKey;
    private string $apiSecret;
    private string $projectId;
    private string $baseUrl;
    private int $timeoutSeconds;
    private int $maxRetries;
    private int $baseDelayMs;
    private bool $allowLoopback;

    /** @var callable(string, string, array<string, string>, string, array<int, mixed>): array{status:int, body:string, headers?:array<string, string>}|null */
    private $transport;

    /** @var callable(): int */
    private $clock;

    /** @var callable(int): void */
    private $sleeper;

    /**
     * @param callable(string, string, array<string, string>, string, array<int, mixed>): array{status:int, body:string, headers?:array<string, string>}|null $transport
     * @param callable(): int|null $clock
     * @param callable(int): void|null $sleeper Receives delay in milliseconds.
     */
    public function __construct(
        string $apiKey = '',
        string $apiSecret = '',
        string $projectId = '',
        string $baseUrl = Catalog::DEFAULT_BASE_URL,
        int $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS,
        ?callable $transport = null,
        ?callable $clock = null,
        bool $allowLoopback = false,
        int $maxRetries = self::DEFAULT_MAX_RETRIES,
        int $baseDelayMs = self::DEFAULT_BASE_DELAY_MS,
        ?callable $sleeper = null
    ) {
        if (Security::hasUnsafeControlChars($apiKey) || preg_match('/[\s:]/', $apiKey) === 1) {
            throw new InvalidArgumentException('Paymos API key must not contain whitespace, colons, or control characters.');
        }
        $cleanKey = trim($apiKey);
        if ($cleanKey !== '' && !Catalog::isValidApiKeyFormat($cleanKey)) {
            throw new InvalidArgumentException('Paymos API key must start with pk_live_, pk_test_, rk_live_, or rk_test_.');
        }

        if (Security::hasUnsafeControlChars($apiSecret)) {
            throw new InvalidArgumentException('Paymos API secret must not contain control characters.');
        }
        if (Security::hasUnsafeControlChars($projectId)) {
            throw new InvalidArgumentException('Paymos project_id must not contain control characters.');
        }

        $this->apiKey = $cleanKey;
        $this->apiSecret = trim($apiSecret);
        $this->projectId = trim($projectId);
        $this->allowLoopback = $allowLoopback;
        $this->baseUrl = Security::validateBaseUrl($baseUrl, $allowLoopback);
        $this->timeoutSeconds = max(self::MIN_TIMEOUT_SECONDS, min(self::MAX_TIMEOUT_SECONDS, $timeoutSeconds));
        $this->maxRetries = max(0, min(5, $maxRetries));
        $this->baseDelayMs = max(0, min(10000, $baseDelayMs));
        $this->transport = $transport;
        $this->clock = $clock ?? static fn(): int => time();
        $this->sleeper = $sleeper ?? static function (int $delayMs): void {
            if ($delayMs > 0) {
                usleep($delayMs * 1000);
            }
        };
    }

    public function getBaseUrl(): string
    {
        return $this->baseUrl;
    }

    public function hasCredentials(): bool
    {
        return $this->apiKey !== '' && $this->apiSecret !== '';
    }

    public function isSandbox(): bool
    {
        return Catalog::isSandboxApiKey($this->apiKey);
    }

    // -------------------------------------------------------------------------
    // System
    // -------------------------------------------------------------------------

    /**
     * Query canonical Paymos server time via GET /v1/time -> {"server_time": <int64>}.
     *
     * @return array{server_time:int}
     */
    public function getTime(): array
    {
        $response = $this->request('GET', '/v1/time', null, [], false);
        if (!isset($response['server_time']) || !is_int($response['server_time'])) {
            throw new ApiException(
                ProblemDetails::create(502, 'invalid_upstream_payload', 'Paymos API time response is missing integer server_time.')
            );
        }

        return ['server_time' => $response['server_time']];
    }

    // -------------------------------------------------------------------------
    // Invoices (requires Payment key pk_live_* / pk_test_*)
    // -------------------------------------------------------------------------

    /**
     * Create a hosted Paymos checkout invoice via POST /v1/invoices.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function createInvoice(array $params): array
    {
        $this->requirePaymentKey();

        $projectId = trim((string) ($params['project_id'] ?? $this->projectId));
        if (preg_match('/\A[A-Za-z0-9_-]{4,128}\z/', $projectId) !== 1 || Security::containsSecretPrefix($projectId)) {
            throw new InvalidArgumentException('A valid Paymos project_id is required to create an invoice.');
        }

        $currency = strtoupper(trim((string) ($params['currency'] ?? 'USD')));
        if (!Catalog::isSupportedPricingCurrency($currency)) {
            throw new InvalidArgumentException('Unsupported Paymos currency.');
        }

        $amount = self::validateAmount($params['amount'] ?? null, $currency);

        $rawOrderId = isset($params['external_order_id']) && is_string($params['external_order_id'])
            ? trim($params['external_order_id'])
            : '';
        $externalOrderId = $rawOrderId !== '' ? $rawOrderId : ('omeka_' . Signer::generateUuidV4());
        if (
            Security::hasUnsafeControlChars($externalOrderId)
            || strlen($externalOrderId) > 128
            || str_starts_with(strtolower($externalOrderId), 'wgt_')
        ) {
            throw new InvalidArgumentException('external_order_id must be 1-128 characters without control characters and cannot start with "wgt_".');
        }

        $payload = [
            'project_id'        => $projectId,
            'amount'            => $amount,
            'currency'          => $currency,
            'external_order_id' => $externalOrderId,
        ];

        if (isset($params['network']) && is_string($params['network']) && trim($params['network']) !== '') {
            if (!Catalog::isSupportedAsset($currency)) {
                throw new InvalidArgumentException('network may only be set on crypto-priced invoices.');
            }
            $network = strtoupper(trim($params['network']));
            if (!Catalog::isSupportedDepositNetwork($network)) {
                throw new InvalidArgumentException('Unsupported Paymos deposit network.');
            }
            $payload['network'] = $network;
        }

        if (isset($params['client_id']) && is_string($params['client_id']) && trim($params['client_id']) !== '') {
            $clientId = trim($params['client_id']);
            if (Security::hasUnsafeControlChars($clientId)) {
                throw new InvalidArgumentException('client_id must not contain control characters.');
            }
            $payload['client_id'] = Security::safeSubstr($clientId, 200);
        }

        if (isset($params['customer_fee_percent']) && $params['customer_fee_percent'] !== '') {
            if (is_bool($params['customer_fee_percent'])) {
                throw new InvalidArgumentException('customer_fee_percent must be an integer between 0 and 100.');
            }
            $feePercent = filter_var(
                $params['customer_fee_percent'],
                FILTER_VALIDATE_INT,
                ['options' => ['min_range' => 0, 'max_range' => 100]]
            );
            if (!is_int($feePercent)) {
                throw new InvalidArgumentException('customer_fee_percent must be an integer between 0 and 100.');
            }
            $payload['customer_fee_percent'] = $feePercent;
        }

        if (array_key_exists('products', $params) && $params['products'] !== null) {
            if (!is_array($params['products']) || $params['products'] === [] || count($params['products']) > 50) {
                throw new InvalidArgumentException('Invoice products must contain 1 to 50 items when provided.');
            }
            $sanitizedProducts = [];
            foreach ($params['products'] as $item) {
                if (!is_array($item)) {
                    throw new InvalidArgumentException('Each product item must be an associative array.');
                }
                $title = isset($item['title']) && is_string($item['title']) ? trim($item['title']) : '';
                if ($title === '' || Security::hasUnsafeControlChars($title)) {
                    throw new InvalidArgumentException('Each product item requires a valid title.');
                }
                $qty = filter_var($item['quantity'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (!is_int($qty) || is_bool($item['quantity'] ?? null)) {
                    throw new InvalidArgumentException('Each product item requires an integer quantity >= 1.');
                }
                $rawUnitAmount = $item['unit_amount'] ?? null;
                if (is_bool($rawUnitAmount) || (!is_string($rawUnitAmount) && !is_int($rawUnitAmount) && !is_float($rawUnitAmount))) {
                    throw new InvalidArgumentException('Each product item requires a valid decimal unit_amount string.');
                }
                $unitAmount = trim((string) $rawUnitAmount);
                if (preg_match(self::STRICT_DECIMAL_PATTERN, $unitAmount) !== 1) {
                    throw new InvalidArgumentException('Each product item requires a canonical decimal unit_amount string without leading zeros.');
                }
                $cleanItem = [
                    'title'       => Security::safeSubstr($title, 200),
                    'quantity'    => $qty,
                    'unit_amount' => $unitAmount,
                ];
                if (isset($item['description']) && is_string($item['description']) && trim($item['description']) !== '') {
                    if (Security::hasUnsafeControlChars($item['description'])) {
                        throw new InvalidArgumentException('Product description must not contain control characters.');
                    }
                    $cleanItem['description'] = Security::safeSubstr(trim($item['description']), 2000);
                }
                $sanitizedProducts[] = $cleanItem;
            }
            $payload['products'] = $sanitizedProducts;
        }

        $response = $this->request('POST', '/v1/invoices', $payload, [], true);
        self::assertSafeResponseCheckoutUrl($response);

        return $response;
    }

    /**
     * Fetch an invoice via GET /v1/invoices/{id}.
     *
     * @return array<string, mixed>
     */
    public function getInvoice(string $invoiceId): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');
        $response = $this->request('GET', '/v1/invoices/' . rawurlencode($cleanId), null, [], true);
        self::assertSafeResponseCheckoutUrl($response);

        return $response;
    }

    /**
     * List invoices via GET /v1/invoices.
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listInvoices(array $filters = []): array
    {
        $this->requirePaymentKey();

        return $this->request('GET', '/v1/invoices', null, $filters, true);
    }

    /**
     * Cancel an open invoice via POST /v1/invoices/{id}/cancel with required {"reason": "..."} (1..500 chars).
     *
     * @return array<string, mixed>
     */
    public function cancelInvoice(string $invoiceId, ?string $reason = null): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');
        $cleanReason = self::validateCancellationReason($reason);

        $response = $this->request(
            'POST',
            '/v1/invoices/' . rawurlencode($cleanId) . '/cancel',
            ['reason' => $cleanReason],
            [],
            true
        );
        self::assertSafeResponseCheckoutUrl($response);

        return $response;
    }

    /**
     * Confirm payment asset and deposit network via POST /v1/invoices/{id}/confirm-payment.
     *
     * @return array<string, mixed>
     */
    public function confirmInvoicePayment(string $invoiceId, string $currency, string $network): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');
        $cleanCurrency = strtoupper(trim($currency));
        if (!Catalog::isSupportedAsset($cleanCurrency)) {
            throw new InvalidArgumentException('Unsupported Paymos settlement asset for confirm-payment.');
        }
        $cleanNetwork = strtoupper(trim($network));
        if (!Catalog::isSupportedDepositNetwork($cleanNetwork)) {
            throw new InvalidArgumentException('Unsupported Paymos deposit network for confirm-payment.');
        }

        $response = $this->request(
            'POST',
            '/v1/invoices/' . rawurlencode($cleanId) . '/confirm-payment',
            [
                'currency' => $cleanCurrency,
                'network'  => $cleanNetwork,
            ],
            [],
            true
        );
        self::assertSafeResponseCheckoutUrl($response);

        return $response;
    }

    /**
     * Simulate an invoice payment in Sandbox via POST /v1/sandbox/invoices/{id}/simulate-payment.
     *
     * Live wire contract accepts {"stage": "paid"|"overpaid"|"underpay"|"cancel"} (default "paid").
     *
     * @return array<string, mixed>
     */
    public function simulateInvoicePayment(string $invoiceId, string $stage = 'paid'): array
    {
        $this->requireSandboxPaymentKey();
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');
        $cleanStage = strtolower(trim($stage));
        if (!in_array($cleanStage, Catalog::SANDBOX_INVOICE_STAGES, true)) {
            throw new InvalidArgumentException('Sandbox invoice simulation stage must be "paid", "overpaid", "underpay", or "cancel".');
        }

        return $this->request(
            'POST',
            '/v1/sandbox/invoices/' . rawurlencode($cleanId) . '/simulate-payment',
            ['stage' => $cleanStage],
            [],
            true
        );
    }

    // -------------------------------------------------------------------------
    // Payment Channels & Deposits (requires Payment key pk_live_* / pk_test_*)
    // -------------------------------------------------------------------------

    /**
     * Create a reusable payment channel via POST /v1/payment-channels.
     *
     * Live wire contract takes ONLY required project_id and required external_id (1..128 chars).
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function createPaymentChannel(array $params): array
    {
        $this->requirePaymentKey();

        $projectId = trim((string) ($params['project_id'] ?? $this->projectId));
        if (preg_match('/\A[A-Za-z0-9_-]{4,128}\z/', $projectId) !== 1 || Security::containsSecretPrefix($projectId)) {
            throw new InvalidArgumentException('A valid Paymos project_id is required to create a payment channel.');
        }

        $externalId = isset($params['external_id']) && is_string($params['external_id'])
            ? trim($params['external_id'])
            : '';
        if (
            $externalId === ''
            || strlen($externalId) > 128
            || Security::hasUnsafeControlChars($externalId)
            || Security::containsSecretPrefix($externalId)
        ) {
            throw new InvalidArgumentException('Payment channel external_id is required (1-128 chars, no control chars or secret prefixes).');
        }

        return $this->request('POST', '/v1/payment-channels', [
            'project_id'  => $projectId,
            'external_id' => $externalId,
        ], [], true);
    }

    /**
     * Fetch a payment channel via GET /v1/payment-channels/{id}.
     *
     * @return array<string, mixed>
     */
    public function getPaymentChannel(string $channelId): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($channelId, 'payment_channel_id');

        return $this->request('GET', '/v1/payment-channels/' . rawurlencode($cleanId), null, [], true);
    }

    /**
     * List payment channels via GET /v1/payment-channels.
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listPaymentChannels(array $filters = []): array
    {
        $this->requirePaymentKey();

        return $this->request('GET', '/v1/payment-channels', null, $filters, true);
    }

    /**
     * Block a payment channel via POST /v1/payment-channels/{id}/block (body-less POST).
     *
     * @return array<string, mixed>
     */
    public function blockPaymentChannel(string $channelId): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($channelId, 'payment_channel_id');

        return $this->request('POST', '/v1/payment-channels/' . rawurlencode($cleanId) . '/block', null, [], true);
    }

    /**
     * Unblock a payment channel via POST /v1/payment-channels/{id}/unblock.
     *
     * @return array<string, mixed>
     */
    public function unblockPaymentChannel(string $channelId): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($channelId, 'payment_channel_id');

        return $this->request('POST', '/v1/payment-channels/' . rawurlencode($cleanId) . '/unblock', null, [], true);
    }

    /**
     * Simulate a payment channel deposit in Sandbox via POST /v1/sandbox/payment-channels/{id}/simulate-deposit.
     *
     * Live wire contract requires amount, currency (supported settlement asset), and network (supported
     * deposit network), with optional stage ("confirming"|"reorged"|"confirmed").
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function simulatePaymentChannelDeposit(string $channelId, array $params): array
    {
        $this->requireSandboxPaymentKey();
        $cleanId = self::validateResourceId($channelId, 'payment_channel_id');

        $currency = strtoupper(trim((string) ($params['currency'] ?? '')));
        if (!Catalog::isSupportedAsset($currency)) {
            throw new InvalidArgumentException('Sandbox payment channel deposit requires a supported settlement asset.');
        }

        $network = strtoupper(trim((string) ($params['network'] ?? '')));
        if (!Catalog::isSupportedDepositNetwork($network)) {
            throw new InvalidArgumentException('Sandbox payment channel deposit requires a supported deposit network.');
        }

        $amount = self::validateAmount($params['amount'] ?? null, $currency);

        $payload = [
            'amount'   => $amount,
            'currency' => $currency,
            'network'  => $network,
        ];

        if (isset($params['stage']) && is_string($params['stage']) && trim($params['stage']) !== '') {
            $stage = strtolower(trim($params['stage']));
            if (!in_array($stage, Catalog::SANDBOX_CHANNEL_DEPOSIT_STAGES, true)) {
                throw new InvalidArgumentException('Sandbox payment channel deposit stage must be "confirming", "reorged", or "confirmed".');
            }
            $payload['stage'] = $stage;
        }

        return $this->request(
            'POST',
            '/v1/sandbox/payment-channels/' . rawurlencode($cleanId) . '/simulate-deposit',
            $payload,
            [],
            true
        );
    }

    /**
     * List payment channel deposits via GET /v1/payment-channel-deposits.
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listPaymentChannelDeposits(array $filters = []): array
    {
        $this->requirePaymentKey();

        return $this->request('GET', '/v1/payment-channel-deposits', null, $filters, true);
    }

    /**
     * Fetch a payment channel deposit via GET /v1/payment-channel-deposits/{id}.
     *
     * @return array<string, mixed>
     */
    public function getPaymentChannelDeposit(string $depositId): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($depositId, 'deposit_id');

        return $this->request('GET', '/v1/payment-channel-deposits/' . rawurlencode($cleanId), null, [], true);
    }

    // -------------------------------------------------------------------------
    // Refunds (requires Payment key pk_live_* / pk_test_*)
    // -------------------------------------------------------------------------

    /**
     * Create a server-calculated full or overpayment refund via POST /v1/refunds.
     *
     * @param array<string, mixed> $extraParams Checked to reject disallowed client-supplied finance fields.
     * @return array<string, mixed>
     */
    public function createRefund(string $invoiceId, string $mode, string $externalOrderId, array $extraParams = []): array
    {
        $this->requirePaymentKey();

        foreach (self::REFUND_FORBIDDEN_FIELDS as $forbidden) {
            if (array_key_exists($forbidden, $extraParams)) {
                throw new InvalidArgumentException("Refund requests must not specify server-calculated field \"{$forbidden}\".");
            }
        }

        $cleanInvoiceId = self::validateResourceId($invoiceId, 'invoice_id');
        $cleanMode = strtolower(trim($mode));
        if (!in_array($cleanMode, Catalog::REFUND_MODES, true)) {
            throw new InvalidArgumentException('Refund mode must be "full" or "overpayment".');
        }
        $cleanOrderId = trim($externalOrderId);
        if ($cleanOrderId === '' || strlen($cleanOrderId) > 200 || Security::hasUnsafeControlChars($cleanOrderId)) {
            throw new InvalidArgumentException('Refund external_order_id is required (max 200 chars, no control chars).');
        }

        return $this->request('POST', '/v1/refunds', [
            'invoice_id'        => $cleanInvoiceId,
            'mode'              => $cleanMode,
            'external_order_id' => $cleanOrderId,
        ], [], true);
    }

    /**
     * List refunds via GET /v1/refunds.
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listRefunds(array $filters = []): array
    {
        $this->requirePaymentKey();

        return $this->request('GET', '/v1/refunds', null, $filters, true);
    }

    /**
     * Fetch a refund (by withdrawal_id) via GET /v1/refunds/{id}.
     *
     * @return array<string, mixed>
     */
    public function getRefund(string $refundId): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($refundId, 'refund_id');

        return $this->request('GET', '/v1/refunds/' . rawurlencode($cleanId), null, [], true);
    }

    /**
     * Simulate a refund terminal state in Sandbox via POST /v1/sandbox/refunds/{id}/simulate.
     *
     * @return array<string, mixed>
     */
    public function simulateRefund(string $refundId, string $status = 'completed'): array
    {
        $this->requireSandboxPaymentKey();
        $cleanId = self::validateResourceId($refundId, 'refund_id');
        $cleanStatus = strtolower(trim($status));
        if (!in_array($cleanStatus, Catalog::SANDBOX_REFUND_STATUSES, true)) {
            throw new InvalidArgumentException('Sandbox refund simulation status must be "completed", "failed", or "cancelled".');
        }

        return $this->request(
            'POST',
            '/v1/sandbox/refunds/' . rawurlencode($cleanId) . '/simulate',
            ['status' => $cleanStatus],
            [],
            true
        );
    }

    // -------------------------------------------------------------------------
    // Balances & Withdrawals (requires Payout key rk_live_* / rk_test_*)
    // -------------------------------------------------------------------------

    /**
     * Fetch merchant balances via GET /v1/balances (top-level JSON array, requires rk_* payout key).
     *
     * @return list<array<string, mixed>>
     */
    public function getBalances(): array
    {
        $this->requirePayoutKey();

        /** @var list<array<string, mixed>> $result */
        $result = $this->request('GET', '/v1/balances', null, [], true, true);

        return $result;
    }

    /**
     * Create a withdrawal via POST /v1/withdrawals (requires rk_* key and withdrawal-eligible network).
     *
     * Live wire contract requires ALL 5 fields: destination_address, network, currency, amount,
     * and external_order_id (1..200 chars, no control chars, no secret prefixes).
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function createWithdrawal(array $params): array
    {
        $this->requirePayoutKey();

        $currency = strtoupper(trim((string) ($params['currency'] ?? '')));
        if (!Catalog::isSupportedAsset($currency)) {
            throw new InvalidArgumentException('Unsupported Paymos withdrawal asset.');
        }

        $network = strtoupper(trim((string) ($params['network'] ?? '')));
        if (!Catalog::isSupportedWithdrawalNetwork($network)) {
            throw new InvalidArgumentException('Unsupported Paymos withdrawal network (NEAR and SUI are deposit-only).');
        }

        $amount = self::validateAmount($params['amount'] ?? null, $currency);

        $address = isset($params['destination_address']) && is_string($params['destination_address'])
            ? trim($params['destination_address'])
            : '';
        if ($address === '' || strlen($address) > 256 || Security::hasUnsafeControlChars($address)) {
            throw new InvalidArgumentException('Withdrawal destination_address is required (max 256 chars, no control chars).');
        }

        $externalOrderId = isset($params['external_order_id']) && is_string($params['external_order_id'])
            ? trim($params['external_order_id'])
            : '';
        if (
            $externalOrderId === ''
            || strlen($externalOrderId) > 200
            || Security::hasUnsafeControlChars($externalOrderId)
            || Security::containsSecretPrefix($externalOrderId)
        ) {
            throw new InvalidArgumentException('Withdrawal external_order_id is required (1-200 chars, no control chars or secret prefixes).');
        }

        return $this->request('POST', '/v1/withdrawals', [
            'destination_address' => $address,
            'network'             => $network,
            'currency'            => $currency,
            'amount'              => $amount,
            'external_order_id'   => $externalOrderId,
        ], [], true);
    }

    /**
     * Fetch a withdrawal via GET /v1/withdrawals/{id}.
     *
     * @return array<string, mixed>
     */
    public function getWithdrawal(string $withdrawalId): array
    {
        $this->requirePayoutKey();
        $cleanId = self::validateResourceId($withdrawalId, 'withdrawal_id');

        return $this->request('GET', '/v1/withdrawals/' . rawurlencode($cleanId), null, [], true);
    }

    /**
     * List withdrawals via GET /v1/withdrawals.
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listWithdrawals(array $filters = []): array
    {
        $this->requirePayoutKey();

        return $this->request('GET', '/v1/withdrawals', null, $filters, true);
    }

    /**
     * Cancel a withdrawal via POST /v1/withdrawals/{id}/cancel with required {"reason": "..."} (1..500 chars).
     *
     * @return array<string, mixed>
     */
    public function cancelWithdrawal(string $withdrawalId, ?string $reason = null): array
    {
        $this->requirePayoutKey();
        $cleanId = self::validateResourceId($withdrawalId, 'withdrawal_id');
        $cleanReason = self::validateCancellationReason($reason);

        return $this->request(
            'POST',
            '/v1/withdrawals/' . rawurlencode($cleanId) . '/cancel',
            ['reason' => $cleanReason],
            [],
            true
        );
    }

    /**
     * Simulate withdrawal completion in Sandbox via POST /v1/sandbox/withdrawals/{id}/simulate-completion.
     *
     * @param array<string, mixed>|null $params
     * @return array<string, mixed>
     */
    public function simulateWithdrawalCompletion(string $withdrawalId, ?array $params = null): array
    {
        $this->requireSandboxPayoutKey();
        $cleanId = self::validateResourceId($withdrawalId, 'withdrawal_id');

        return $this->request(
            'POST',
            '/v1/sandbox/withdrawals/' . rawurlencode($cleanId) . '/simulate-completion',
            $params,
            [],
            true
        );
    }

    // -------------------------------------------------------------------------
    // Cursor pagination helper (contract.json pagination rules)
    // -------------------------------------------------------------------------

    /**
     * Iterate cursor-paginated list endpoints with bounded page count and repeated-cursor protection.
     *
     * @param callable(array<string, scalar|list<scalar>|null>): array<string, mixed> $pageFetcher
     * @param array<string, scalar|list<scalar>|null>                                  $filters
     * @return \Generator<int, array<string, mixed>>
     */
    public function iteratePages(
        callable $pageFetcher,
        array $filters = [],
        int $maxPages = self::DEFAULT_MAX_PAGES
    ): \Generator {
        $boundedMax = max(1, min(1000, $maxPages));
        $seenCursors = [];
        $currentFilters = $filters;

        for ($pageIndex = 0; $pageIndex < $boundedMax; $pageIndex++) {
            $page = $pageFetcher($currentFilters);
            yield $page;

            $nextCursor = $page['next_cursor'] ?? null;
            if (!is_string($nextCursor) || trim($nextCursor) === '') {
                break;
            }
            if (isset($seenCursors[$nextCursor])) {
                throw new ApiException(
                    ProblemDetails::create(502, 'repeated_cursor', 'Pagination aborted due to repeated next_cursor value.')
                );
            }
            $seenCursors[$nextCursor] = true;
            $currentFilters['cursor'] = $nextCursor;
        }
    }

    // -------------------------------------------------------------------------
    // Validation & Transport
    // -------------------------------------------------------------------------

    /**
     * Build hardened cURL options with redirects disabled and TLS peer/host verification enabled.
     *
     * @param array<string, string> $headers
     * @return array<int, mixed>
     */
    public function buildCurlOptions(string $method, string $url, array $headers, string $body): array
    {
        if (!defined('CURLOPT_URL')) {
            return [];
        }

        $headerLines = [];
        foreach ($headers as $name => $value) {
            $headerLines[] = $name . ': ' . $value;
        }

        $options = [
            CURLOPT_URL            => $url,
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headerLines,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS      => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT        => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => min(10, $this->timeoutSeconds),
        ];

        if (defined('CURLOPT_SSLVERSION') && defined('CURL_SSLVERSION_TLSv1_2')) {
            $options[CURLOPT_SSLVERSION] = CURL_SSLVERSION_TLSv1_2;
        }

        if (!$this->allowLoopback) {
            if (defined('CURLOPT_PROTOCOLS_STR')) {
                $options[CURLOPT_PROTOCOLS_STR] = 'https';
                if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
                    $options[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
                }
            } elseif (defined('CURLPROTO_HTTPS')) {
                $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
                if (defined('CURLOPT_REDIR_PROTOCOLS')) {
                    $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
                }
            }
        }

        if ($body !== '') {
            $options[CURLOPT_POSTFIELDS] = $body;
        }

        return $options;
    }

    /**
     * Validate a strictly positive canonical decimal amount (no leading zeros)
     * against currency decimal precision rules.
     *
     * @throws InvalidArgumentException
     */
    public static function validateAmount(mixed $rawAmount, string $currency): string
    {
        if (is_bool($rawAmount) || (!is_string($rawAmount) && !is_int($rawAmount) && !is_float($rawAmount))) {
            throw new InvalidArgumentException('Amount must be a positive decimal string.');
        }

        $clean = trim((string) $rawAmount);
        if (
            preg_match(self::STRICT_DECIMAL_PATTERN, $clean) !== 1
            || preg_match('/[1-9]/', $clean) !== 1
        ) {
            throw new InvalidArgumentException('Amount must be a strictly positive canonical decimal string without leading zeros.');
        }

        $maxDecimals = Catalog::getCurrencyDecimals($currency);
        if ($maxDecimals === null) {
            throw new InvalidArgumentException('Unsupported Paymos currency.');
        }

        if (str_contains($clean, '.')) {
            $frac = substr($clean, strpos($clean, '.') + 1);
            if ($maxDecimals === 0 || strlen($frac) > $maxDecimals) {
                throw new InvalidArgumentException('Amount exceeds allowed decimal precision for currency.');
            }
        }

        return $clean;
    }

    /**
     * Build sanitized HTTP header lines for the native PHP stream transport.
     *
     * @param array<string, string> $headers
     * @return list<string>
     */
    public static function buildStreamHeaderLines(array $headers): array
    {
        $headerLines = [];
        $hasConnectionHeader = false;
        foreach ($headers as $name => $value) {
            if (Security::hasUnsafeControlChars($name) || Security::hasUnsafeControlChars($value)) {
                throw new InvalidArgumentException('HTTP header contains invalid control characters.');
            }
            if (strtolower(trim($name)) === 'connection') {
                $hasConnectionHeader = true;
            }
            $headerLines[] = $name . ': ' . $value;
        }
        if (!$hasConnectionHeader) {
            $headerLines[] = 'Connection: close';
        }

        return $headerLines;
    }

    /**
     * @param array<string, mixed>|null               $payload
     * @param array<string, scalar|list<scalar>|null> $queryParams
     * @return array<int|string, mixed>
     */
    private function request(
        string $method,
        string $path,
        ?array $payload,
        array $queryParams,
        bool $authenticated,
        bool $allowListResponse = false
    ): array {
        $upperMethod = strtoupper(trim($method));
        $validPath = Signer::validatePath($path);
        $query = Signer::buildCanonicalQuery($queryParams);
        if ($this->apiSecret !== '') {
            Security::assertNoEmbeddedSecret($validPath, $this->apiSecret, 'request path');
            Security::assertNoEmbeddedSecret($query, $this->apiSecret, 'query string');
        }
        $body = $payload !== null
            ? json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)
            : '';

        if ($authenticated && !$this->hasCredentials()) {
            throw new ApiException(
                ProblemDetails::create(401, 'missing_api_credentials', 'Paymos API credentials are not configured.')
            );
        }

        $url = $this->baseUrl . $validPath . $query;
        $attempt = 0;

        while (true) {
            $headers = [
                'Accept'     => 'application/json',
                'User-Agent' => Catalog::userAgent(),
            ];

            if ($body !== '') {
                $headers['Content-Type'] = 'application/json; charset=utf-8';
            } elseif (in_array($upperMethod, ['POST', 'PUT', 'PATCH'], true)) {
                $headers['Content-Length'] = '0';
            }

            if ($authenticated) {
                $timestamp = (string) ($this->clock)();
                $signed = Signer::buildSignedHeaders(
                    $this->apiKey,
                    $this->apiSecret,
                    $timestamp,
                    $upperMethod,
                    $validPath,
                    $query,
                    $body
                );
                $headers['Authorization'] = $signed['Authorization'];
                $headers['X-Request-Timestamp'] = $signed['X-Request-Timestamp'];
            }

            $curlOptions = $this->buildCurlOptions($upperMethod, $url, $headers, $body);
            $responseHeaders = [];

            try {
                if ($this->transport !== null) {
                    $result = ($this->transport)($upperMethod, $url, $headers, $body, $curlOptions);
                    $status = (int) ($result['status'] ?? 0);
                    $rawBody = (string) ($result['body'] ?? '');
                    if (isset($result['headers']) && is_array($result['headers'])) {
                        $responseHeaders = $result['headers'];
                    }
                    if (strlen($rawBody) > self::MAX_RESPONSE_BYTES) {
                        throw new ApiException(
                            ProblemDetails::create(502, 'response_too_large', 'Upstream API response exceeded safety limit.')
                        );
                    }
                } elseif (function_exists('curl_init')) {
                    [$status, $rawBody, $responseHeaders] = $this->executeCurl($curlOptions);
                } else {
                    [$status, $rawBody, $responseHeaders] = $this->executeStream($upperMethod, $url, $headers, $body);
                }
            } catch (ApiException $e) {
                $isTransportError = $e->getErrorCode() === 'upstream_transport_error';
                if (
                    $isTransportError
                    && $attempt < $this->maxRetries
                    && in_array($upperMethod, self::IDEMPOTENT_RETRY_METHODS, true)
                ) {
                    $this->sleepBeforeRetry($attempt, null);
                    $attempt++;
                    continue;
                }
                throw $e;
            }

            if ($status >= 300 && $status < 400) {
                throw new ApiException(
                    ProblemDetails::create(502, 'redirect_blocked', 'Upstream HTTP redirects are not permitted.')
                );
            }

            if ($status === 429 && $attempt < $this->maxRetries && in_array($upperMethod, self::RATE_LIMIT_RETRY_METHODS, true)) {
                $this->sleepBeforeRetry($attempt, self::parseRetryAfterMs($responseHeaders));
                $attempt++;
                continue;
            }

            if ($status >= 500 && $status <= 599 && $attempt < $this->maxRetries && in_array($upperMethod, self::IDEMPOTENT_RETRY_METHODS, true)) {
                $this->sleepBeforeRetry($attempt, self::parseRetryAfterMs($responseHeaders));
                $attempt++;
                continue;
            }

            if ($status < 200 || $status >= 300) {
                $explicitSecrets = array_values(array_filter([$this->apiKey, $this->apiSecret]));
                throw new ApiException(ProblemDetails::fromUpstream($status, $rawBody, $explicitSecrets));
            }

            if (trim($rawBody) === '') {
                throw new ApiException(
                    ProblemDetails::create(502, 'empty_upstream_response', 'Paymos API returned an empty response body.')
                );
            }

            try {
                $rawShape = json_decode($rawBody, false, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
                $decoded = json_decode($rawBody, true, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                throw new ApiException(
                    ProblemDetails::create(502, 'invalid_upstream_json', 'Paymos API returned malformed JSON.')
                );
            }

            if ($allowListResponse) {
                if (!is_array($rawShape) || !is_array($decoded) || !array_is_list($decoded)) {
                    throw new ApiException(
                        ProblemDetails::create(502, 'invalid_upstream_payload', 'Paymos API returned a non-list JSON payload.')
                    );
                }
            } elseif (!$rawShape instanceof \stdClass || !is_array($decoded)) {
                throw new ApiException(
                    ProblemDetails::create(502, 'invalid_upstream_payload', 'Paymos API returned a non-object JSON payload.')
                );
            }

            return $decoded;
        }
    }

    private function sleepBeforeRetry(int $attempt, ?int $retryAfterMs): void
    {
        $backoffMs = $this->baseDelayMs * (1 << $attempt);
        $delayMs = $retryAfterMs !== null ? min(15000, max(0, $retryAfterMs)) : $backoffMs;
        ($this->sleeper)($delayMs);
    }

    /**
     * @param array<string, string> $headers
     */
    private static function parseRetryAfterMs(array $headers): ?int
    {
        foreach ($headers as $name => $value) {
            if (strtolower(trim((string) $name)) !== 'retry-after') {
                continue;
            }
            $trimmed = trim((string) $value);
            if (preg_match('/\A[0-9]{1,4}\z/', $trimmed) === 1) {
                return ((int) $trimmed) * 1000;
            }
        }

        return null;
    }

    /**
     * @param array<int, mixed> $options
     * @return array{0:int, 1:string, 2:array<string, string>}
     */
    private function executeCurl(array $options): array
    {
        $ch = curl_init();
        if ($ch === false) {
            throw new ApiException(
                ProblemDetails::create(502, 'transport_init_failed', 'Failed to initialize HTTPS client.')
            );
        }

        $buffer = '';
        $bytesReceived = 0;
        $overflowed = false;
        $responseHeaders = [];

        $options[CURLOPT_HEADERFUNCTION] = static function ($handle, string $headerLine) use (&$responseHeaders): int {
            $len = strlen($headerLine);
            $colonPos = strpos($headerLine, ':');
            if ($colonPos !== false) {
                $hName = strtolower(trim(substr($headerLine, 0, $colonPos)));
                $hVal = trim(substr($headerLine, $colonPos + 1));
                if ($hName !== '') {
                    $responseHeaders[$hName] = $hVal;
                }
            }

            return $len;
        };

        $options[CURLOPT_WRITEFUNCTION] = static function ($handle, string $chunk) use (&$buffer, &$bytesReceived, &$overflowed): int {
            $len = strlen($chunk);
            if ($bytesReceived + $len > self::MAX_RESPONSE_BYTES) {
                $overflowed = true;

                return 0;
            }
            $buffer .= $chunk;
            $bytesReceived += $len;

            return $len;
        };

        curl_setopt_array($ch, $options);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        if (\PHP_VERSION_ID < 80500) {
            curl_close($ch);
        }

        if ($overflowed) {
            throw new ApiException(
                ProblemDetails::create(502, 'response_too_large', 'Upstream API response exceeded safety limit.')
            );
        }
        if ($ok === false || $errno !== 0) {
            throw new ApiException(
                ProblemDetails::create(502, 'upstream_transport_error', 'HTTPS transport error while contacting Paymos API.')
            );
        }

        return [$status, $buffer, $responseHeaders];
    }

    /**
     * @param array<string, string> $headers
     * @return array{0:int, 1:string, 2:array<string, string>}
     */
    private function executeStream(string $method, string $url, array $headers, string $body): array
    {
        $headerLines = self::buildStreamHeaderLines($headers);
        $sslOptions = [
            'verify_peer'      => true,
            'verify_peer_name' => true,
        ];
        if (defined('STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT')) {
            $crypto = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;
            if (defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) {
                $crypto |= STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
            }
            $sslOptions['crypto_method'] = $crypto;
        }

        $context = stream_context_create([
            'http' => [
                'method'           => $method,
                'header'           => implode("\r\n", $headerLines),
                'content'          => $body,
                'timeout'          => $this->timeoutSeconds,
                'ignore_errors'    => true,
                'follow_location'  => 0,
                'max_redirects'    => 0,
                'protocol_version' => 1.1,
            ],
            'ssl' => $sslOptions,
        ]);

        $stream = @fopen($url, 'rb', false, $context);
        if ($stream === false) {
            throw new ApiException(
                ProblemDetails::create(502, 'upstream_transport_error', 'HTTPS transport error while contacting Paymos API.')
            );
        }

        $meta = stream_get_meta_data($stream);
        $rawBody = stream_get_contents($stream, self::MAX_RESPONSE_BYTES + 1);
        fclose($stream);

        if (!is_string($rawBody)) {
            throw new ApiException(
                ProblemDetails::create(502, 'upstream_transport_error', 'Failed reading response from Paymos API.')
            );
        }
        if (strlen($rawBody) > self::MAX_RESPONSE_BYTES) {
            throw new ApiException(
                ProblemDetails::create(502, 'response_too_large', 'Upstream API response exceeded safety limit.')
            );
        }

        $status = 0;
        $responseHeaders = [];
        $wrapperData = $meta['wrapper_data'] ?? [];
        if (is_array($wrapperData)) {
            foreach ($wrapperData as $line) {
                if (!is_string($line)) {
                    continue;
                }
                if (preg_match('/\AHTTP\/\d(?:\.\d)?\s+(\d{3})\b/', $line, $m) === 1) {
                    $status = (int) $m[1];
                } elseif (str_contains($line, ':')) {
                    [$hName, $hVal] = explode(':', $line, 2);
                    $responseHeaders[strtolower(trim($hName))] = trim($hVal);
                }
            }
        }

        return [$status, $rawBody, $responseHeaders];
    }

    private function requirePaymentKey(): void
    {
        if (!$this->hasCredentials()) {
            throw new ApiException(
                ProblemDetails::create(401, 'missing_api_credentials', 'Paymos API key and API secret must be configured.')
            );
        }
        if (!Catalog::isPaymentApiKey($this->apiKey)) {
            throw new ApiException(
                ProblemDetails::create(403, 'invalid_api_key_scope', 'This endpoint requires a Paymos payment API key (pk_live_* or pk_test_*).')
            );
        }
    }

    private function requireSandboxPaymentKey(): void
    {
        $this->requirePaymentKey();
        if (!Catalog::isSandboxApiKey($this->apiKey)) {
            throw new ApiException(
                ProblemDetails::create(403, 'sandbox_key_required', 'Sandbox simulation endpoints require a pk_test_* API key.')
            );
        }
    }

    private function requirePayoutKey(): void
    {
        if (!$this->hasCredentials()) {
            throw new ApiException(
                ProblemDetails::create(401, 'missing_api_credentials', 'Paymos API key and API secret must be configured.')
            );
        }
        if (!Catalog::isPayoutApiKey($this->apiKey)) {
            throw new ApiException(
                ProblemDetails::create(403, 'invalid_api_key_scope', 'This endpoint requires a Paymos payout API key (rk_live_* or rk_test_*).')
            );
        }
    }

    private function requireSandboxPayoutKey(): void
    {
        $this->requirePayoutKey();
        if (!Catalog::isSandboxApiKey($this->apiKey)) {
            throw new ApiException(
                ProblemDetails::create(403, 'sandbox_key_required', 'Sandbox withdrawal simulation requires an rk_test_* API key.')
            );
        }
    }

    private static function validateCancellationReason(?string $reason): string
    {
        $effectiveReason = $reason ?? 'Cancelled by merchant';
        if (Security::hasUnsafeControlChars($effectiveReason)) {
            throw new InvalidArgumentException('Cancellation reason must not contain control characters or invalid UTF-8.');
        }

        $cleanReason = trim($effectiveReason);
        $charLen = Security::utf8Length($cleanReason);
        if ($cleanReason === '' || $charLen > 500) {
            throw new InvalidArgumentException('Cancellation reason must be between 1 and 500 characters.');
        }

        return $cleanReason;
    }

    /**
     * @param array<string, mixed> $response
     */
    private static function assertSafeResponseCheckoutUrl(array $response): void
    {
        if (isset($response['payment_url']) && is_string($response['payment_url']) && $response['payment_url'] !== '') {
            if (!Security::isSafeCheckoutUrl($response['payment_url'])) {
                throw new ApiException(
                    ProblemDetails::create(502, 'untrusted_checkout_url', 'Paymos API returned an untrusted checkout URL.')
                );
            }
        }
    }

    private static function validateResourceId(string $id, string $name): string
    {
        $clean = trim($id);
        if (preg_match('/\A[A-Za-z0-9_-]{4,128}\z/', $clean) !== 1 || Security::containsSecretPrefix($clean)) {
            throw new InvalidArgumentException("Invalid Paymos {$name} format.");
        }

        return $clean;
    }
}
