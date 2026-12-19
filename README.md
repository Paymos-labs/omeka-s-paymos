# Paymos Crypto Payments for Omeka S 4.x

Accept crypto payments on **Omeka S 4.x** digital archives, museums, libraries, and institutional sites using [Paymos](https://paymos.io) — a custodial crypto payment processor with unified double-entry merchant balances per asset.

## Features

- **Supported Settlement Assets:** Accept 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only).
- **45 ISO 4217 Fiat Pricing Currencies:** Full minor-unit precision support (0 decimals for `JPY`, `KRW`, `VND`, `CLP`; 3 decimals for `BHD`, `KWD`; 2 decimals for the remaining 39 supported fiat currencies) plus direct crypto pricing.
- **Transparent Pricing:** **1.0%** standard incoming processing fee per settled transfer (configurable 0–100% payer pass-through; reduced down to **0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed subsidised network fee only). Self-serve onboarding has no KYC/KYB gating Sandbox or Production at sign-up. See [Paymos Pricing](https://paymos.io/pricing).
- **Site Page Block Layout (`Paymos Crypto Checkout`):** Add Hosted Checkout payment cards and buttons directly inside Omeka S public site pages with strict checkout URL allowlisting (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`) and full HTML escaping.
- **Zero-Dependency Merchant API v1 Client:** PHP 8.1–8.4 service (`PaymosPayments\Paymos\Client`) implementing `GET /v1/time`, invoices (`create`, `get`, `list`, `cancel`, `confirm-payment`, sandbox simulation), payment channels and deposits, refunds, balances, and withdrawals on `https://api.paymos.io`.
- **Stateless HMAC-Verified Webhooks (`/paymos/webhook`):** Constant-time `X-Webhook-Signature` verification with dual-secret rotation, fail-closed replay tolerance, RFC 9112 request framing checks, bounded `flock`-locked `FileDedupStore`, RFC 9457 `ProblemDetails` error responses, and Laminas `EventManager` hooks (`paymos.webhook` and `paymos.webhook.<event_type>`).

## Requirements

- Omeka S `^4.0.0`
- PHP `8.1`, `8.2`, `8.3`, or `8.4` (`ext-json`, `ext-hash`; `ext-curl` recommended with native PHP stream fallback built in)

## Installation

1. Download `PaymosPayments-1.0.0.zip` from the latest GitHub Release.
2. Extract the archive into your Omeka S `modules/` directory so the module lives at:
   ```text
   modules/PaymosPayments/Module.php
   modules/PaymosPayments/config/module.ini
   ```
3. Open **Omeka S Admin → Modules**, locate **Paymos Crypto Payments**, click **Install**, and then click **Configure**.

## Configuration

Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) both use the single shared API host **`https://api.paymos.io`** — environment selection is determined purely by API key prefix.

In **Admin → Modules → Paymos Crypto Payments → Configure**:

| Setting | Description |
| --- | --- |
| **Paymos API Key** | Payment key (`pk_live_*` / `pk_test_*`) for invoices, channels, and refunds, or payout key (`rk_live_*` / `rk_test_*`) for balances and withdrawals. |
| **Paymos API Secret** | Secret used for `Authorization: HMAC-SHA256 {api_key}:{base64}` request signing. Never echoed back into the admin form. |
| **Default Project ID** | Default Paymos `project_id` used when creating invoices. |
| **Primary Webhook Secret** | Signing secret (`whsec_...`) used to verify `X-Webhook-Signature` headers. Never echoed back. |
| **Previous Webhook Secret** | Optional previous signing secret accepted during zero-downtime webhook secret rotation. |
| **API Base URL** | Defaults to `https://api.paymos.io` (HTTPS public origins only). |
| **Webhook Replay Tolerance** | Allowed timestamp skew in seconds (`1`–`86400`; default `300`). |
| **Webhook Deduplication TTL** | Retention window for processed webhook `event_id` entries (`60`–`604800`; default `86400`). |
| **Default Pricing Currency** | Default currency for site checkout blocks (`USD` by default). |
| **Default Checkout Button Label** | Fallback button label (up to 80 characters; default `Pay with Paymos`). |

Configure your webhook URL in the Paymos Merchant Dashboard (`https://app.paymos.io`) as:

```text
https://your-omeka-site.example/paymos/webhook
```

## Using the Site Page Checkout Block

1. In Omeka S Admin, open **Sites → [Your Site] → Pages → Edit**.
2. Add the **Paymos Crypto Checkout** block layout from the right-hand block selector.
3. Enter either a Paymos **Invoice ID** (builds `https://checkout.paymos.io/invoice/{id}`) or an allowlisted **Hosted Checkout URL** (`https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`), plus optional card title, description, display amount/currency, and button label.
4. Save the page. Invalid or non-allowlisted URLs are rejected on save and fail closed on render.

## Listening to Verified Webhooks in Another Module

After `/paymos/webhook` verifies `X-Webhook-Signature` and acquires the deduplication lock, `WebhookController` triggers two Laminas events on identifiers `PaymosPayments` and `PaymosPayments\Controller\WebhookController`:

- `paymos.webhook` (all verified events)
- `paymos.webhook.<event_type>` (for example, `paymos.webhook.invoice.paid`, `paymos.webhook.withdrawal.completed`, `paymos.webhook.payment_channel.deposit.confirmed`)

Attach a listener in another Omeka S module's `attachListeners(SharedEventManagerInterface $sharedEventManager)`:

```php
use Laminas\EventManager\Event;
use Laminas\EventManager\SharedEventManagerInterface;

public function attachListeners(SharedEventManagerInterface $sharedEventManager): void
{
    $sharedEventManager->attach(
        'PaymosPayments',
        'paymos.webhook.invoice.paid',
        static function (Event $e): void {
            $event = $e->getParam('event');
            $invoiceId = $event['data']['invoice_id'] ?? null;
            // Fulfill archive access, membership, or order using $invoiceId.
        }
    );
}
```

If a listener throws an exception, `WebhookController` automatically releases the deduplication lock for that `event_id` and returns an RFC 9457 `500 Internal Server Error` response so Paymos can retry delivery safely.

## Using the Merchant API Client Service

Resolve `PaymosPayments\Paymos\Client` from Omeka S's service container:

```php
use PaymosPayments\Paymos\Client;

/** @var Client $paymos */
$paymos = $services->get(Client::class);

$time = $paymos->getTime();
$invoice = $paymos->createInvoice([
    'amount'            => '25.00',
    'currency'          => 'USD',
    'external_order_id' => 'archive-donation-1001',
]);
```

## Development & Testing

Run the standalone zero-dependency test suite (including all 20/20 Paymos conformance vectors from `tests/fixtures/contract.json`):

```bash
php tests/run_tests.php
```

Build and verify the deterministic Omeka S release archive (`dist/PaymosPayments-1.0.0.zip`):

```bash
php scripts/build_release_zip.php
```

## Documentation & Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Paymos Pricing](https://paymos.io/pricing)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox & Testing Guide](https://paymos.io/docs/testing)
- [API Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)

## License

MIT License. See [LICENSE](LICENSE). Maintained by **Paymos Labs** (`support@paymos.io`).
