# Changelog

All notable changes to the **Paymos Crypto Payments** module for Omeka S 4.x are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-19

### Added
- Initial release of the Omeka S 4.x `PaymosPayments` module (`config/module.ini`, `Module.php`, `config/module.config.php`, service factories, views, and scoped CSS).
- Zero-dependency PHP 8.1–8.4 Paymos Merchant API v1 client (`PaymosPayments\Paymos\Client`) covering system time, invoices (`create`, `get`, `list`, `cancel`, `confirm-payment`, sandbox simulation), payment channels and deposits, refunds, balances, withdrawals, cursor pagination, and retry handling.
- Strict HMAC-SHA256 request signer (`PaymosPayments\Paymos\Signer`) and constant-time `X-Webhook-Signature` verifier (`PaymosPayments\Paymos\WebhookVerifier`) with dual-secret rotation and Nginx + PHP-FPM safe header collection.
- Stateless public webhook controller (`/paymos/webhook`) with RFC 9457 `ProblemDetails` error envelopes, bounded `flock`-locked `FileDedupStore`, and Laminas `EventManager` dispatch (`paymos.webhook` and `paymos.webhook.<event_type>`).
- Site Page Block Layout (`PaymosCheckoutBlock`) rendering XSS-escaped Paymos Hosted Checkout cards and buttons with strict URL allowlisting and canonical currency validation.
- CSRF-protected Laminas `ConfigForm` with non-echoing secret inputs and clean `uninstall()` cleanup.
- Deterministic release ZIP builder (`scripts/build_release_zip.php`) packaging `PaymosPayments/` for Omeka S installation and `omeka.org` module directory registration.
- Standalone test suite validating all 20/20 Paymos conformance vectors across PHP 8.1, 8.2, 8.3, and 8.4.
