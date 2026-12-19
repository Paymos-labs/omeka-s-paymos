# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in the Paymos Crypto Payments module for Omeka S, please report it privately to **security@paymos.io** instead of opening a public GitHub issue.

Include:
- A clear description of the issue and affected component or file
- Steps to reproduce or a minimal proof of concept
- Affected Omeka S and PHP versions

We acknowledge security reports promptly and coordinate remediation and disclosure.

## Security Design Invariants

- **Canonical API Host & TLS:** All Merchant API requests target `https://api.paymos.io` over HTTPS with TLS peer/host verification enabled, HTTP redirects disabled (`CURLOPT_FOLLOWLOCATION => false`), and SSRF blocking for private, link-local, metadata, loopback, and reserved hostnames.
- **Request Signing:** Outgoing API requests are authenticated with `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp: {unix_seconds}`. Empty bodies sign `""` (never `sha256("")`). Active secrets are rejected from request paths and query strings across raw and multi-pass percent-decoded forms.
- **Webhook Verification:** Incoming webhooks at `/paymos/webhook` accept only `POST` with `Content-Type: application/json`, enforce RFC 9112 framing (`Content-Length` / `Transfer-Encoding`) and a strict 1 MiB bounded read, verify only the canonical `X-Webhook-Signature` header (`t={unix},v1={64-lower-hex}`) across primary and optional previous secrets using constant-time `hash_equals()` without early exit, and enforce a fail-closed replay window.
- **Bounded Deduplication:** Processed webhook `event_id` values are deduplicated atomically with `flock(LOCK_EX)` in `FileDedupStore` (SHA-256 keyed, bounded TTL and max entries, symlink-safe) and released automatically if a downstream Laminas `EventManager` listener throws an exception.
- **Zero Secret Echo & RFC 9457 Errors:** Stored secrets are never echoed into Omeka S admin forms. All webhook error responses use RFC 9457 `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and static caller-safe error details.
- **Hosted Checkout Allowlist:** Site page checkout blocks strictly allowlist `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` on both save (`onHydrate`) and public render, failing closed on any untrusted URL or XSS payload.
