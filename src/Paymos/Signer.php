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
 * Canonical Paymos Merchant API HMAC-SHA256 request signer and path/query validator.
 *
 * Wire contract:
 *   Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}
 *   X-Request-Timestamp: {unix_seconds}
 *
 * Canonical string:
 *   {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_hash}
 *
 * When the request has no body (""), body_hash is the empty string "" (NEVER sha256("")).
 */
final class Signer
{
    private const RFC3986_DISALLOWED_ASCII_RE = '/[\x00-\x20\x7F-\xFF{}\[\]|^<>"\'`\\\\#]/';

    /**
     * Compute canonical body SHA-256 hex digest, or "" when body is empty.
     */
    public static function hashBody(string $body): string
    {
        return $body === '' ? '' : hash('sha256', $body);
    }

    /**
     * Validate a canonical API request path strictly.
     *
     * @throws InvalidArgumentException
     */
    public static function validatePath(string $path): string
    {
        if ($path === '' || !str_starts_with($path, '/')) {
            throw new InvalidArgumentException('Request path must start with "/".');
        }
        if (str_contains($path, '?') || preg_match(self::RFC3986_DISALLOWED_ASCII_RE, $path) === 1) {
            throw new InvalidArgumentException('Request path contains disallowed, non-ASCII, or control characters.');
        }

        Security::inspectPercentEncoding($path, 'request path', true);

        return $path;
    }

    /**
     * Validate a canonical query string strictly.
     *
     * @throws InvalidArgumentException
     */
    public static function validateCanonicalQuery(string $query): string
    {
        if ($query === '') {
            return '';
        }
        if (!str_starts_with($query, '?')) {
            throw new InvalidArgumentException('Non-empty canonical query string must start with "?".');
        }
        if ($query === '?') {
            throw new InvalidArgumentException('Canonical query string must not be a lone "?".');
        }
        if (preg_match(self::RFC3986_DISALLOWED_ASCII_RE, $query) === 1) {
            throw new InvalidArgumentException('Canonical query string contains disallowed, non-ASCII, or control characters.');
        }

        $body = substr($query, 1);
        if (str_contains($body, '?')) {
            throw new InvalidArgumentException('Canonical query string must not contain duplicate "?" characters.');
        }

        $segments = explode('&', $body);
        foreach ($segments as $segment) {
            if ($segment === '') {
                throw new InvalidArgumentException('Canonical query string must not contain empty "&" segments.');
            }
            $eqPos = strpos($segment, '=');
            if ($eqPos === 0) {
                throw new InvalidArgumentException('Canonical query parameter key must not be empty.');
            }
            Security::inspectPercentEncoding($segment, 'query parameter', false);
        }

        return $query;
    }

    /**
     * Build a canonical RFC 3986 query string with sorted keys and sorted repeated values.
     *
     * @param array<string, scalar|list<scalar>|null> $params
     * @throws InvalidArgumentException
     */
    public static function buildCanonicalQuery(array $params): string
    {
        if ($params === []) {
            return '';
        }

        $normalized = [];
        foreach ($params as $key => $value) {
            if ($value === null) {
                continue;
            }
            $strKey = (string) $key;
            if ($strKey === '' || Security::hasUnsafeControlChars($strKey)) {
                throw new InvalidArgumentException('Query parameter keys must be non-empty valid UTF-8 without control characters.');
            }
            if (Security::containsSecretPrefix($strKey)) {
                throw new InvalidArgumentException('Query parameter keys must not contain secret prefixes.');
            }

            $rawList = is_array($value) ? $value : [$value];
            $values = [];
            foreach ($rawList as $item) {
                if ($item === null) {
                    continue;
                }
                if (!is_scalar($item)) {
                    throw new InvalidArgumentException('Query parameter values must be scalar.');
                }
                $strVal = is_bool($item) ? ($item ? 'true' : 'false') : (string) $item;
                if (Security::hasUnsafeControlChars($strVal)) {
                    throw new InvalidArgumentException('Query parameter values must not contain control characters or invalid UTF-8.');
                }
                if (Security::containsSecretPrefix($strVal)) {
                    throw new InvalidArgumentException('Query parameter values must not contain secret prefixes.');
                }
                $values[] = $strVal;
            }

            if ($values !== []) {
                sort($values, SORT_STRING);
                $normalized[$strKey] = $values;
            }
        }

        if ($normalized === []) {
            return '';
        }

        ksort($normalized, SORT_STRING);
        $pairs = [];
        foreach ($normalized as $key => $values) {
            $encodedKey = rawurlencode($key);
            foreach ($values as $item) {
                $pairs[] = $encodedKey . '=' . rawurlencode($item);
            }
        }

        return self::validateCanonicalQuery('?' . implode('&', $pairs));
    }

    /**
     * Build the exact canonical string-to-sign for Paymos Merchant API requests.
     *
     * @throws InvalidArgumentException
     */
    public static function stringToSign(
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): string {
        if (Security::hasUnsafeControlChars($timestamp)) {
            throw new InvalidArgumentException('Request timestamp must not contain control characters.');
        }
        $cleanTimestamp = trim($timestamp);
        if (preg_match('/\A[1-9][0-9]*\z/', $cleanTimestamp) !== 1) {
            throw new InvalidArgumentException('Request timestamp must be a positive Unix epoch integer without leading zeros.');
        }

        if (Security::hasUnsafeControlChars($method)) {
            throw new InvalidArgumentException('HTTP method must not contain control characters.');
        }
        $cleanMethod = strtoupper(trim($method));
        if (preg_match('/\A[A-Z]{3,10}\z/', $cleanMethod) !== 1) {
            throw new InvalidArgumentException('HTTP method must contain only ASCII letters.');
        }

        $validPath = self::validatePath($path);
        $validQuery = self::validateCanonicalQuery($query);
        $bodyHash = self::hashBody($body);

        return $cleanTimestamp . "\n" . $cleanMethod . "\n" . $validPath . "\n" . $validQuery . "\n" . $bodyHash;
    }

    /**
     * Compute the base64-encoded HMAC-SHA256 signature for a Paymos Merchant API request.
     *
     * @throws InvalidArgumentException
     */
    public static function sign(
        string $apiSecret,
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): string {
        if ($apiSecret === '' || Security::hasUnsafeControlChars($apiSecret)) {
            throw new InvalidArgumentException('Paymos API secret is required and must not contain control characters.');
        }

        Security::assertNoEmbeddedSecret($path, $apiSecret, 'request path');
        Security::assertNoEmbeddedSecret($query, $apiSecret, 'query string');

        $canonical = self::stringToSign($timestamp, $method, $path, $query, $body);

        return base64_encode(hash_hmac('sha256', $canonical, $apiSecret, true));
    }

    /**
     * Build the canonical Authorization header value:
     *   HMAC-SHA256 {api_key}:{base64_signature}
     *
     * @throws InvalidArgumentException
     */
    public static function authorizationHeader(
        string $apiKey,
        string $apiSecret,
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): string {
        if (Security::hasUnsafeControlChars($apiKey) || preg_match('/[\s:]/', $apiKey) === 1) {
            throw new InvalidArgumentException('Paymos API key must not contain whitespace, colons, or control characters.');
        }
        if (!Catalog::isValidApiKeyFormat($apiKey)) {
            throw new InvalidArgumentException('Paymos API key must start with pk_live_, pk_test_, rk_live_, or rk_test_.');
        }

        $signature = self::sign($apiSecret, $timestamp, $method, $path, $query, $body);

        return 'HMAC-SHA256 ' . $apiKey . ':' . $signature;
    }

    /**
     * Build canonical signed Paymos Merchant API request headers.
     *
     * @return array{Authorization:string, X-Request-Timestamp:string}
     * @throws InvalidArgumentException
     */
    public static function buildSignedHeaders(
        string $apiKey,
        string $apiSecret,
        string $timestamp,
        string $method,
        string $path,
        string $query = '',
        string $body = ''
    ): array {
        $authorization = self::authorizationHeader(
            $apiKey,
            $apiSecret,
            $timestamp,
            $method,
            $path,
            $query,
            $body
        );

        return [
            'Authorization'       => $authorization,
            'X-Request-Timestamp' => trim($timestamp),
        ];
    }

    /**
     * Generate a 36-character lowercase RFC 4122 UUID v4 string.
     */
    public static function generateUuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
        $hex = bin2hex($bytes);

        return sprintf(
            '%s-%s-%s-%s-%s',
            substr($hex, 0, 8),
            substr($hex, 8, 4),
            substr($hex, 12, 4),
            substr($hex, 16, 4),
            substr($hex, 20, 12)
        );
    }
}
