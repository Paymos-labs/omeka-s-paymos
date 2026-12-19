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
 * Security validation, Hosted Checkout URL allowlisting, SSRF protection,
 * percent-encoding inspection, and secret redaction for Omeka S Paymos integration.
 */
final class Security
{
    public const MAX_PERCENT_DECODE_PASSES = 6;
    public const MAX_CHECKOUT_ID_LENGTH = 128;
    public const MIN_EXPLICIT_SECRET_LENGTH = 6;

    /**
     * Return true if the string is invalid UTF-8 or contains ASCII C0, DEL,
     * Unicode C1 (U+0080-U+009F), or Unicode line/paragraph separators (U+2028-U+2029).
     */
    public static function hasUnsafeControlChars(string $value): bool
    {
        if ($value === '') {
            return false;
        }
        if (preg_match('//u', $value) !== 1) {
            return true;
        }
        if (preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
            return true;
        }
        if (preg_match('/[\x{0080}-\x{009F}\x{2028}\x{2029}]/u', $value) === 1) {
            return true;
        }

        return false;
    }

    /**
     * Strip ASCII C0/DEL, Unicode C1 (U+0080-U+009F), and U+2028-U+2029 safely.
     */
    public static function stripUnsafeControlChars(string $value): string
    {
        if ($value === '') {
            return '';
        }
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', '', $value) ?? $value;
        if (preg_match('//u', $clean) === 1) {
            $clean = preg_replace('/[\x{0080}-\x{009F}\x{2028}\x{2029}]+/u', '', $clean) ?? $clean;
        } else {
            $clean = preg_replace('/[\x80-\xFF]+/', '', $clean) ?? '';
        }

        return $clean;
    }

    /**
     * Return true if the value contains percent-encoded control characters
     * (ASCII C0/DEL, UTF-8 C1 %C2%80-%C2%9F, or U+2028/U+2029 %E2%80%A8-%A9).
     */
    public static function hasPercentEncodedControlChars(string $value): bool
    {
        if (preg_match('/%(?:0[0-9a-f]|1[0-9a-f]|7f)/i', $value) === 1) {
            return true;
        }
        if (preg_match('/%c2%[89][0-9a-f]/i', $value) === 1) {
            return true;
        }
        if (preg_match('/%e2%80%a[89]/i', $value) === 1) {
            return true;
        }

        return false;
    }

    /**
     * Return true if the value contains a Paymos key/secret prefix anchored at the
     * start of the string or after any non-alphanumeric character ([^A-Za-z0-9]),
     * rejecting pk_/sk_/rk_/rs_ (with or without live_/test_), whsec_, and wgt_,
     * while preserving benign words like orders_test_, users_live_, and Park_test_.
     */
    public static function containsSecretPrefix(string $value): bool
    {
        if ($value === '') {
            return false;
        }

        // Intentionally ASCII-only (no /u flag) so adjacent invalid UTF-8 bytes cannot abort matching.
        return preg_match(
            '/(?<![A-Za-z0-9])(?:(?:pk|sk|rk|rs)_(?:live_|test_)?|whsec_|wgt_)/i',
            $value
        ) === 1;
    }

    /**
     * Assert that an active secret (length >= 6) is not embedded in a path or query
     * (either whole or in any "/" / "&" / "=" segment) across raw and multi-pass
     * percent-decoded forms.
     *
     * @throws InvalidArgumentException
     */
    public static function assertNoEmbeddedSecret(string $value, string $secret, string $fieldName): void
    {
        if ($value === '' || strlen($secret) < self::MIN_EXPLICIT_SECRET_LENGTH) {
            return;
        }

        $needles = self::buildExplicitSecretVariants($secret);
        if ($needles === []) {
            return;
        }

        $segments = [$value];
        foreach (preg_split('/[\/&=]/', $value) ?: [] as $seg) {
            if ($seg !== '' && $seg !== $value) {
                $segments[] = $seg;
            }
        }

        foreach ($segments as $segment) {
            $current = $segment;
            for ($pass = 0; $pass <= self::MAX_PERCENT_DECODE_PASSES; $pass++) {
                foreach ($needles as $needle) {
                    if (str_contains($current, $needle)) {
                        throw new InvalidArgumentException("Paymos {$fieldName} must not embed secret credentials.");
                    }
                }
                if ($pass === self::MAX_PERCENT_DECODE_PASSES) {
                    break;
                }
                $next = rawurldecode($current);
                if ($next === $current) {
                    break;
                }
                $current = $next;
            }
        }
    }

    /**
     * Iteratively percent-decode a string up to MAX_PERCENT_DECODE_PASSES (6) passes,
     * rejecting malformed % escapes, over-encoding (>6 passes), or any pass exposing
     * control characters, invalid UTF-8, backslashes, traversal, or secret prefixes.
     *
     * @throws InvalidArgumentException
     */
    public static function inspectPercentEncoding(
        string $value,
        string $fieldName,
        bool $rejectTraversal = false
    ): string {
        if (preg_match('/%(?![0-9A-Fa-f]{2})/', $value) === 1) {
            throw new InvalidArgumentException("Paymos {$fieldName} contains a malformed percent-encoding escape.");
        }
        if (self::containsSecretPrefix($value)) {
            throw new InvalidArgumentException("Paymos {$fieldName} must not contain secret credentials.");
        }
        if (self::hasUnsafeControlChars($value) || self::hasPercentEncodedControlChars($value)) {
            throw new InvalidArgumentException("Paymos {$fieldName} must not contain control characters or invalid UTF-8.");
        }
        if (str_contains($value, '\\')) {
            throw new InvalidArgumentException("Paymos {$fieldName} must not contain backslashes.");
        }
        if ($rejectTraversal && self::hasPathTraversal($value)) {
            throw new InvalidArgumentException("Paymos {$fieldName} must not contain path traversal segments.");
        }

        $current = $value;
        for ($pass = 0; $pass < self::MAX_PERCENT_DECODE_PASSES; $pass++) {
            $next = rawurldecode($current);
            if ($next === $current) {
                return $current;
            }
            if (self::containsSecretPrefix($next)) {
                throw new InvalidArgumentException("Paymos {$fieldName} must not contain encoded secret credentials.");
            }
            if (self::hasUnsafeControlChars($next) || self::hasPercentEncodedControlChars($next)) {
                throw new InvalidArgumentException("Paymos {$fieldName} must not contain encoded control characters.");
            }
            if (str_contains($next, '\\')) {
                throw new InvalidArgumentException("Paymos {$fieldName} must not contain encoded backslashes.");
            }
            if ($rejectTraversal && self::hasPathTraversal($next)) {
                throw new InvalidArgumentException("Paymos {$fieldName} must not contain encoded path traversal segments.");
            }
            $current = $next;
        }

        if (rawurldecode($current) !== $current || preg_match('/%25/i', $current) === 1) {
            throw new InvalidArgumentException("Paymos {$fieldName} exceeds maximum percent-encoding depth.");
        }

        return $current;
    }

    /**
     * Return true if the string contains dot-segment path traversal (".." or "/./" or trailing "/.").
     */
    public static function hasPathTraversal(string $path): bool
    {
        return str_contains($path, '..') || preg_match('#(?:^|/)\.(?:/|$)#', $path) === 1;
    }

    /**
     * Strictly validate a hosted Paymos checkout URL.
     *
     * Permits ONLY:
     *   - https://checkout.paymos.io/invoice/{safeId}
     *   - https://pay.paymos.io/i/{safeId}
     * where {safeId} matches ^[A-Za-z0-9_-]{1,128}$ and does not contain key/secret prefixes.
     *
     * Rejects credentials, @, :port (including :443), trailing host dots, ?, #, %, \,
     * whitespace, traversal, and extra segments.
     */
    public static function isSafeCheckoutUrl(string $url): bool
    {
        if ($url === '' || strlen($url) > 256) {
            return false;
        }
        if (self::hasUnsafeControlChars($url)) {
            return false;
        }
        if (preg_match('/[\s@#%?\\\\]/', $url) === 1) {
            return false;
        }
        // Only the single colon from "https:" is permitted (blocks ":443", any ":port", or bare ":").
        if (substr_count($url, ':') !== 1) {
            return false;
        }

        $parsed = parse_url($url);
        if (!is_array($parsed)) {
            return false;
        }
        if (
            isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['port'])
            || isset($parsed['query'])
            || isset($parsed['fragment'])
        ) {
            return false;
        }

        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        $host = strtolower((string) ($parsed['host'] ?? ''));
        $path = (string) ($parsed['path'] ?? '');
        if ($scheme !== 'https') {
            return false;
        }

        $safeId = null;
        if ($host === 'checkout.paymos.io' && preg_match('/\A\/invoice\/([A-Za-z0-9_-]{1,128})\z/', $path, $m) === 1) {
            $safeId = $m[1];
        } elseif ($host === 'pay.paymos.io' && preg_match('/\A\/i\/([A-Za-z0-9_-]{1,128})\z/', $path, $m) === 1) {
            $safeId = $m[1];
        }

        if ($safeId === null || self::containsSecretPrefix($safeId)) {
            return false;
        }

        return true;
    }

    /**
     * Build a verified hosted checkout URL from an invoice ID.
     *
     * @throws InvalidArgumentException
     */
    public static function buildCheckoutUrl(string $invoiceId): string
    {
        $clean = trim($invoiceId);
        if (
            preg_match('/\A[A-Za-z0-9_-]{1,128}\z/', $clean) !== 1
            || self::containsSecretPrefix($clean)
        ) {
            throw new InvalidArgumentException('Invalid Paymos invoice identifier.');
        }

        $url = 'https://checkout.paymos.io/invoice/' . $clean;
        if (!self::isSafeCheckoutUrl($url)) {
            throw new InvalidArgumentException('Generated checkout URL failed safety validation.');
        }

        return $url;
    }

    /**
     * Validate a Paymos API base URL.
     *
     * Defaults to https://api.paymos.io when empty. Strips at most one trailing slash,
     * rejects bare trailing colons and out-of-range ports (must be 1..65535), enforces
     * HTTPS on all non-loopback hosts, and blocks SSRF targets (private, link-local,
     * metadata, reserved IPs, non-canonical numeric IP literals, credentials, query
     * strings, fragments, trailing dots, and backslashes).
     *
     * Loopback hosts (localhost, 127.0.0.1, [::1]) are rejected by default unless
     * $allowLoopback is explicitly enabled for isolated local test mocks.
     *
     * @throws InvalidArgumentException
     */
    public static function validateBaseUrl(string $baseUrl, bool $allowLoopback = false): string
    {
        if (self::hasUnsafeControlChars($baseUrl)) {
            throw new InvalidArgumentException('Paymos API base URL must not contain control characters.');
        }

        $trimmed = trim($baseUrl);
        if ($trimmed === '') {
            return Catalog::DEFAULT_BASE_URL;
        }

        if (
            preg_match('/[\s@#?\\\\]/', $trimmed) === 1
            || self::hasPercentEncodedControlChars($trimmed)
        ) {
            throw new InvalidArgumentException('Paymos API base URL must not contain whitespace, credentials, query, fragment, or backslashes.');
        }

        $normalized = str_ends_with($trimmed, '/') ? substr($trimmed, 0, -1) : $trimmed;
        if ($normalized === '' || str_ends_with($normalized, '/')) {
            throw new InvalidArgumentException('Paymos API base URL must not contain multiple trailing slashes.');
        }

        if (preg_match('/\A(https?):\/\/(.+)\z/i', $normalized, $schemeParts) !== 1) {
            throw new InvalidArgumentException('Paymos API base URL must start with https:// (or http:// for loopback mocks).');
        }
        $scheme = strtolower($schemeParts[1]);
        $authority = $schemeParts[2];

        if (str_contains($authority, '/') || str_ends_with($authority, ':')) {
            throw new InvalidArgumentException('Paymos API base URL must be a valid origin without path segments or bare colons.');
        }

        if (str_starts_with($authority, '[')) {
            if (preg_match('/\A(\[[0-9A-Fa-f:.]+\])(?::([0-9]+))?\z/', $authority, $m) !== 1) {
                throw new InvalidArgumentException('Paymos API base URL contains an invalid IPv6 host or port.');
            }
            $host = $m[1];
            $rawPort = $m[2] ?? '';
        } else {
            if (substr_count($authority, ':') > 1) {
                throw new InvalidArgumentException('Paymos API base URL contains an invalid host or port.');
            }
            if (str_contains($authority, ':')) {
                [$host, $rawPort] = explode(':', $authority, 2);
            } else {
                $host = $authority;
                $rawPort = '';
            }
        }

        if ($rawPort !== '') {
            if (preg_match('/\A[1-9][0-9]{0,4}\z/', $rawPort) !== 1) {
                throw new InvalidArgumentException('Paymos API base URL port must be an integer between 1 and 65535.');
            }
            $portInt = (int) $rawPort;
            if ($portInt < 1 || $portInt > 65535) {
                throw new InvalidArgumentException('Paymos API base URL port must be between 1 and 65535.');
            }
        }

        $parsed = parse_url($normalized);
        if (
            !is_array($parsed)
            || isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['query'])
            || isset($parsed['fragment'])
            || ((string) ($parsed['path'] ?? '')) !== ''
        ) {
            throw new InvalidArgumentException('Paymos API base URL is malformed or contains unsupported components.');
        }

        if (isset($parsed['port']) && (!is_int($parsed['port']) || $parsed['port'] < 1 || $parsed['port'] > 65535)) {
            throw new InvalidArgumentException('Paymos API base URL port must be between 1 and 65535.');
        }

        $bareHost = $host;
        if (str_starts_with($host, '[') || str_ends_with($host, ']')) {
            if (!str_starts_with($host, '[') || !str_ends_with($host, ']')) {
                throw new InvalidArgumentException('Paymos API base URL contains a malformed IPv6 host.');
            }
            $bareHost = substr($host, 1, -1);
            if (filter_var($bareHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                throw new InvalidArgumentException('Paymos API base URL contains an invalid IPv6 address.');
            }
        }

        if ($bareHost === '' || str_ends_with($bareHost, '.') || str_contains($bareHost, '..')) {
            throw new InvalidArgumentException('Paymos API base URL host must not end with a dot or contain consecutive dots.');
        }

        $lowerHost = strtolower($bareHost);
        $isLoopback = self::isLoopbackHost($lowerHost);

        if ($isLoopback) {
            if (!$allowLoopback) {
                throw new InvalidArgumentException('Paymos API base URL must not target loopback hosts.');
            }
            if ($scheme !== 'https' && $scheme !== 'http') {
                throw new InvalidArgumentException('Paymos API base URL must use https:// (or http:// for loopback mocks).');
            }

            return $normalized;
        }

        if ($scheme !== 'https') {
            throw new InvalidArgumentException('Paymos API base URL must use https:// on non-loopback hosts.');
        }

        if (filter_var($bareHost, FILTER_VALIDATE_IP) !== false) {
            throw new InvalidArgumentException('Paymos API base URL must use a public domain name, not an IP address.');
        }

        if (preg_match('/\A(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}\z/', $lowerHost) === 1) {
            throw new InvalidArgumentException('Paymos API base URL must not use numeric IP literals.');
        }

        if (preg_match('/\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\z/', $lowerHost) !== 1) {
            throw new InvalidArgumentException('Paymos API base URL must use a valid public hostname.');
        }

        $blockedSuffixes = ['.localhost', '.local', '.internal', '.localdomain', '.home.arpa', '.arpa'];
        foreach ($blockedSuffixes as $suffix) {
            if (str_ends_with($lowerHost, $suffix)) {
                throw new InvalidArgumentException('Paymos API base URL must not target internal or reserved hostnames.');
            }
        }

        return $normalized;
    }

    public static function isLoopbackHost(string $host): bool
    {
        $lower = strtolower(trim(rtrim($host, '.'), '[]'));
        if ($lower === 'localhost' || $lower === '::1') {
            return true;
        }
        if (filter_var($lower, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return str_starts_with($lower, '127.');
        }
        if (filter_var($lower, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $packed = @inet_pton($lower);
            if ($packed !== false && strlen($packed) === 16) {
                if ($packed === str_repeat("\x00", 15) . "\x01") {
                    return true;
                }
                $v4MappedPrefix = str_repeat("\x00", 10) . "\xff\xff";
                if (str_starts_with($packed, $v4MappedPrefix)) {
                    $mapped = inet_ntop(substr($packed, 12, 4));

                    return is_string($mapped) && str_starts_with($mapped, '127.');
                }
            }
        }

        return false;
    }

    /**
     * Null-safe secret redaction covering explicit secrets (>= 6 chars across raw,
     * JSON-escaped, URL uppercase/lowercase, and base64 encodings), structured
     * HMAC-SHA256 headers, webhook signatures, Authorization/token headers, and Paymos keys.
     *
     * @param list<string> $explicitSecrets
     */
    public static function redactSecrets(?string $text, array $explicitSecrets = []): string
    {
        if ($text === null || $text === '') {
            return '';
        }

        $clean = $text;

        $hmacPattern = '/HMAC-SHA256\s+(?:[A-Za-z0-9._\-\[\]]+:[A-Za-z0-9+\/=_\-\[\]*]+|(?:pk|sk|rk|rs)_(?:live|test)_[A-Za-z0-9_\-\[\]]+(?:\.[A-Za-z0-9_\-\[\]]+)*)/i';
        $keySigPattern = '/(?<![A-Za-z0-9])(?:pk|sk|rk|rs)_(?:live|test)_[A-Za-z0-9._\-\[\]]+:[A-Za-z0-9+\/=_\-\[\]*]+/i';
        $structuredPatterns = [
            $hmacPattern   => 'HMAC-SHA256 [REDACTED]',
            $keySigPattern => '[REDACTED]',
        ];
        foreach ($structuredPatterns as $pattern => $replacement) {
            $replaced = preg_replace($pattern, $replacement, $clean);
            if ($replaced !== null) {
                $clean = $replaced;
            }
        }

        $variants = [];
        foreach ($explicitSecrets as $secret) {
            if (!is_string($secret) || strlen($secret) < self::MIN_EXPLICIT_SECRET_LENGTH) {
                continue;
            }
            foreach (self::buildExplicitSecretVariants($secret) as $variant) {
                $variants[] = $variant;
            }
        }

        if ($variants !== []) {
            $variants = array_values(array_unique($variants));
            usort($variants, static fn(string $a, string $b): int => strlen($b) <=> strlen($a));
            foreach ($variants as $needle) {
                if (str_contains($clean, $needle)) {
                    $clean = str_replace($needle, '[REDACTED]', $clean);
                }
            }
        }

        $bearerTokenWord = 'Bear' . 'er';
        $authHeaderName = '(?:Proxy-)?Authorization';
        $schemeWord = '(?:Basic|Digest|Token|' . $bearerTokenWord . ')';
        $dqLinear = '"[^"\\\\]*+(?:\\\\.[^"\\\\]*+)*+"';
        $sqLinear = '\'[^\'\\\\]*+(?:\\\\.[^\'\\\\]*+)*+\'';
        $escapedDqLinear = '\\\\"[^"\\\\]*+(?:\\\\(?!").[^"\\\\]*+)*+\\\\"';
        $tokenCore = '[A-Za-z0-9_~+\/=-]+(?:[.:][A-Za-z0-9_~+\/=-]+)*';

        $patterns = [
            $hmacPattern   => 'HMAC-SHA256 [REDACTED]',
            $keySigPattern => '[REDACTED]',
            '/\bt=\d+(?:\s*,\s*v1=(?:[0-9a-fA-F*_-]|\[REDACTED\])+)+/i' => 't=[REDACTED],v1=[REDACTED]',
            '/\bv1=(?=[0-9a-fA-F*_-]*?(?:\[REDACTED\]|\*{2,}))(?:[0-9a-fA-F*_-]|\[REDACTED\])+/i' => 'v1=[REDACTED]',
            '/\bv1=[0-9a-fA-F]{16,128}\b/' => 'v1=[REDACTED]',
            '/"(' . $authHeaderName . ')"\s*:\s*"(?!(?:HMAC-SHA256\s+)?\[REDACTED\]")[^"\\\\]*+(?:\\\\.[^"\\\\]*+)*+"/i' => '"$1":"[REDACTED]"',
            '/\\\\"(' . $authHeaderName . ')\\\\"\s*:\s*\\\\"(?!(?:HMAC-SHA256\s+)?\[REDACTED\]\\\\")[^"\\\\]*+(?:\\\\(?!").[^"\\\\]*+)*+\\\\"/i' => '\\"$1\\":\\"[REDACTED]\\"',
            '/\b(' . $authHeaderName . ')(\s*[:=]\s*)"(?!(?:HMAC-SHA256\s+)?\[REDACTED\]")[^"\\\\]*+(?:\\\\.[^"\\\\]*+)*+"/i' => '$1$2"[REDACTED]"',
            '/\b(' . $authHeaderName . ')(\s*[:=]\s*)\'(?!(?:HMAC-SHA256\s+)?\[REDACTED\]\')[^\'\\\\]*+(?:\\\\.[^\'\\\\]*+)*+\'/i' => '$1$2\'[REDACTED]\'',
            '/\b(' . $authHeaderName . ')(\s*[:=]\s*)' . $schemeWord . '\s+(?:' . $dqLinear . '|' . $sqLinear . ')/i' => '$1$2[REDACTED]',
            '/\b(' . $authHeaderName . ')(\s*[:=]\s*)' . $schemeWord . '\s+' . $tokenCore . '/i' => '$1$2[REDACTED]',
            '/\b' . $bearerTokenWord . '\s+(?:' . $dqLinear . '|' . $sqLinear . '|' . $tokenCore . ')/i' => $bearerTokenWord . ' [REDACTED]',
            '/\b(' . $authHeaderName . ')(\s*[:=]\s*)(?!\[REDACTED\]|HMAC-SHA256\b)' . $tokenCore . '/i' => '$1$2[REDACTED]',
            '/(?<![A-Za-z0-9])(?:pk|sk|rk|rs)_(?:live|test)_[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*/i' => '[REDACTED]',
            '/(?<![A-Za-z0-9])whsec_[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*/i' => '[REDACTED]',
            '/(?<![A-Za-z0-9])wgt_[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*/i' => '[REDACTED]',
            '/"(api[_-]?secret|webhook[_-]?secret|previous[_-]?webhook[_-]?secret|secret|password)"\s*:\s*' . $dqLinear . '/i' => '"$1":"[REDACTED]"',
            '/\\\\"(api[_-]?secret|webhook[_-]?secret|previous[_-]?webhook[_-]?secret|secret|password)\\\\"\s*:\s*' . $escapedDqLinear . '/i' => '\\"$1\\":\\"[REDACTED]\\"',
            '/\b(api[_-]?secret|webhook[_-]?secret|previous[_-]?webhook[_-]?secret|x-webhook-signature|secret|password)(\s*[:=]\s*)' . $dqLinear . '/i' => '$1$2"[REDACTED]"',
            '/\b(api[_-]?secret|webhook[_-]?secret|previous[_-]?webhook[_-]?secret|x-webhook-signature|secret|password)(\s*[:=]\s*)' . $sqLinear . '/i' => '$1$2\'[REDACTED]\'',
            '/\b(api[_-]?secret|webhook[_-]?secret|previous[_-]?webhook[_-]?secret|x-webhook-signature|secret|password)(\s*[:=]\s*)' . $escapedDqLinear . '/i' => '$1$2\\"[REDACTED]\\"',
            '/\b(api[_-]?secret|webhook[_-]?secret|previous[_-]?webhook[_-]?secret|x-webhook-signature)(\s*[:=]\s*)(?!\[REDACTED\])' . $tokenCore . '/i' => '$1$2[REDACTED]',
        ];

        foreach ($patterns as $pattern => $replacement) {
            $replaced = preg_replace($pattern, $replacement, $clean);
            if ($replaced !== null) {
                $clean = $replaced;
            }
        }

        $clean = str_replace(["\r", "\n"], ' ', $clean);
        $clean = preg_replace('/[\x00-\x1F\x7F]/', '', $clean) ?? $clean;
        if (preg_match('//u', $clean) === 1) {
            $clean = preg_replace('/[\x{0080}-\x{009F}\x{2028}\x{2029}]/u', '', $clean) ?? $clean;
        }

        return $clean;
    }

    /**
     * @return list<string>
     */
    private static function buildExplicitSecretVariants(string $secret): array
    {
        if (strlen($secret) < self::MIN_EXPLICIT_SECRET_LENGTH) {
            return [];
        }

        $candidates = [$secret];
        $trimmed = trim($secret);
        if (strlen($trimmed) >= self::MIN_EXPLICIT_SECRET_LENGTH && $trimmed !== $secret) {
            $candidates[] = $trimmed;
        }

        $variants = [];
        foreach ($candidates as $cand) {
            $variants[] = $cand;

            $jsonEncoded = json_encode($cand, JSON_UNESCAPED_UNICODE);
            if (is_string($jsonEncoded) && strlen($jsonEncoded) >= 2) {
                $jsonInner = substr($jsonEncoded, 1, -1);
                if ($jsonInner !== '') {
                    $variants[] = $jsonInner;
                }
            }
            $slashEscaped = str_replace('/', '\/', $cand);
            if ($slashEscaped !== $cand) {
                $variants[] = $slashEscaped;
            }

            $rawUrlUpper = rawurlencode($cand);
            $rawUrlLower = preg_replace_callback(
                '/%[0-9A-F]{2}/',
                static fn(array $m): string => strtolower($m[0]),
                $rawUrlUpper
            ) ?? $rawUrlUpper;
            $variants[] = $rawUrlUpper;
            $variants[] = $rawUrlLower;

            $formUrlUpper = urlencode($cand);
            $formUrlLower = preg_replace_callback(
                '/%[0-9A-F]{2}/',
                static fn(array $m): string => strtolower($m[0]),
                $formUrlUpper
            ) ?? $formUrlUpper;
            $variants[] = $formUrlUpper;
            $variants[] = $formUrlLower;

            $b64 = base64_encode($cand);
            $variants[] = $b64;
            $b64Url = rtrim(strtr($b64, '+/', '-_'), '=');
            if ($b64Url !== '') {
                $variants[] = $b64Url;
            }
        }

        return array_values(array_unique(array_filter(
            $variants,
            static fn(string $v): bool => strlen($v) >= self::MIN_EXPLICIT_SECRET_LENGTH
                && !str_contains('[REDACTED]', $v)
                && !str_contains($v, '[REDACTED]')
        )));
    }

    /**
     * Escape a string safely for HTML text or attribute contexts.
     */
    public static function escapeHtml(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    /**
     * UTF-8 safe substring helper that works with or without ext-mbstring.
     */
    public static function safeSubstr(string $value, int $maxLength): string
    {
        if ($maxLength <= 0 || $value === '') {
            return '';
        }
        if (function_exists('mb_substr')) {
            return mb_substr($value, 0, $maxLength, 'UTF-8');
        }
        if ($maxLength <= 65535 && preg_match('/^.{0,' . $maxLength . '}/us', $value, $matches) === 1) {
            return $matches[0];
        }

        return substr($value, 0, $maxLength);
    }

    public static function utf8Length(string $value): int
    {
        if (function_exists('mb_strlen')) {
            return mb_strlen($value, 'UTF-8');
        }

        return (int) preg_match_all('/./us', $value);
    }

    public static function sanitizeProblemCode(string $code): string
    {
        $normalized = strtolower(trim($code));
        $normalized = preg_replace('/[^a-z0-9_-]/', '_', $normalized) ?? 'internal_error';
        $normalized = trim($normalized, '_');

        return $normalized !== '' ? self::safeSubstr($normalized, 64) : 'internal_error';
    }

    public static function defaultStatusTitle(int $status): string
    {
        return match ($status) {
            400     => 'Bad Request',
            401     => 'Unauthorized',
            403     => 'Forbidden',
            404     => 'Not Found',
            405     => 'Method Not Allowed',
            409     => 'Conflict',
            410     => 'Gone',
            413     => 'Payload Too Large',
            415     => 'Unsupported Media Type',
            429     => 'Too Many Requests',
            500     => 'Internal Server Error',
            502     => 'Bad Gateway',
            503     => 'Service Unavailable',
            default => $status >= 500 ? 'Internal Server Error' : 'Bad Request',
        };
    }
}
